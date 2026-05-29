"""
LLM integration service for SecureGuard.

Wraps the Anthropic AsyncAnthropic SDK with:
- Prompt caching (ephemeral cache_control on system prompts)
- Exponential-backoff retry on rate limits
- Token usage tracking
- Output sanitization before returning text to callers
"""

import asyncio
import json
from typing import Optional

import anthropic
import structlog

from app.config.settings import settings
from app.core.security import sanitize_text_for_output
from app.core.exceptions import LLMError


class LLMService:
    """Thin, opinionated wrapper around the Anthropic Messages API."""

    def __init__(self) -> None:
        self.client = anthropic.AsyncAnthropic(api_key=settings.ANTHROPIC_API_KEY)
        self.model: str = settings.LLM_MODEL          # e.g. "claude-sonnet-4-6"
        self.max_tokens: int = settings.LLM_MAX_TOKENS

        self.logger = structlog.get_logger(service="llm")

        # Cumulative token counters (reset per process lifetime)
        self._total_input_tokens: int = 0
        self._total_output_tokens: int = 0

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def analyze_finding_for_remediation(
        self,
        finding: dict,
        code_context: str,
        system_prompt: str,
        user_prompt: str,
    ) -> dict:
        """
        Ask the LLM to analyse a security finding and propose a remediation.

        The system prompt is sent with ephemeral prompt caching so repeated
        calls with the same system prompt benefit from cache hits.

        The full response is sanitized before being parsed or returned.
        """
        system = [
            {
                "type": "text",
                "text": system_prompt,
                "cache_control": {"type": "ephemeral"},
            }
        ]

        messages = [
            {
                "role": "user",
                "content": self._sanitize_for_llm(user_prompt),
            }
        ]

        response = await self._call_with_retry(
            messages=messages,
            system=system,
            extra_headers={"anthropic-beta": "prompt-caching-2024-07-31"},
        )

        raw_text: str = response.content[0].text
        safe_text: str = sanitize_text_for_output(raw_text)

        try:
            result: dict = json.loads(safe_text)
        except json.JSONDecodeError:
            # Graceful degradation: wrap plain text in a dict
            result = {"explanation": safe_text}

        return result

    async def generate_pr_description(
        self,
        finding: dict,
        diff: str,
        analysis: dict,
    ) -> str:
        """
        Generate a markdown pull-request description for a security fix.

        The diff is sanitized before being included in the prompt to avoid
        prompt-injection payloads embedded in the code changes.
        """
        safe_diff = self._sanitize_for_llm(diff, max_chars=8000)

        system = [
            {
                "type": "text",
                "text": (
                    "You are SecureGuard, an automated security remediation assistant. "
                    "Generate clear, professional pull-request descriptions in Markdown "
                    "that explain the security finding and the fix applied."
                ),
                "cache_control": {"type": "ephemeral"},
            }
        ]

        user_content = (
            f"## Security Finding\n```json\n{json.dumps(finding, indent=2)}\n```\n\n"
            f"## Analysis\n```json\n{json.dumps(analysis, indent=2)}\n```\n\n"
            f"## Diff\n```diff\n{safe_diff}\n```\n\n"
            "Generate a pull-request description that includes:\n"
            "1. A brief summary of the vulnerability.\n"
            "2. What was changed and why.\n"
            "3. Testing recommendations for the reviewer.\n"
        )

        messages = [{"role": "user", "content": user_content}]

        response = await self._call_with_retry(
            messages=messages,
            system=system,
            extra_headers={"anthropic-beta": "prompt-caching-2024-07-31"},
        )

        pr_text: str = sanitize_text_for_output(response.content[0].text)
        return pr_text

    async def classify_finding_severity(
        self,
        finding_raw: dict,
        tool_output: str,
    ) -> dict:
        """
        Validate and potentially improve the severity classification produced
        by the scanning tool.

        Returns a structured dict with severity, CWE, impact, and a
        remediation recommendation.
        """
        safe_tool_output = self._sanitize_for_llm(tool_output, max_chars=4000)

        system = [
            {
                "type": "text",
                "text": (
                    "You are a security expert. Analyse security findings and return "
                    "a JSON object with keys: severity (critical/high/medium/low/info), "
                    "cwe (e.g. CWE-89), impact (one sentence), recommendation (one sentence). "
                    "Return ONLY valid JSON, no prose."
                ),
                "cache_control": {"type": "ephemeral"},
            }
        ]

        user_content = (
            f"Finding:\n{json.dumps(finding_raw, indent=2)}\n\n"
            f"Tool output:\n{safe_tool_output}"
        )

        messages = [{"role": "user", "content": user_content}]

        response = await self._call_with_retry(
            messages=messages,
            system=system,
            extra_headers={"anthropic-beta": "prompt-caching-2024-07-31"},
        )

        raw_text: str = sanitize_text_for_output(response.content[0].text)
        try:
            classification: dict = json.loads(raw_text)
        except json.JSONDecodeError:
            classification = {
                "severity": finding_raw.get("severity", "unknown"),
                "cwe": "unknown",
                "impact": "Could not parse LLM response.",
                "recommendation": raw_text,
            }
        return classification

    def get_usage_stats(self) -> dict:
        """Return cumulative token usage for monitoring and cost tracking."""
        return {
            "total_input_tokens": self._total_input_tokens,
            "total_output_tokens": self._total_output_tokens,
        }

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _call_with_retry(
        self,
        messages: list,
        system,
        max_retries: int = 3,
        extra_headers: Optional[dict] = None,
    ) -> anthropic.types.Message:
        """
        Call the Anthropic Messages API with exponential-backoff retry on
        rate-limit errors.

        Raises LLMError after max_retries exhausted.
        """
        last_error: Optional[Exception] = None

        for attempt in range(max_retries):
            try:
                response = await self.client.messages.create(
                    model=self.model,
                    max_tokens=self.max_tokens,
                    system=system,
                    messages=messages,
                    extra_headers=extra_headers or {},
                )
                # Track cumulative usage
                self._total_input_tokens += response.usage.input_tokens
                self._total_output_tokens += response.usage.output_tokens
                self.logger.debug(
                    "llm_call_success",
                    attempt=attempt,
                    input_tokens=response.usage.input_tokens,
                    output_tokens=response.usage.output_tokens,
                )
                return response

            except anthropic.RateLimitError as exc:
                backoff = (2 ** attempt) * 5  # 5 s, 10 s, 20 s
                self.logger.warning(
                    "llm_rate_limit",
                    attempt=attempt,
                    backoff_seconds=backoff,
                )
                last_error = exc
                await asyncio.sleep(backoff)

            except anthropic.APIError as exc:
                self.logger.error(
                    "llm_api_error",
                    attempt=attempt,
                    error=str(exc),
                )
                raise

        raise LLMError(
            f"LLM call failed after {max_retries} retries. "
            f"Last error: {last_error}"
        )

    def _sanitize_for_llm(self, text: str, max_chars: int = 12000) -> str:
        """
        Sanitize user-supplied or external text before embedding it in a prompt.

        Applies output sanitization (strips control characters, etc.) and
        enforces a character cap to limit token costs and prompt-injection surface.
        """
        safe = sanitize_text_for_output(text)
        return safe[:max_chars]
