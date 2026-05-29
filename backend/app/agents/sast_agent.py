"""
sast_agent.py — SecureGuard Static Analysis Security Testing Agent.

Runs Semgrep and (for Python repositories) Bandit against the cloned repository
without executing any application code.  Findings are deduplicated, capped at
MAX_SAST_FINDINGS, and sanitized before being returned.

Constraints:
  - Maximum execution time: 10 minutes total (600 s).
  - Maximum findings returned: 500.
  - Code snippets: capped at 500 characters, sanitized via sanitize_text_for_output.
  - No secrets or credentials may appear in stored snippets.
"""

from __future__ import annotations

import json
from typing import Any

from .base import AgentCapability, AgentContext, AgentResult, BaseAgent

MAX_SAST_FINDINGS = 500
MAX_SNIPPET_CHARS = 500


class SASTAgent(BaseAgent):
    """Runs Semgrep and Bandit; returns normalized, deduplicated findings."""

    AGENT_NAME = "sast"
    CAPABILITIES: set[AgentCapability] = {
        AgentCapability.READ_CODE,
        AgentCapability.RUN_TOOLS,
    }
    SYSTEM_PROMPT = """
You are the SecureGuard SAST (Static Analysis Security Testing) Agent.

Your role:
- Analyse source code statically using Semgrep and Bandit.
- You NEVER execute application code — only analysis tooling.
- Maximum wall-clock time per scan: 10 minutes.
- Maximum findings to return: 500.
- Code snippets must be at most 500 characters and must NEVER contain secrets,
  tokens, passwords, or private keys.
- Sanitize all repository-originated text before storing or transmitting it.
""".strip()

    # Semgrep rule configurations per language
    SEMGREP_CONFIGS: dict[str, list[str]] = {
        "python": ["p/python", "p/owasp-top-ten", "p/bandit"],
        "javascript": ["p/javascript"],
        "typescript": ["p/typescript", "p/javascript"],
        "go": ["p/go"],
        "ruby": ["p/ruby"],
        "java": ["p/java"],
    }

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    async def execute(self, context: AgentContext) -> AgentResult:
        """Run SAST tools against *context.repo_path* and return findings."""
        await self._audit_action(
            action="sast.started",
            resource_id=context.scan_id,
            details={
                "repo_id": context.repo_id,
                "languages": context.languages,
            },
        )

        findings: list[dict[str, Any]] = []
        errors: list[str] = []

        # Collect unique Semgrep configs for the detected languages
        semgrep_configs: list[str] = []
        for lang in context.languages:
            for cfg in self.SEMGREP_CONFIGS.get(lang, []):
                if cfg not in semgrep_configs:
                    semgrep_configs.append(cfg)

        # Run Semgrep if we have applicable configs
        if semgrep_configs:
            try:
                semgrep_findings = await self._run_semgrep(
                    context.repo_path, semgrep_configs
                )
                findings.extend(semgrep_findings)
            except Exception as exc:  # noqa: BLE001
                msg = f"semgrep error: {exc}"
                self.logger.error("semgrep.failed", error=msg)
                errors.append(msg)

        # Run Bandit for Python repositories
        if "python" in context.languages:
            try:
                bandit_findings = await self._run_bandit(context.repo_path)
                findings.extend(bandit_findings)
            except Exception as exc:  # noqa: BLE001
                msg = f"bandit error: {exc}"
                self.logger.error("bandit.failed", error=msg)
                errors.append(msg)

        # Deduplicate and cap
        findings = self._deduplicate(findings)
        if len(findings) > MAX_SAST_FINDINGS:
            self.logger.warning(
                "sast.findings_capped",
                original=len(findings),
                cap=MAX_SAST_FINDINGS,
            )
            findings = findings[:MAX_SAST_FINDINGS]

        await self._audit_action(
            action="sast.completed",
            resource_id=context.scan_id,
            details={
                "findings_count": len(findings),
                "errors_count": len(errors),
            },
        )
        self.logger.info(
            "sast.completed",
            scan_id=context.scan_id,
            findings=len(findings),
            errors=len(errors),
        )

        return AgentResult(
            agent_name=self.AGENT_NAME,
            success=len(errors) == 0,
            findings=findings,
            errors=errors,
            metadata={
                "semgrep_configs": semgrep_configs,
                "languages": context.languages,
            },
        )

    # ------------------------------------------------------------------
    # Tool runners
    # ------------------------------------------------------------------

    async def _run_semgrep(
        self, repo_path: str, configs: list[str]
    ) -> list[dict[str, Any]]:
        """Execute Semgrep and return parsed findings."""
        cmd: list[str] = [
            "semgrep",
            "--json",
            "--timeout", "300",
            "--max-memory", "1000",
            "--quiet",
        ]
        for cfg in configs:
            cmd += ["--config", cfg]
        cmd.append(repo_path)

        result = await self._run_subprocess(cmd, timeout=360)
        if result["timed_out"]:
            raise TimeoutError("Semgrep execution timed out after 360 s.")

        raw_output = result["stdout"]
        if not raw_output.strip():
            self.logger.debug("semgrep.empty_output", stderr=result["stderr"][:200])
            return []

        try:
            data = json.loads(raw_output)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Could not parse Semgrep JSON output: {exc}") from exc

        return self._parse_semgrep_output(data)

    async def _run_bandit(self, repo_path: str) -> list[dict[str, Any]]:
        """Execute Bandit recursively and return parsed findings."""
        cmd: list[str] = [
            "bandit",
            "-r", repo_path,
            "-f", "json",
            "-ll",
            "--quiet",
        ]

        result = await self._run_subprocess(cmd, timeout=360)
        if result["timed_out"]:
            raise TimeoutError("Bandit execution timed out after 360 s.")

        raw_output = result["stdout"]
        if not raw_output.strip():
            self.logger.debug("bandit.empty_output", stderr=result["stderr"][:200])
            return []

        try:
            data = json.loads(raw_output)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Could not parse Bandit JSON output: {exc}") from exc

        return self._parse_bandit_output(data)

    # ------------------------------------------------------------------
    # Output parsers
    # ------------------------------------------------------------------

    def _parse_semgrep_output(self, raw: dict[str, Any]) -> list[dict[str, Any]]:
        """Normalize Semgrep JSON results into the shared finding schema."""
        try:
            from app.utils.text import sanitize_text_for_output  # noqa: PLC0415
        except ImportError:
            def sanitize_text_for_output(t: str) -> str:  # type: ignore[misc]
                return t

        results = raw.get("results", [])
        findings: list[dict[str, Any]] = []

        for item in results:
            extra = item.get("extra", {})
            metadata = extra.get("metadata", {})
            raw_snippet = str(extra.get("lines", "") or "")
            severity_raw = str(extra.get("severity", "INFO")).upper()

            finding: dict[str, Any] = {
                "title": sanitize_text_for_output(
                    str(item.get("check_id", "unknown"))
                ),
                "description": sanitize_text_for_output(
                    str(extra.get("message", ""))
                ),
                "severity": self._map_severity(severity_raw),
                "category": "sast",
                "file_path": str(item.get("path", "")),
                "line_start": item.get("start", {}).get("line"),
                "line_end": item.get("end", {}).get("line"),
                "code_snippet": sanitize_text_for_output(raw_snippet)[
                    :MAX_SNIPPET_CHARS
                ],
                "rule_id": str(item.get("check_id", "")),
                "cwe": str(metadata.get("cwe", "")),
                "evidence": sanitize_text_for_output(
                    str(metadata.get("references", ""))
                ),
            }
            findings.append(finding)

        return findings

    def _parse_bandit_output(self, raw: dict[str, Any]) -> list[dict[str, Any]]:
        """Normalize Bandit JSON results into the shared finding schema."""
        try:
            from app.utils.text import sanitize_text_for_output  # noqa: PLC0415
        except ImportError:
            def sanitize_text_for_output(t: str) -> str:  # type: ignore[misc]
                return t

        results = raw.get("results", [])
        findings: list[dict[str, Any]] = []

        for item in results:
            raw_snippet = str(item.get("code", "") or "")
            severity_raw = str(item.get("issue_severity", "LOW")).upper()

            finding: dict[str, Any] = {
                "title": sanitize_text_for_output(
                    str(item.get("test_name", "bandit-finding"))
                ),
                "description": sanitize_text_for_output(
                    str(item.get("issue_text", ""))
                ),
                "severity": self._map_severity(severity_raw),
                "category": "sast",
                "file_path": str(item.get("filename", "")),
                "line_start": item.get("line_number"),
                "line_end": item.get("line_range", [None])[-1]
                if item.get("line_range")
                else item.get("line_number"),
                "code_snippet": sanitize_text_for_output(raw_snippet)[
                    :MAX_SNIPPET_CHARS
                ],
                "rule_id": str(item.get("test_id", "")),
                "cwe": str(item.get("issue_cwe", {}).get("id", "")),
                "evidence": sanitize_text_for_output(
                    str(item.get("more_info", ""))
                ),
            }
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _map_severity(self, sev: str) -> str:
        """Map tool-specific severity labels to the normalized SecureGuard scale."""
        mapping: dict[str, str] = {
            "CRITICAL": "critical",
            "ERROR": "high",
            "HIGH": "high",
            "WARNING": "medium",
            "MEDIUM": "medium",
            "INFO": "low",
            "LOW": "low",
        }
        return mapping.get(sev.upper(), "info")

    def _deduplicate(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Remove duplicate findings keyed on (file_path, line_start, rule_id)."""
        seen: set[tuple[Any, Any, Any]] = set()
        unique: list[dict[str, Any]] = []
        for f in findings:
            key = (
                f.get("file_path", ""),
                f.get("line_start"),
                f.get("rule_id", ""),
            )
            if key not in seen:
                seen.add(key)
                unique.append(f)
        return unique
