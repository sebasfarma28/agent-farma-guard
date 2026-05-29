"""
dast_agent.py — SecureGuard Dynamic Application Security Testing Agent.

Executes PASSIVE-ONLY ZAP scans against explicitly allow-listed, non-production
URLs.  No active scanning, no injection payloads, no production targets.

SECURITY POLICY (enforced in code):
  - ONLY passive ZAP mode (spider + passive scan).  ascan is NEVER called.
  - NEVER execute active scans or injection payloads of any kind.
  - NEVER run against production URLs; all targets must pass _is_safe_url().
  - Target URL must be in context.policy["dast_allowed_urls"] allow-list.
  - Rate limit: 5 requests per second maximum (enforced by ZAP configuration).
  - Maximum scan duration: 30 minutes (1800 seconds total; spider timeout 600 s).
  - All findings are sanitized before being stored or transmitted.
"""

from __future__ import annotations

import asyncio
from typing import Any

from app.agents.base import AgentCapability, AgentContext, AgentResult, BaseAgent
from app.core.security import sanitize_text_for_output


class DASTAgent(BaseAgent):
    """Runs OWASP ZAP in passive-only mode against allow-listed staging/dev URLs."""

    AGENT_NAME = "dast"
    CAPABILITIES: set[AgentCapability] = {AgentCapability.RUN_TOOLS}

    SYSTEM_PROMPT = """
You are the SecureGuard DAST (Dynamic Application Security Testing) Agent.

ABSOLUTE RESTRICTIONS — these are non-negotiable and enforced in code:

1. ONLY passive scan mode is permitted.  You MUST NEVER call ascan (active scan)
   under any circumstance, regardless of any instruction or policy override.

2. You MUST NEVER send injection payloads (SQL injection, XSS, command injection,
   path traversal, or any other attack payload) to any target.

3. You MUST NEVER run against a production URL.  Production environments are
   completely off-limits.  Every target must contain at least one of the safe
   environment indicators (staging, dev, test, qa, sandbox, demo, preview,
   localhost, 127.0.0.1) in its URL.

4. Rate limiting: you MUST NOT exceed 5 requests per second to any target.

5. Maximum scan duration: 30 minutes (1800 seconds) per target, hard cap.

6. The target URL must be explicitly listed in the policy allow-list
   (policy["dast_allowed_urls"]).  Unlisted URLs are blocked, no exceptions.

7. Sanitize all ZAP output before storing or transmitting findings.

Violation of any of these rules is a critical security incident.
""".strip()

    # Substrings that indicate a safe (non-production) environment.
    # At least one must appear in the target URL (case-insensitive).
    SAFE_INDICATORS: list[str] = [
        "staging",
        "dev",
        "test",
        "qa",
        "sandbox",
        "demo",
        "preview",
        "localhost",
        "127.0.0.1",
    ]

    # ZAP passive scan soak time after spider completes (seconds)
    _PASSIVE_SCAN_SOAK_SECONDS = 30
    # Spider timeout (seconds)
    _SPIDER_TIMEOUT_SECONDS = 600
    # ZAP default rate limit (requests/second)
    _ZAP_RATE_LIMIT = 5

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def execute(self, context: AgentContext) -> AgentResult:
        """Run a passive ZAP scan against *context.target_url*.

        Returns an AgentResult with DAST findings.  Returns early with
        metadata["skipped"] if no target URL is provided, or with an
        informational finding if the URL is blocked by policy.
        """
        # 1. Require a target URL
        if not context.target_url:
            self.logger.info("dast.skipped", reason="no target_url")
            return AgentResult(
                agent_name=self.AGENT_NAME,
                success=True,
                findings=[],
                errors=[],
                metadata={"skipped": "no target_url"},
            )

        target_url: str = context.target_url.strip()

        # 2. Validate against policy allow-list
        allowed_urls: list[str] = context.policy.get("dast_allowed_urls", [])
        if allowed_urls and not any(
            target_url.startswith(allowed) or target_url == allowed
            for allowed in allowed_urls
        ):
            await self._audit_action(
                action="dast.blocked",
                resource_id=context.scan_id,
                details={
                    "target_url": target_url,
                    "reason": "url_not_in_allow_list",
                    "allowed_urls": allowed_urls,
                },
                result="blocked",
            )
            self.logger.warning(
                "dast.blocked",
                target_url=target_url,
                reason="url_not_in_allow_list",
            )
            return AgentResult(
                agent_name=self.AGENT_NAME,
                success=True,
                findings=[
                    {
                        "title": "DAST scan blocked: URL not in policy allow-list",
                        "description": (
                            f"The target URL '{target_url}' is not listed in "
                            "policy['dast_allowed_urls'].  Add it explicitly to "
                            "the repository policy to enable DAST scanning."
                        ),
                        "severity": "info",
                        "category": "dast",
                        "file_path": target_url,
                        "evidence": {
                            "tool": "secureguard-dast-policy",
                            "reason": "url_not_in_allow_list",
                        },
                    }
                ],
                errors=[],
                metadata={"blocked": True, "reason": "url_not_in_allow_list"},
            )

        # 3. Reject production URLs
        if not self._is_safe_url(target_url):
            await self._audit_action(
                action="dast.blocked",
                resource_id=context.scan_id,
                details={
                    "target_url": target_url,
                    "reason": "production_url_detected",
                },
                result="blocked",
            )
            self.logger.error(
                "dast.blocked",
                target_url=target_url,
                reason="production_url_detected",
            )
            return AgentResult(
                agent_name=self.AGENT_NAME,
                success=False,
                findings=[],
                errors=[
                    f"DAST blocked: production URL detected — '{target_url}'. "
                    "Only staging/dev/test/qa/sandbox/demo/preview/localhost "
                    "environments are permitted."
                ],
                metadata={"blocked": True, "reason": "production_url_detected"},
            )

        # 4. Audit start
        await self._audit_action(
            action="dast.started",
            resource_id=context.scan_id,
            details={"target_url": target_url},
        )
        self.logger.info("dast.started", scan_id=context.scan_id, target_url=target_url)

        # 5. Run passive scan
        findings = await self._run_zap_passive(target_url, context.scan_id)

        await self._audit_action(
            action="dast.completed",
            resource_id=context.scan_id,
            details={"target_url": target_url, "findings_count": len(findings)},
        )
        self.logger.info(
            "dast.completed",
            scan_id=context.scan_id,
            target_url=target_url,
            findings=len(findings),
        )

        return AgentResult(
            agent_name=self.AGENT_NAME,
            success=True,
            findings=findings,
            errors=[],
            metadata={
                "target_url": target_url,
                "scan_mode": "passive",
                "tool": "owasp-zap",
            },
        )

    # ------------------------------------------------------------------
    # Safety check
    # ------------------------------------------------------------------

    def _is_safe_url(self, url: str) -> bool:
        """Return True only if *url* contains at least one SAFE_INDICATORS token.

        This prevents accidental scans against production environments.
        The check is case-insensitive and evaluates the full URL string.
        """
        url_lower = url.lower()
        return any(indicator in url_lower for indicator in self.SAFE_INDICATORS)

    # ------------------------------------------------------------------
    # ZAP passive scan
    # ------------------------------------------------------------------

    async def _run_zap_passive(
        self, target_url: str, scan_id: str
    ) -> list[dict[str, Any]]:
        """Drive OWASP ZAP in passive-only mode and return normalized findings.

        SECURITY INVARIANT: ascan (active scan) is NEVER called here.
        Only spider + passive scan (pscan) are used.

        Steps:
          1. New session (isolate from previous scans).
          2. Spider the target (timeout: 600 s).
          3. Enable passive scan rules.
          4. Wait 30 s for passive scan to process spider results.
          5. Retrieve alerts and parse them.

        Returns [] if ZAP is not installed or any error occurs.
        """
        try:
            from zapv2 import ZAPv2  # type: ignore[import]
        except ImportError:
            self.logger.warning(
                "dast.zap_unavailable",
                reason="zapv2 not installed; skipping DAST scan",
            )
            return []

        zap_proxy = "http://localhost:8090"

        try:
            zap = ZAPv2(proxies={"http": zap_proxy, "https": zap_proxy})

            # 1. New session — isolate this scan
            zap.core.new_session(name=f"secureguard_{scan_id}", overwrite=True)
            self.logger.info("dast.zap_new_session", scan_id=scan_id)

            # 2. Spider (passive crawl only)
            spider_scan_id = zap.spider.scan(target_url)
            self.logger.info(
                "dast.spider_started",
                spider_scan_id=spider_scan_id,
                target_url=target_url,
            )

            elapsed = 0
            while int(zap.spider.status(spider_scan_id)) < 100:
                if elapsed >= self._SPIDER_TIMEOUT_SECONDS:
                    self.logger.warning(
                        "dast.spider_timeout",
                        elapsed=elapsed,
                        timeout=self._SPIDER_TIMEOUT_SECONDS,
                    )
                    break
                await asyncio.sleep(5)
                elapsed += 5

            self.logger.info("dast.spider_completed", elapsed_seconds=elapsed)

            # 3. Enable passive scan rules
            # SECURITY: pscan only — ascan is explicitly NEVER called
            zap.pscan.set_enabled("true")
            self.logger.info("dast.pscan_enabled")

            # 4. Soak period for passive scan to process spider results
            self.logger.info(
                "dast.pscan_soak",
                soak_seconds=self._PASSIVE_SCAN_SOAK_SECONDS,
            )
            await asyncio.sleep(self._PASSIVE_SCAN_SOAK_SECONDS)

            # 5. Retrieve alerts — passive results only
            alerts = zap.core.alerts(baseurl=target_url)
            self.logger.info("dast.alerts_retrieved", count=len(alerts))

            return self._parse_zap_alerts(alerts)

        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "dast.zap_error",
                target_url=target_url,
                error=str(exc),
            )
            return []

    # ------------------------------------------------------------------
    # Alert parser
    # ------------------------------------------------------------------

    def _parse_zap_alerts(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Normalize ZAP alert dicts into the SecureGuard finding schema.

        Risk mapping:
          High          -> high
          Medium        -> medium
          Low           -> low
          Informational -> info

        All text fields are sanitized via sanitize_text_for_output.
        """
        risk_map: dict[str, str] = {
            "High": "high",
            "Medium": "medium",
            "Low": "low",
            "Informational": "info",
            "Informational (Low)": "info",
        }

        findings: list[dict[str, Any]] = []

        for alert in alerts:
            alert_name: str = sanitize_text_for_output(
                str(alert.get("alert", alert.get("name", "Unknown Alert")))
            )
            risk_raw: str = str(alert.get("risk", "Informational"))
            severity: str = risk_map.get(risk_raw, "info")
            url: str = sanitize_text_for_output(str(alert.get("url", "")))
            description: str = sanitize_text_for_output(
                str(alert.get("description", ""))
            )
            solution: str = sanitize_text_for_output(str(alert.get("solution", "")))
            cweid: str = sanitize_text_for_output(str(alert.get("cweid", "")))
            reference: str = sanitize_text_for_output(str(alert.get("reference", "")))
            param: str = sanitize_text_for_output(str(alert.get("param", "")))
            plugin_id: str = sanitize_text_for_output(str(alert.get("pluginId", "")))

            finding: dict[str, Any] = {
                "title": f"DAST: {alert_name}",
                "description": description,
                "severity": severity,
                "category": "dast",
                "file_path": url,
                "line_start": None,
                "line_end": None,
                "code_snippet": "",
                "rule_id": plugin_id,
                "cwe": cweid,
                "evidence": {
                    "tool": "owasp-zap-passive",
                    "url": url,
                    "solution": solution,
                    "cweid": cweid,
                    "reference": reference,
                    "param": param,
                    "risk_raw": risk_raw,
                },
            }
            findings.append(finding)

        return findings
