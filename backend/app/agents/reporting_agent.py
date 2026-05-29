"""
ReportingAgent — formats and dispatches security notifications via Slack.

Constraints:
- NEVER include secret values in any message.
- NEVER include full file contents in any message.
- Every message that involves a PR MUST include an explicit human-merge instruction.
"""

from __future__ import annotations

import logging
from typing import Any, Optional

from app.agents.base import BaseAgent, AgentResult
from app.agents.capabilities import Capability

logger = logging.getLogger(__name__)

AGENT_NAME = "reporting"
CAPABILITIES = {Capability.SEND_NOTIFICATION}

# Severity -> emoji mapping
_SEVERITY_EMOJI = {
    "critical": ":rotating_light:",
    "high": ":red_circle:",
    "medium": ":large_yellow_circle:",
    "low": ":large_blue_circle:",
    "info": ":white_circle:",
}

_HUMAN_MERGE_NOTICE = (
    ":warning: *ACCION REQUERIDA:* Este PR debe ser revisado y aprobado por un "
    "ingeniero humano antes de hacer merge. NO fusionar de forma automatizada."
)


class ReportingAgent(BaseAgent):
    AGENT_NAME = AGENT_NAME
    CAPABILITIES = CAPABILITIES

    SYSTEM_PROMPT = (
        "You are a security reporting agent. "
        "Your job is to communicate security findings and remediation outcomes clearly "
        "to the engineering team. "
        "Rules you MUST NEVER break: "
        "- Never include actual secret values (tokens, passwords, keys) in any message. "
        "- Never paste the full contents of any file in a message. "
        "- Every message that references a pull request MUST contain an explicit instruction "
        "  that a human engineer must review and approve the PR before merging."
    )

    def __init__(self, *args: Any, slack_service=None, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.slack_service = slack_service

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def execute(self, context) -> AgentResult:
        await self._audit("reporting.started", {"repo_path": str(context.repo_path)})
        return AgentResult(success=True, message="Reporting phase completed.", metadata={})

    # ------------------------------------------------------------------
    # Slack message formatters
    # ------------------------------------------------------------------

    def format_scan_summary_slack(
        self,
        scan: dict,
        findings_count: dict,
        pr_count: int,
        dashboard_url: str,
    ) -> str:
        """Return a Slack-formatted scan summary block."""
        critical = findings_count.get("critical", 0)
        high = findings_count.get("high", 0)
        medium = findings_count.get("medium", 0)
        low = findings_count.get("low", 0)
        total = critical + high + medium + low

        repo = scan.get("repository", "unknown/repo")
        scan_id = scan.get("id", "N/A")

        severity_lines = (
            f"{_SEVERITY_EMOJI['critical']} *Criticos:* {critical}   "
            f"{_SEVERITY_EMOJI['high']} *Altos:* {high}   "
            f"{_SEVERITY_EMOJI['medium']} *Medios:* {medium}   "
            f"{_SEVERITY_EMOJI['low']} *Bajos:* {low}"
        )

        return (
            f":shield: *SecureGuard — Resumen de Escaneo*\n"
            f">*Repositorio:* `{repo}`   |   *Scan ID:* `{scan_id}`\n"
            f">*Findings totales:* {total}   |   *PRs generados:* {pr_count}\n"
            f">{severity_lines}\n"
            f">:link: <{dashboard_url}|Ver dashboard completo>"
        )

    def format_critical_finding_slack(self, finding: dict, pr_url: str) -> str:
        """Return a Slack alert for a single CRITICAL finding."""
        title = finding.get("title", "Finding desconocido")
        file_path = finding.get("file_path", "archivo desconocido")
        rule_id = finding.get("rule_id", "N/A")

        return (
            f"{_SEVERITY_EMOJI['critical']} *[CRITICO] SecureGuard — Vulnerabilidad Detectada*\n"
            f">*Finding:* {title}\n"
            f">*Archivo:* `{file_path}`\n"
            f">*Regla:* `{rule_id}`\n"
            f">:hammer_and_wrench: <{pr_url}|Ver PR de remediacion>\n\n"
            f"{_HUMAN_MERGE_NOTICE}"
        )

    def format_secret_detected_slack(
        self,
        secret_type: str,
        file_path: str,
        pr_url: str,
    ) -> str:
        """Return an urgent Slack alert for a detected secret (value is NEVER included)."""
        return (
            f":sos: *[URGENTE] SecureGuard — Secreto Expuesto*\n"
            f">*Tipo de secreto:* `{secret_type}` _(el valor NO se incluye en este mensaje)_\n"
            f">*Archivo comprometido:* `{file_path}`\n"
            f">:rotating_light: *ROTAR INMEDIATAMENTE* las credenciales de tipo `{secret_type}`.\n"
            f">:hammer_and_wrench: <{pr_url}|Ver PR de remediacion>\n\n"
            f"{_HUMAN_MERGE_NOTICE}"
        )

    def format_retest_passed_slack(
        self,
        finding_title: str,
        severity: str,
        pr_number: int,
        pr_url: str,
    ) -> str:
        """Return a Slack notification confirming a finding has been mitigated."""
        emoji = _SEVERITY_EMOJI.get(severity.lower(), ":white_circle:")
        return (
            f":white_check_mark: *SecureGuard — Retest Exitoso*\n"
            f">{emoji} *Finding mitigado:* {finding_title} _(severidad: {severity.upper()})_\n"
            f">*PR #:* <{pr_url}|#{pr_number}> — la remediacion paso el retest de seguridad.\n\n"
            f"{_HUMAN_MERGE_NOTICE}"
        )
