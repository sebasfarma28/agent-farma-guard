"""
GovernanceAgent — last line of defense; evaluates policy compliance and blocks unsafe actions.

Constraints:
- NEVER authorizes merge operations (block_merge always raises MergeNotAllowed).
- Records EVERY decision in the audit log.
- Blocks any action that violates system constraints.
- No autonomous actions: CAPABILITIES is intentionally empty.
"""

from __future__ import annotations

import logging
from typing import Any

from app.agents.base import BaseAgent, AgentResult
from app.models.finding import Finding, FindingSeverity, FindingStatus
from app.core.exceptions import MergeNotAllowed, RepositoryNotAllowed, PolicyViolation

logger = logging.getLogger(__name__)

AGENT_NAME = "governance"
CAPABILITIES: set = set()


class GovernanceAgent(BaseAgent):
    AGENT_NAME = AGENT_NAME
    CAPABILITIES = CAPABILITIES

    SYSTEM_PROMPT = (
        "You are the governance agent — the last line of defense in the SecureGuard pipeline. "
        "Your responsibilities: "
        "(1) Evaluate every remediation action against the active security policy. "
        "(2) Record ALL decisions (allow, block, require-approval) in the audit trail. "
        "(3) Block any action that violates system constraints without exception. "
        "You MUST NEVER authorize a merge operation under any circumstances. "
        "When in doubt, require human approval."
    )

    # Maps FindingSeverity enum values to a human-readable risk level.
    SEVERITY_RISK_MAP: dict[str, str] = {
        FindingSeverity.CRITICAL.value: "CRITICAL_RISK",
        FindingSeverity.HIGH.value: "HIGH_RISK",
        FindingSeverity.MEDIUM.value: "MEDIUM_RISK",
        FindingSeverity.LOW.value: "LOW_RISK",
        FindingSeverity.INFO.value: "INFORMATIONAL",
    }

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def execute(self, context) -> AgentResult:
        await self._audit("governance.started", {"repo_path": str(context.repo_path)})
        return AgentResult(
            success=True,
            message="Governance phase completed.",
            metadata={},
        )

    # ------------------------------------------------------------------
    # Policy evaluation
    # ------------------------------------------------------------------

    async def evaluate_remediation(self, finding: Finding, policy: dict) -> dict:
        """
        Evaluate whether a remediation PR for *finding* may be auto-approved.

        Returns a dict with keys:
            decision        — "ALLOW" | "BLOCK" | "REQUIRE_APPROVAL"
            risk_level      — string from SEVERITY_RISK_MAP
            reason          — human-readable explanation
            rule_applied    — name of the policy rule that was triggered
            requires_human  — bool
        """
        severity_str = finding.severity.value.upper()
        risk_level = self.SEVERITY_RISK_MAP.get(
            finding.severity.value, "UNKNOWN_RISK"
        )

        # --- Rule 1: Secrets are NEVER auto-approved ---
        if getattr(finding, "category", None) == "secrets":
            decision = "REQUIRE_APPROVAL"
            reason = "Secret findings require mandatory human review before any action."
            rule_applied = "NO_AUTO_APPROVE_SECRETS"
            requires_human = True

        # --- Rule 2: Severities that explicitly require human approval per policy ---
        elif severity_str in [
            s.upper()
            for s in policy.get("require_human_approval_for", ["CRITICAL", "HIGH"])
        ]:
            decision = "REQUIRE_APPROVAL"
            reason = (
                f"Severity '{severity_str}' is listed in "
                "'require_human_approval_for' policy."
            )
            rule_applied = "POLICY_REQUIRE_HUMAN_APPROVAL"
            requires_human = True

        # --- Rule 3: Severities explicitly whitelisted for auto-approval ---
        elif severity_str in [
            s.upper()
            for s in policy.get("auto_approve_severities", ["LOW", "MEDIUM"])
        ]:
            decision = "ALLOW"
            reason = (
                f"Severity '{severity_str}' is listed in "
                "'auto_approve_severities' policy."
            )
            rule_applied = "POLICY_AUTO_APPROVE"
            requires_human = False

        # --- Default: block and require human (fail-safe) ---
        else:
            decision = "REQUIRE_APPROVAL"
            reason = (
                f"Severity '{severity_str}' is not covered by any explicit policy rule. "
                "Defaulting to human approval for safety."
            )
            rule_applied = "DEFAULT_SAFE_FALLBACK"
            requires_human = True

        result = {
            "decision": decision,
            "risk_level": risk_level,
            "reason": reason,
            "rule_applied": rule_applied,
            "requires_human": requires_human,
        }

        await self._audit(
            "governance.remediation_evaluated",
            {
                "finding_id": str(getattr(finding, "id", "unknown")),
                "severity": severity_str,
                "decision": decision,
                "rule_applied": rule_applied,
                "reason": reason,
            },
        )

        return result

    # ------------------------------------------------------------------
    # Repository access control
    # ------------------------------------------------------------------

    async def validate_repository_access(
        self, repo_full_name: str, allowed_repos: list
    ) -> bool:
        """
        Verify that *repo_full_name* is within the allowed repository list.

        Raises RepositoryNotAllowed if the repo is not permitted.
        Returns True when access is granted.
        """
        if allowed_repos and repo_full_name not in allowed_repos:
            await self._audit(
                "governance.blocked",
                {
                    "reason": "Repository not in allowed list",
                    "repo": repo_full_name,
                    "allowed_repos": allowed_repos,
                },
            )
            raise RepositoryNotAllowed(
                f"Repository '{repo_full_name}' is not in the allowed list."
            )

        await self._audit(
            "governance.repository_access_granted",
            {"repo": repo_full_name},
        )
        return True

    # ------------------------------------------------------------------
    # PR safety validation
    # ------------------------------------------------------------------

    async def validate_pr_creation(self, finding: Finding, diff: str) -> dict:
        """
        Ensure the remediation diff does not exceed safe size limits.

        Returns {"allowed": bool, "reason": str}.
        """
        lines = diff.splitlines()
        lines_changed = sum(
            1 for line in lines if line.startswith("+") or line.startswith("-")
        )
        files_changed = sum(
            1 for line in lines if line.startswith("diff --git")
        )

        if files_changed > 20:
            result = {
                "allowed": False,
                "reason": "More than 20 files modified",
            }
        elif lines_changed > 500:
            result = {
                "allowed": False,
                "reason": "More than 500 lines changed",
            }
        else:
            result = {
                "allowed": True,
                "reason": "Within safe limits",
            }

        await self._audit(
            "governance.pr_validation",
            {
                "finding_id": str(getattr(finding, "id", "unknown")),
                "files_changed": files_changed,
                "lines_changed": lines_changed,
                "allowed": result["allowed"],
                "reason": result["reason"],
            },
        )
        return result

    # ------------------------------------------------------------------
    # Merge guard
    # ------------------------------------------------------------------

    def block_merge(self) -> None:
        """
        Unconditionally block any merge operation.

        This method exists to make it impossible for any automated component
        to merge a PR without explicit human action on the Git hosting platform.
        It always raises MergeNotAllowed — there are no code paths that allow
        it to succeed.
        """
        raise MergeNotAllowed(
            "Merge operations are NEVER permitted through SecureGuard automation. "
            "A human engineer must review, approve, and merge the PR manually."
        )
