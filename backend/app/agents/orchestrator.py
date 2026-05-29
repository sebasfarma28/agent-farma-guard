"""
orchestrator.py — SecureGuard OrchestratorAgent.

Coordinates the full scan lifecycle: dispatches SAST, Secrets, and Dependency
agents in sequence, persists findings, and triggers governance-gated
remediations.

Security rules enforced here:
  - NEVER performs a merge (MergeNotAllowed is always raised if attempted).
  - NEVER sends complete files to the LLM (max 100 lines per snippet).
  - ALWAYS audits every significant action.
  - MAX_FINDINGS_PER_SCAN cap prevents resource exhaustion.
"""

from __future__ import annotations

import shutil
import tempfile
import uuid
from datetime import datetime, timezone
from typing import Any, Optional

import structlog
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .base import (
    AgentCapability,
    AgentContext,
    AgentResult,
    BaseAgent,
    MergeNotAllowed,
    RepositoryNotAllowed,
)

# ---------------------------------------------------------------------------
# Lazy imports: these modules are resolved at runtime to keep the module
# importable even when the full application stack is not installed.
# ---------------------------------------------------------------------------
# from app.models import Finding, RemediationTask, Repository, Scan
# from app.models.enums import RemediationStatus, ScanStatus
# from app.agents.sast_agent import SASTAgent
# from app.agents.secrets_agent import SecretsAgent
# from app.agents.dependencies_agent import DependenciesAgent
# from app.agents.governance_agent import GovernanceAgent
# from app.agents.remediation_agent import RemediationAgent
# from app.core.security import sanitize_text_for_output

MAX_FINDINGS_PER_SCAN = 1_000

# Language extension mapping used by _detect_languages
_EXT_TO_LANGUAGE: dict[str, str] = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rb": "ruby",
    ".java": "java",
    ".cs": "csharp",
    ".php": "php",
    ".rs": "rust",
    ".c": "c",
    ".cpp": "cpp",
    ".h": "c",
    ".hpp": "cpp",
    ".sh": "shell",
    ".bash": "shell",
    ".kt": "kotlin",
    ".swift": "swift",
}

_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}


class OrchestratorAgent(BaseAgent):
    """Top-level agent that drives the entire scan pipeline."""

    AGENT_NAME = "orchestrator"
    CAPABILITIES: set[AgentCapability] = {
        AgentCapability.READ_CODE,
        AgentCapability.RUN_TOOLS,
        AgentCapability.CALL_LLM,
        AgentCapability.CREATE_BRANCH,
        AgentCapability.CREATE_PR,
        AgentCapability.SEND_NOTIFICATION,
    }
    SYSTEM_PROMPT = """
You are the SecureGuard Orchestrator.

Your responsibilities:
1. Coordinate security analysis by dispatching specialized agents (SAST, Secrets,
   Dependencies) and collecting their findings.
2. Dispatch agents IN PARALLEL where safe; run governance + remediation per finding.
3. NEVER perform a merge under any circumstances — this is an absolute prohibition.
4. NEVER send complete files to the LLM.  Limit any code context to 100 lines maximum.
5. ALWAYS write an audit log entry before and after every significant action.
6. Sanitize all text that originates from repository content before storing or
   transmitting it.
7. Cap findings at MAX_FINDINGS_PER_SCAN to prevent resource exhaustion.
""".strip()

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def run(self, scan_id: str) -> None:
        """Main entry point.  Drives the complete scan lifecycle for *scan_id*."""
        from app.models import Finding, RemediationTask, Repository, Scan  # noqa: PLC0415
        from app.models.enums import ScanStatus  # noqa: PLC0415

        sandbox_path: Optional[str] = None

        try:
            # 1. Load Scan and Repository -----------------------------------
            async with self.db() as session:
                scan_row = (
                    await session.execute(select(Scan).where(Scan.id == scan_id))
                ).scalar_one_or_none()
                if scan_row is None:
                    raise ValueError(f"Scan {scan_id!r} not found.")

                repo_row = (
                    await session.execute(
                        select(Repository).where(Repository.id == scan_row.repo_id)
                    )
                ).scalar_one_or_none()
                if repo_row is None:
                    raise ValueError(
                        f"Repository for scan {scan_id!r} not found."
                    )

                # 2. Authorization check ------------------------------------
                if not repo_row.is_allowed:
                    raise RepositoryNotAllowed(
                        f"Repository {repo_row.full_name!r} is not in the allow-list."
                    )

                # 3. Transition to RUNNING ----------------------------------
                scan_row.status = ScanStatus.RUNNING
                scan_row.started_at = datetime.now(timezone.utc)
                await session.commit()

            # 4. Audit log --------------------------------------------------
            await self._audit_action(
                action="scan.started",
                resource_id=scan_id,
                details={
                    "repo": repo_row.full_name,
                    "commit": scan_row.commit_sha,
                    "branch": scan_row.branch,
                },
            )
            self.logger.info(
                "scan.started",
                scan_id=scan_id,
                repo=repo_row.full_name,
            )

            # 5. Prepare sandbox -------------------------------------------
            sandbox_path = tempfile.mkdtemp(prefix=f"secureguard_{scan_id}_")

            # 6. Detect languages ------------------------------------------
            # Clonar repo con autenticacion GitHub App
            try:
                import subprocess as _sp
                _token = ""
                if hasattr(self, "github") and self.github:
                    from app.models.organization import Organization as _Org
                    from sqlalchemy import select as _sel
                    async with self.db() as _s:
                        _org = (await _s.execute(_sel(_Org).where(_Org.id == repo_row.org_id))).scalar_one_or_none()
                    if _org and _org.github_installation_id:
                        try:
                            _token = await self.github.get_installation_token(_org.github_installation_id)
                        except Exception as _te:
                            self.logger.warning("get_token.failed", error=str(_te))
                if _token:
                    _auth_url = "https://x-access-token:" + _token + "@github.com/" + repo_row.full_name + ".git"
                else:
                    _auth_url = repo_row.clone_url or ("https://github.com/" + repo_row.full_name + ".git")
                _branch = scan_row.branch or repo_row.default_branch or "main"
                _r = _sp.run(
                    ["git", "clone", "--depth", "1", "--branch", _branch, _auth_url, sandbox_path],
                    capture_output=True, timeout=180,
                    env={"GIT_TERMINAL_PROMPT": "0", "HOME": "/tmp", "PATH": "/usr/bin:/bin:/usr/local/bin"})
                if _r.returncode != 0:
                    self.logger.error("clone.failed", stderr=_r.stderr.decode()[:300])
                else:
                    self.logger.info("clone.success", repo=repo_row.full_name)
            except Exception as _ce:
                self.logger.error("clone.exception", error=str(_ce))
            repo_path = sandbox_path
            languages = self._detect_languages(repo_path)
            self.logger.info("languages.detected", languages=languages)

            # 7. Build AgentContext ----------------------------------------
            context = AgentContext(
                scan_id=scan_id,
                repo_id=str(repo_row.id),
                repo_path=repo_path,
                commit_sha=scan_row.commit_sha or "",
                branch=scan_row.branch or "main",
                languages=languages,
                installation_id=0,
                repo_full_name=repo_row.full_name,
                policy=repo_row.settings or {},
            )

            # 8. Run analysis agents in sequence ---------------------------
            all_findings: list[dict[str, Any]] = []
            sast_result = await self._run_sast(context)
            all_findings.extend(sast_result.findings)

            secrets_result = await self._run_secrets(context)
            all_findings.extend(secrets_result.findings)

            deps_result = await self._run_dependencies(context)
            all_findings.extend(deps_result.findings)

            # 9. Persist findings ------------------------------------------
            async with self.db() as session:
                scan_obj = (
                    await session.execute(select(Scan).where(Scan.id == scan_id))
                ).scalar_one()
                repo_obj = (
                    await session.execute(
                        select(Repository).where(Repository.id == scan_row.repo_id)
                    )
                ).scalar_one()
                await self._persist_findings(all_findings, scan_obj, repo_obj, session)
                await session.commit()

            # 10. Coordinate remediations ----------------------------------
            async with self.db() as session:
                scan_obj = (
                    await session.execute(select(Scan).where(Scan.id == scan_id))
                ).scalar_one()
                repo_obj = (
                    await session.execute(
                        select(Repository).where(Repository.id == scan_row.repo_id)
                    )
                ).scalar_one()
                await self._coordinate_remediations(scan_obj, repo_obj, context, session)
                await session.commit()

            # 11. Mark scan COMPLETED --------------------------------------
            severity_counts = self._count_by_severity(all_findings)
            async with self.db() as session:
                scan_obj = (
                    await session.execute(select(Scan).where(Scan.id == scan_id))
                ).scalar_one()
                scan_obj.status = ScanStatus.COMPLETED
                scan_obj.completed_at = datetime.now(timezone.utc)
                scan_obj.findings_count = severity_counts
                await session.commit()

            # 12. Final audit ----------------------------------------------
            await self._audit_action(
                action="scan.completed",
                resource_id=scan_id,
                details={"severity_counts": severity_counts},
            )
            self.logger.info("scan.completed", scan_id=scan_id, **severity_counts)

        except Exception as exc:  # noqa: BLE001
            self.logger.exception("scan.failed", scan_id=scan_id, error=str(exc))
            await self._fail_scan_by_id(scan_id, str(exc))
            raise

        finally:
            # 13. Cleanup sandbox -----------------------------------------
            if sandbox_path:
                shutil.rmtree(sandbox_path, ignore_errors=True)

    # ------------------------------------------------------------------
    # Analysis sub-steps
    # ------------------------------------------------------------------

    async def _run_sast(self, context: AgentContext) -> AgentResult:
        from app.agents.sast_agent import SASTAgent  # noqa: PLC0415

        agent = SASTAgent(
            db=self.db,
            llm_service=self.llm_service,
            audit_service=self.audit_service,
            settings=self.settings,
        )
        return await agent.execute(context)

    async def _run_secrets(self, context: AgentContext) -> AgentResult:
        from app.agents.secrets_agent import SecretsAgent  # noqa: PLC0415

        agent = SecretsAgent(
            db=self.db,
            llm_service=self.llm_service,
            audit_service=self.audit_service,
            settings=self.settings,
        )
        return await agent.execute(context)

    async def _run_dependencies(self, context: AgentContext) -> AgentResult:
        from app.agents.dependencies_agent import DependenciesAgent  # noqa: PLC0415

        agent = DependenciesAgent(
            db=self.db,
            llm_service=self.llm_service,
            audit_service=self.audit_service,
            settings=self.settings,
        )
        return await agent.execute(context)

    # ------------------------------------------------------------------
    # Language detection
    # ------------------------------------------------------------------

    def _detect_languages(self, repo_path: str) -> list[str]:
        """Walk *repo_path* and infer programming languages from file extensions."""
        import os  # noqa: PLC0415

        language_counts: dict[str, int] = {}
        for dirpath, dirnames, filenames in os.walk(repo_path):
            # Prune skip directories in-place to avoid descending into them
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for filename in filenames:
                _, ext = os.path.splitext(filename.lower())
                lang = _EXT_TO_LANGUAGE.get(ext)
                if lang:
                    language_counts[lang] = language_counts.get(lang, 0) + 1

        # Return languages sorted by frequency (most common first)
        return sorted(language_counts, key=lambda l: language_counts[l], reverse=True)

    # ------------------------------------------------------------------
    # Persistence
    # ------------------------------------------------------------------

    async def _persist_findings(
        self,
        findings: list[dict[str, Any]],
        scan: Any,
        repo: Any,
        session: AsyncSession,
    ) -> None:
        """Insert Finding rows into the database, capped at MAX_FINDINGS_PER_SCAN."""
        from app.models import Finding  # noqa: PLC0415
        from app.core.security import sanitize_text_for_output  # noqa: PLC0415

        capped = findings[:MAX_FINDINGS_PER_SCAN]
        if len(findings) > MAX_FINDINGS_PER_SCAN:
            self.logger.warning(
                "findings.capped",
                original=len(findings),
                cap=MAX_FINDINGS_PER_SCAN,
            )

        for raw in capped:
            snippet = raw.get("code_snippet") or ""
            sanitized_snippet = sanitize_text_for_output(snippet)[:500]

            finding = Finding(
                id=str(uuid.uuid4()),
                scan_id=str(scan.id),
                repo_id=str(repo.id),
                title=sanitize_text_for_output(raw.get("title", "Untitled")),
                description=sanitize_text_for_output(raw.get("description", "")),
                severity=raw.get("severity", "info"),
                category=raw.get("category", "unknown"),
                file_path=raw.get("file_path", ""),
                line_start=raw.get("line_start"),
                line_end=raw.get("line_end"),
                code_snippet=sanitized_snippet,
                rule_id=raw.get("rule_id", ""),
                cwe=raw.get("cwe", ""),
                evidence=raw.get("evidence", ""),
                status="OPEN",
                created_at=datetime.now(timezone.utc),
            )
            session.add(finding)

        await self._audit_action(
            action="findings.persisted",
            resource_id=str(scan.id),
            details={"count": len(capped)},
        )

    # ------------------------------------------------------------------
    # Remediation coordination
    # ------------------------------------------------------------------

    async def _coordinate_remediations(
        self,
        scan: Any,
        repo: Any,
        context: AgentContext,
        session: AsyncSession,
    ) -> None:
        """For each OPEN finding, evaluate governance and optionally remediate."""
        from app.agents.governance_agent import GovernanceAgent  # noqa: PLC0415
        from app.agents.remediation_agent import RemediationAgent  # noqa: PLC0415
        from app.models import Finding, RemediationTask  # noqa: PLC0415

        governance_agent = GovernanceAgent(
            db=self.db,
            llm_service=self.llm_service,
            audit_service=self.audit_service,
            settings=self.settings,
        )
        remediation_agent = RemediationAgent(
            db=self.db,
            llm_service=self.llm_service,
            audit_service=self.audit_service,
            settings=self.settings,
        )

        open_findings = (
            await session.execute(
                select(Finding).where(
                    Finding.scan_id == str(scan.id),
                    Finding.status == "OPEN",
                )
            )
        ).scalars().all()

        for finding in open_findings:
            try:
                decision = await governance_agent.evaluate(finding, context)

                if decision == "ALLOW":
                    task = RemediationTask(
                        id=str(uuid.uuid4()),
                        finding_id=str(finding.id),
                        scan_id=str(scan.id),
                        status="APPROVED",
                        created_at=datetime.now(timezone.utc),
                    )
                    session.add(task)
                    await session.flush()

                    remediation_context = AgentContext(
                        scan_id=context.scan_id,
                        repo_id=context.repo_id,
                        repo_path=context.repo_path,
                        commit_sha=context.commit_sha,
                        branch=context.branch,
                        languages=context.languages,
                        installation_id=context.installation_id,
                        repo_full_name=context.repo_full_name,
                        target_url=context.target_url,
                        finding_id=str(finding.id),
                        policy=context.policy,
                    )
                    await remediation_agent.execute(remediation_context)

                elif decision == "REQUIRE_APPROVAL":
                    task = RemediationTask(
                        id=str(uuid.uuid4()),
                        finding_id=str(finding.id),
                        scan_id=str(scan.id),
                        status="AWAITING_APPROVAL",
                        created_at=datetime.now(timezone.utc),
                    )
                    session.add(task)

            except Exception as exc:  # noqa: BLE001
                self.logger.warning(
                    "remediation.skipped",
                    finding_id=str(finding.id),
                    error=str(exc),
                )

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _count_by_severity(self, findings: list[dict[str, Any]]) -> dict[str, int]:
        """Return a dict with counts per severity level."""
        counts: dict[str, int] = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0,
        }
        for f in findings:
            sev = str(f.get("severity", "info")).lower()
            if sev in counts:
                counts[sev] += 1
            else:
                counts["info"] += 1
        return counts

    async def _fail_scan(self, scan: Any, error: str) -> None:
        """Mark *scan* as FAILED and persist the error message."""
        from app.models.enums import ScanStatus  # noqa: PLC0415

        try:
            async with self.db() as session:
                from sqlalchemy import select as sa_select  # noqa: PLC0415
                from app.models import Scan  # noqa: PLC0415

                scan_obj = (
                    await session.execute(
                        sa_select(Scan).where(Scan.id == str(scan.id))
                    )
                ).scalar_one_or_none()
                if scan_obj:
                    scan_obj.status = ScanStatus.FAILED
                    scan_obj.error_message = error[:2000]
                    scan_obj.completed_at = datetime.now(timezone.utc)
                    await session.commit()

            await self._audit_action(
                action="scan.failed",
                resource_id=str(scan.id),
                details={"error": error[:500]},
                result="failure",
            )
        except Exception as inner_exc:  # noqa: BLE001
            self.logger.error(
                "fail_scan.error",
                scan_id=str(scan.id),
                error=str(inner_exc),
            )

    async def _fail_scan_by_id(self, scan_id: str, error: str) -> None:
        """Convenience wrapper when only the scan ID is available."""
        from app.models import Scan  # noqa: PLC0415
        from app.models.enums import ScanStatus  # noqa: PLC0415

        try:
            async with self.db() as session:
                scan_obj = (
                    await session.execute(select(Scan).where(Scan.id == scan_id))
                ).scalar_one_or_none()
                if scan_obj:
                    scan_obj.status = ScanStatus.FAILED
                    scan_obj.error_message = error[:2000]
                    scan_obj.completed_at = datetime.now(timezone.utc)
                    await session.commit()

            await self._audit_action(
                action="scan.failed",
                resource_id=scan_id,
                details={"error": error[:500]},
                result="failure",
            )
        except Exception as inner_exc:  # noqa: BLE001
            self.logger.error(
                "fail_scan_by_id.error",
                scan_id=scan_id,
                error=str(inner_exc),
            )

    # Safety net: merging is unconditionally forbidden
    def merge(self, *args: Any, **kwargs: Any) -> None:  # pragma: no cover
        self._ensure_no_merge()
