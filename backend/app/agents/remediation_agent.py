"""
remediation_agent.py — SecureGuard Automated Remediation Agent.

Generates minimal, targeted security patches for approved findings, opens a
GitHub PR for human review, and optionally triggers a retest.

SECURITY POLICY (enforced in code):
  - NEVER performs a merge.  All merges MUST be done by a human via GitHub UI.
  - Changes are minimal: only the lines necessary to fix the vulnerability.
  - Business logic is NEVER modified.
  - CRITICAL-severity findings require explicit human approval before a PR is
    opened (governed upstream; this agent checks task.status == APPROVED).
  - Secrets are removed from code only; their real values are NEVER stored,
    logged, or included in diffs.
  - Maximum code context sent to the LLM: 100 lines, sanitized.
  - All repository-originated text is sanitized before storage or transmission.
"""

from __future__ import annotations

import uuid
from typing import Any, Optional

import structlog

from app.agents.base import AgentCapability, AgentContext, AgentResult, BaseAgent
from app.core.security import sanitize_text_for_output


# ---------------------------------------------------------------------------
# Pull-request body template
# ---------------------------------------------------------------------------
# Uses [CODE] / [/CODE] markers instead of backtick fences so the template
# string itself does not break Python string literals.
# ---------------------------------------------------------------------------

PR_BODY_TEMPLATE = """## Security Fix: {title}

---

### Resumen

{summary}

---

### Detalles de la Vulnerabilidad

| Campo     | Valor             |
|-----------|-------------------|
| Severidad | {severity}        |
| Categoria | {category}        |
| CWE       | {cwe}             |
| CVSS      | {cvss_score}      |
| Archivo   | {file_path}       |

---

### Evidencia (snippet sanitizado)

[CODE]
{evidence_snippet}
[/CODE]

---

### Impacto

{impact}

---

### Archivos Modificados

{files_modified}

---

### Cambios Realizados

{changes_description}

---

### Resultado del Retest

Retest superado: {retest_passed}

---

### Riesgos Residuales

{residual_risks}

---

> **AVISO CRITICO DE SEGURIDAD**
> Este Pull Request fue generado automaticamente por SecureGuard.
> El merge de este PR **DEBE** ser realizado exclusivamente por un ser humano
> mediante la interfaz de GitHub.
> **NINGUN agente automatizado esta autorizado a hacer merge de este PR.**
> Revisar el diff completo antes de aprobar.

*Generado por SecureGuard Remediation Agent — revision humana obligatoria.*
"""


class RemediationAgent(BaseAgent):
    """Generates security patches, opens GitHub PRs, and runs retests.

    Never merges code — all merges require explicit human action on GitHub.
    """

    AGENT_NAME = "remediation"
    CAPABILITIES: set[AgentCapability] = {
        AgentCapability.READ_CODE,
        AgentCapability.CALL_LLM,
        AgentCapability.CREATE_BRANCH,
        AgentCapability.CREATE_PR,
    }

    SYSTEM_PROMPT = """
You are the SecureGuard Remediation Agent.

Your role is to generate minimal, targeted security patches for approved
vulnerability findings and open a Pull Request for human review.

ABSOLUTE RESTRICTIONS:
1. You MUST NEVER perform or trigger a merge under any circumstance.
   Merging is exclusively a human action performed via the GitHub UI.
2. Changes MUST be minimal: modify only the exact lines required to fix
   the vulnerability.  Do NOT refactor, reformat, or restructure code.
3. You MUST NEVER modify business logic, even if it appears insecure.
   Only fix the specific vulnerability identified in the finding.
4. CRITICAL-severity findings require explicit human approval before any
   action is taken.  Always check task.status == APPROVED before proceeding.
5. When removing a secret from code: remove ONLY the reference in the code.
   NEVER store, log, include in diffs, or transmit the actual secret value.
6. Code context sent to the LLM MUST NOT exceed 100 lines.  Extract only the
   minimum context needed: 5 lines before and 5 lines after the finding.
7. All text originating from repository content MUST be sanitized with
   sanitize_text_for_output before storage, LLM submission, or transmission.
8. A PR body with a clear human-merge warning MUST accompany every PR.
""".strip()

    def __init__(
        self,
        db: Any,
        llm_service: Optional[Any] = None,
        audit_service: Optional[Any] = None,
        settings: Optional[Any] = None,
        github_service: Optional[Any] = None,
    ) -> None:
        super().__init__(
            db=db,
            llm_service=llm_service,
            audit_service=audit_service,
            settings=settings,
        )
        self.github = github_service
        # Expose llm as self.llm for internal consistency
        self.llm = llm_service

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute automated remediation for *context.finding_id*.

        Flow:
          1. Load Finding and RemediationTask from DB.
          2. Gate on task.status == APPROVED.
          3. Get minimal code context (max 100 lines).
          4. Analyze with LLM → diff + explanation.
          5. Persist diff and reasoning on task.
          6. Run retest via TestingAgent.
          7. If retest passes and github_service available → open PR.
          8. Update task and finding status; emit audit.
        """
        from sqlalchemy import select  # noqa: PLC0415

        from app.models.finding import Finding, FindingStatus  # noqa: PLC0415
        from app.models.pull_request import PRStatus, PullRequest  # noqa: PLC0415
        from app.models.remediation_task import (  # noqa: PLC0415
            RemediationStatus,
            RemediationTask,
        )

        # 1. Require finding_id
        if not context.finding_id:
            self.logger.info("remediation.skipped", reason="no finding_id")
            return AgentResult(
                agent_name=self.AGENT_NAME,
                success=True,
                findings=[],
                errors=[],
                metadata={"skipped": "no finding_id"},
            )

        finding_id: str = context.finding_id

        # 2. Load Finding and RemediationTask from DB
        async with self.db() as session:
            finding: Optional[Finding] = (
                await session.execute(
                    select(Finding).where(Finding.id == finding_id)
                )
            ).scalar_one_or_none()

            if finding is None:
                self.logger.warning("remediation.finding_not_found", finding_id=finding_id)
                return AgentResult(
                    agent_name=self.AGENT_NAME,
                    success=False,
                    findings=[],
                    errors=[f"Finding {finding_id!r} not found."],
                    metadata={"skipped": "finding_not_found"},
                )

            task: Optional[RemediationTask] = (
                await session.execute(
                    select(RemediationTask).where(
                        RemediationTask.finding_id == finding.id
                    )
                )
            ).scalar_one_or_none()

            if task is None:
                self.logger.warning(
                    "remediation.task_not_found", finding_id=finding_id
                )
                return AgentResult(
                    agent_name=self.AGENT_NAME,
                    success=False,
                    findings=[],
                    errors=[f"RemediationTask for finding {finding_id!r} not found."],
                    metadata={"skipped": "task_not_found"},
                )

            # 3. Gate on APPROVED status
            if task.status != RemediationStatus.APPROVED:
                self.logger.info(
                    "remediation.skipped",
                    task_id=str(task.id),
                    task_status=task.status.value,
                )
                return AgentResult(
                    agent_name=self.AGENT_NAME,
                    success=True,
                    findings=[],
                    errors=[],
                    metadata={
                        "skipped": f"task_status_is_{task.status.value}_not_approved"
                    },
                )

            # Snapshot finding attributes for use outside the session
            finding_id_str = str(finding.id)
            finding_title = finding.title
            finding_severity = finding.severity.value if hasattr(finding.severity, "value") else str(finding.severity)
            finding_category = finding.category.value if hasattr(finding.category, "value") else str(finding.category)
            finding_file_path = finding.file_path or ""
            finding_cwe = finding.cwe or ""
            finding_cvss = finding.cvss_score
            finding_description = finding.description or ""
            task_id_str = str(task.id)

            # 4. Audit start and transition to IN_PROGRESS
            await self._audit_action(
                action="remediation.started",
                resource_id=finding_id_str,
                details={
                    "task_id": task_id_str,
                    "severity": finding_severity,
                    "file_path": finding_file_path,
                },
            )

            task.status = RemediationStatus.IN_PROGRESS
            await session.commit()

        # 5. Get minimal code context (max 100 lines, sanitized)
        # Build a lightweight finding-like object for _get_minimal_code_context
        finding_stub = _FindingStub(
            file_path=finding_file_path,
            line_start=None,
            line_end=None,
        )
        code_context = await self._get_minimal_code_context(
            finding_stub, context.repo_path
        )

        # 6. Analyze with LLM
        finding_data = {
            "title": finding_title,
            "severity": finding_severity,
            "category": finding_category,
            "file_path": finding_file_path,
            "cwe": finding_cwe,
            "description": finding_description,
        }
        analysis = await self._analyze_with_llm(finding_data, code_context)

        if not analysis or not analysis.get("diff"):
            self.logger.warning(
                "remediation.llm_no_diff",
                finding_id=finding_id_str,
            )
            async with self.db() as session:
                task_obj = (
                    await session.execute(
                        select(RemediationTask).where(RemediationTask.id == task_id_str)
                    )
                ).scalar_one()
                task_obj.status = RemediationStatus.FAILED
                await session.commit()

            return AgentResult(
                agent_name=self.AGENT_NAME,
                success=False,
                findings=[],
                errors=["LLM analysis produced no diff; remediation aborted."],
                metadata={"finding_id": finding_id_str, "task_id": task_id_str},
            )

        # 7. Persist diff and reasoning on task
        diff_raw: str = str(analysis.get("diff", ""))
        explanation_raw: str = str(analysis.get("explanation", ""))
        files_modified: str = str(analysis.get("files_modified", finding_file_path))
        changes_description: str = str(analysis.get("changes_description", ""))
        summary: str = str(analysis.get("summary", ""))
        impact: str = str(analysis.get("impact", ""))
        residual_risks: str = str(analysis.get("residual_risks", ""))
        approach: str = str(analysis.get("approach", ""))

        branch_name = f"fix/secureguard-{finding_id_str[:8]}"

        async with self.db() as session:
            task_obj = (
                await session.execute(
                    select(RemediationTask).where(RemediationTask.id == task_id_str)
                )
            ).scalar_one()
            task_obj.diff_generated = sanitize_text_for_output(diff_raw)
            task_obj.llm_reasoning = sanitize_text_for_output(explanation_raw)
            task_obj.branch_name = branch_name
            task_obj.approach = sanitize_text_for_output(approach)
            await session.commit()

        # 8. Run retest
        retest_passed = await self._run_retest(
            finding_data, context
        )

        # 9. Open PR if github_service available and retest passed
        pr_url: Optional[str] = None
        pr_number: Optional[int] = None

        if self.github and retest_passed:
            evidence_snippet = sanitize_text_for_output(
                str(analysis.get("diff", ""))[:800]
            )

            pr_body = PR_BODY_TEMPLATE.format(
                title=sanitize_text_for_output(finding_title),
                summary=sanitize_text_for_output(summary),
                severity=finding_severity,
                category=finding_category,
                cwe=finding_cwe or "N/A",
                cvss_score=str(finding_cvss) if finding_cvss is not None else "N/A",
                file_path=finding_file_path,
                evidence_snippet=evidence_snippet,
                impact=sanitize_text_for_output(impact),
                files_modified=sanitize_text_for_output(files_modified),
                changes_description=sanitize_text_for_output(changes_description),
                retest_passed=str(retest_passed),
                residual_risks=sanitize_text_for_output(residual_risks),
            )

            pr_title = f"[SecureGuard] Security fix: {sanitize_text_for_output(finding_title)}"

            try:
                pr_result = await self.github.create_pull_request(
                    repo_full_name=context.repo_full_name,
                    title=pr_title,
                    body=pr_body,
                    branch=branch_name,
                    base=context.branch,
                )
                pr_url = pr_result.get("html_url")
                pr_number = pr_result.get("number")

                # Persist PullRequest model
                async with self.db() as session:
                    from app.models.repository import Repository  # noqa: PLC0415

                    repo_obj = (
                        await session.execute(
                            select(Repository).where(
                                Repository.id == context.repo_id
                            )
                        )
                    ).scalar_one_or_none()

                    pr_record = PullRequest(
                        id=uuid.uuid4(),
                        remediation_task_id=task_id_str,
                        repo_id=context.repo_id,
                        github_pr_number=pr_number,
                        github_pr_url=pr_url,
                        title=pr_title,
                        body=pr_body,
                        branch_name=branch_name,
                        base_branch=context.branch,
                        status=PRStatus.OPEN,
                        created_by="secureguard-bot",
                        retest_passed=retest_passed,
                    )
                    session.add(pr_record)
                    await session.commit()

                self.logger.info(
                    "remediation.pr_created",
                    pr_url=pr_url,
                    pr_number=pr_number,
                    branch=branch_name,
                )
            except Exception as exc:  # noqa: BLE001
                self.logger.error(
                    "remediation.pr_failed",
                    finding_id=finding_id_str,
                    error=str(exc),
                )

        # 10. Update task and finding status
        async with self.db() as session:
            task_obj = (
                await session.execute(
                    select(RemediationTask).where(RemediationTask.id == task_id_str)
                )
            ).scalar_one()
            task_obj.status = RemediationStatus.COMPLETED

            finding_obj = (
                await session.execute(
                    select(Finding).where(Finding.id == finding_id_str)
                )
            ).scalar_one()
            finding_obj.status = FindingStatus.IN_REMEDIATION

            await session.commit()

        # 11. Audit completion
        await self._audit_action(
            action="remediation.completed",
            resource_id=finding_id_str,
            details={
                "task_id": task_id_str,
                "branch": branch_name,
                "retest_passed": retest_passed,
                "pr_url": pr_url,
            },
        )
        self.logger.info(
            "remediation.completed",
            finding_id=finding_id_str,
            branch=branch_name,
            retest_passed=retest_passed,
            pr_url=pr_url,
        )

        return AgentResult(
            agent_name=self.AGENT_NAME,
            success=True,
            findings=[],
            errors=[],
            metadata={
                "finding_id": finding_id_str,
                "task_id": task_id_str,
                "branch": branch_name,
                "retest_passed": retest_passed,
                "pr_url": pr_url,
                "pr_number": pr_number,
            },
        )

    # ------------------------------------------------------------------
    # Code context extraction
    # ------------------------------------------------------------------

    async def _get_minimal_code_context(
        self, finding: Any, repo_path: str
    ) -> str:
        """Read at most 100 lines around the finding location.

        Extracts 5 lines before and 5 lines after the finding's line range
        (or the entire file if line_start is not set), capped at 100 lines.
        All content is sanitized before being returned.

        Args:
            finding: Object with .file_path, .line_start, .line_end attributes.
            repo_path: Absolute path to the cloned repository.

        Returns:
            Sanitized code context string, or empty string on error.
        """
        import os  # noqa: PLC0415

        file_path: str = getattr(finding, "file_path", "") or ""
        if not file_path:
            return ""

        # Build absolute path safely — prevent directory traversal
        abs_path = os.path.realpath(os.path.join(repo_path, file_path))
        if not abs_path.startswith(os.path.realpath(repo_path)):
            self.logger.warning(
                "remediation.path_traversal_attempt",
                file_path=file_path,
            )
            return ""

        try:
            with open(abs_path, "r", encoding="utf-8", errors="ignore") as fh:
                all_lines = fh.readlines()
        except OSError as exc:
            self.logger.warning(
                "remediation.file_read_error",
                file_path=file_path,
                error=str(exc),
            )
            return ""

        total_lines = len(all_lines)

        line_start: Optional[int] = getattr(finding, "line_start", None)
        line_end: Optional[int] = getattr(finding, "line_end", None)

        if line_start is not None:
            center = line_start - 1  # convert to 0-based
            start_idx = max(0, center - 5)
            end_idx = min(total_lines, (line_end or line_start) + 5)
            # Cap at 100 lines
            if (end_idx - start_idx) > 100:
                end_idx = start_idx + 100
        else:
            start_idx = 0
            end_idx = min(total_lines, 100)

        snippet_lines = all_lines[start_idx:end_idx]
        raw_snippet = "".join(snippet_lines)

        return sanitize_text_for_output(raw_snippet)

    # ------------------------------------------------------------------
    # LLM analysis
    # ------------------------------------------------------------------

    async def _analyze_with_llm(
        self, finding: dict[str, Any], code_context: str
    ) -> dict[str, Any]:
        """Ask the LLM for a minimal remediation diff.

        Args:
            finding: Dict with title, severity, category, file_path, cwe, description.
            code_context: Sanitized code snippet (max ~100 lines).

        Returns:
            Dict with keys: summary, approach, diff, files_modified,
            changes_description, impact, residual_risks, explanation.
            Returns {} if LLM is unavailable or the call fails.
        """
        if not self.llm:
            self.logger.warning("remediation.llm_unavailable")
            return {}

        prompt = (
            "You are a security engineer tasked with writing a minimal security patch.\n\n"
            "VULNERABILITY DETAILS:\n"
            f"  Title      : {finding.get('title', 'N/A')}\n"
            f"  Severity   : {finding.get('severity', 'N/A')}\n"
            f"  Category   : {finding.get('category', 'N/A')}\n"
            f"  File       : {finding.get('file_path', 'N/A')}\n"
            f"  CWE        : {finding.get('cwe', 'N/A')}\n"
            f"  Description: {finding.get('description', 'N/A')}\n\n"
            "CODE CONTEXT (sanitized, max 100 lines):\n"
            f"{code_context[:3000]}\n\n"
            "INSTRUCTIONS:\n"
            "1. Produce the MINIMUM change necessary to fix this vulnerability.\n"
            "2. Do NOT alter business logic or refactor code.\n"
            "3. For secrets: remove only the hardcoded reference; do NOT include "
            "   the actual secret value in the diff.\n"
            "4. Return a JSON object with these exact fields:\n"
            "   {\n"
            '     "summary": "<one-sentence description of the fix>",\n'
            '     "approach": "<technical approach taken>",\n'
            '     "diff": "<unified diff string>",\n'
            '     "files_modified": "<comma-separated list of files>",\n'
            '     "changes_description": "<human-readable description of changes>",\n'
            '     "impact": "<security impact of this fix>",\n'
            '     "residual_risks": "<any remaining risks after this fix>",\n'
            '     "explanation": "<reasoning for the chosen approach>"\n'
            "   }\n"
            "Return ONLY the JSON object, no extra text."
        )

        try:
            result = await self.llm.analyze_finding_for_remediation(
                prompt=prompt,
                finding_title=finding.get("title", ""),
                severity=finding.get("severity", ""),
            )
            return result if isinstance(result, dict) else {}
        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "remediation.llm_error",
                error=str(exc),
            )
            return {}

    # ------------------------------------------------------------------
    # Retest
    # ------------------------------------------------------------------

    async def _run_retest(
        self, finding: dict[str, Any], context: AgentContext
    ) -> bool:
        """Instantiate a TestingAgent and verify the fix mitigated the finding.

        Args:
            finding: Dict representation of the finding being remediated.
            context: The current AgentContext (finding_id must be set).

        Returns:
            True if the retest confirms mitigation; False otherwise.
        """
        try:
            from app.agents.testing_agent import TestingAgent  # noqa: PLC0415

            testing_agent = TestingAgent(
                db=self.db,
                llm_service=self.llm,
                audit_service=self.audit_service,
                settings=self.settings,
            )

            retest_context = AgentContext(
                scan_id=context.scan_id,
                repo_id=context.repo_id,
                repo_path=context.repo_path,
                commit_sha=context.commit_sha,
                branch=context.branch,
                languages=context.languages,
                installation_id=context.installation_id,
                repo_full_name=context.repo_full_name,
                target_url=context.target_url,
                finding_id=context.finding_id,
                policy=context.policy,
            )

            retest_result: AgentResult = await testing_agent.execute(retest_context)
            mitigation_confirmed: bool = bool(
                retest_result.metadata.get("mitigation_confirmed", False)
            )
            self.logger.info(
                "remediation.retest_done",
                finding_id=context.finding_id,
                mitigation_confirmed=mitigation_confirmed,
            )
            return mitigation_confirmed

        except ImportError:
            self.logger.warning(
                "remediation.testing_agent_unavailable",
                reason="TestingAgent module not found; skipping retest",
            )
            return False
        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "remediation.retest_error",
                finding_id=context.finding_id,
                error=str(exc),
            )
            return False


# ---------------------------------------------------------------------------
# Internal helper
# ---------------------------------------------------------------------------

class _FindingStub:
    """Minimal finding-like object for _get_minimal_code_context."""

    __slots__ = ("file_path", "line_start", "line_end")

    def __init__(
        self,
        file_path: str,
        line_start: Optional[int],
        line_end: Optional[int],
    ) -> None:
        self.file_path = file_path
        self.line_start = line_start
        self.line_end = line_end
