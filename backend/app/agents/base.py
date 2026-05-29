"""
base.py — SecureGuard base agent module.

Defines shared dataclasses, enums, and the BaseAgent abstract class that all
specialized agents must extend.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Optional

import structlog


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class MergeNotAllowed(Exception):
    """Raised unconditionally to prevent any agent from merging code."""


class RepositoryNotAllowed(Exception):
    """Raised when a repository has not been allow-listed for scanning."""


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------

class AgentCapability(Enum):
    READ_CODE = "read_code"
    RUN_TOOLS = "run_tools"
    CALL_LLM = "call_llm"
    CREATE_BRANCH = "create_branch"
    CREATE_PR = "create_pr"
    SEND_NOTIFICATION = "send_notification"


# ---------------------------------------------------------------------------
# Dataclasses
# ---------------------------------------------------------------------------

@dataclass
class AgentContext:
    scan_id: str
    repo_id: str
    repo_path: str
    commit_sha: str
    branch: str
    languages: list[str]
    installation_id: int
    repo_full_name: str
    target_url: Optional[str] = None
    finding_id: Optional[str] = None
    policy: dict[str, Any] = field(default_factory=dict)


@dataclass
class AgentResult:
    agent_name: str
    success: bool
    findings: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


# ---------------------------------------------------------------------------
# Base agent
# ---------------------------------------------------------------------------

class BaseAgent:
    """Abstract base class for all SecureGuard agents."""

    AGENT_NAME: str = "base"
    CAPABILITIES: set[AgentCapability] = set()
    SYSTEM_PROMPT: str = ""

    def __init__(
        self,
        db: Any,
        llm_service: Optional[Any] = None,
        audit_service: Optional[Any] = None,
        settings: Optional[Any] = None,
    ) -> None:
        self.db = db
        self.llm_service = llm_service
        self.audit_service = audit_service
        self.settings = settings
        self.logger = structlog.get_logger().bind(agent=self.AGENT_NAME)

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def execute(self, context: AgentContext) -> AgentResult:
        """Execute the agent's main logic.  Must be overridden by subclasses."""
        raise NotImplementedError(
            f"Agent '{self.AGENT_NAME}' must implement execute()."
        )

    # ------------------------------------------------------------------
    # Audit helper
    # ------------------------------------------------------------------

    async def _audit_action(
        self,
        action: str,
        resource_id: str,
        details: dict[str, Any],
        result: str = "success",
    ) -> None:
        """Persist an audit log entry via the injected audit service."""
        if self.audit_service is None:
            self.logger.warning(
                "audit_service not configured; skipping audit",
                action=action,
                resource_id=resource_id,
            )
            return
        try:
            if callable(self.db):
                # self.db es una factory — abrir sesión efímera para el audit
                async with self.db() as _audit_session:
                    await self.audit_service.log(
                        db=_audit_session,
                        agent_name=self.AGENT_NAME,
                        action=action,
                        resource_type='agent',
                        resource_id=resource_id,
                        details=details,
                        result=result,
                    )
                    await _audit_session.commit()
            else:
                await self.audit_service.log(
                    db=self.db,
                    agent_name=self.AGENT_NAME,
                    action=action,
                    resource_type='agent',
                    resource_id=resource_id,
                    details=details,
                    result=result,
                )
        except Exception as exc:  # noqa: BLE001
            self.logger.error(
                "audit_log_failed",
                action=action,
                resource_id=resource_id,
                error=str(exc),
            )

    # ------------------------------------------------------------------
    # Subprocess helper
    # ------------------------------------------------------------------

    async def _run_subprocess(
        self,
        cmd: list[str],
        cwd: Optional[str] = None,
        timeout: int = 300,
    ) -> dict[str, Any]:
        """Run an external command safely (no shell=True) and return structured output.

        Returns a dict with keys:
            stdout   — decoded standard output
            stderr   — decoded standard error
            exit_code — integer return code (or -1 on timeout)
            timed_out — bool
        """
        self.logger.debug("subprocess.start", cmd=cmd[0], cwd=cwd)
        process = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            cwd=cwd,
        )
        timed_out = False
        try:
            stdout_bytes, stderr_bytes = await asyncio.wait_for(
                process.communicate(), timeout=timeout
            )
        except asyncio.TimeoutError:
            timed_out = True
            try:
                process.kill()
                await process.communicate()
            except Exception:  # noqa: BLE001
                pass
            self.logger.warning(
                "subprocess.timeout",
                cmd=cmd[0],
                timeout=timeout,
            )
            return {
                "stdout": "",
                "stderr": "",
                "exit_code": -1,
                "timed_out": True,
            }

        exit_code = process.returncode if process.returncode is not None else -1
        self.logger.debug(
            "subprocess.done",
            cmd=cmd[0],
            exit_code=exit_code,
            timed_out=timed_out,
        )
        return {
            "stdout": stdout_bytes.decode("utf-8", errors="replace"),
            "stderr": stderr_bytes.decode("utf-8", errors="replace"),
            "exit_code": exit_code,
            "timed_out": timed_out,
        }

    # ------------------------------------------------------------------
    # Safety net
    # ------------------------------------------------------------------

    def _ensure_no_merge(self) -> None:  # pragma: no cover
        """Safety net: calling this always raises MergeNotAllowed.

        No agent should ever merge code.  This method exists so that any
        accidental call site fails loudly at runtime.
        """
        raise MergeNotAllowed(
            f"Agent '{self.AGENT_NAME}' attempted a merge operation, which is "
            "strictly forbidden by the SecureGuard security policy."
        )
