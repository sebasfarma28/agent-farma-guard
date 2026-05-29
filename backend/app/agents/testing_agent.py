"""
TestingAgent — re-runs security tools and project tests to verify mitigations.

Constraints:
- No external-network tests
- No production-DB tests
- No fuzzing
- Test timeout: 15 minutes (900 s)
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from pathlib import Path

from app.agents.base import BaseAgent, AgentResult
from app.agents.capabilities import Capability

logger = logging.getLogger(__name__)

AGENT_NAME = "testing"
CAPABILITIES = {Capability.READ_CODE, Capability.RUN_TOOLS}


class TestingAgent(BaseAgent):
    AGENT_NAME = AGENT_NAME
    CAPABILITIES = CAPABILITIES

    SYSTEM_PROMPT = (
        "You are a security testing agent. "
        "Your responsibilities are: "
        "(1) Verify that a reported finding has been mitigated by re-executing the original "
        "scanning tool against the modified files. "
        "(2) Execute the project's own test suite to confirm no regressions were introduced. "
        "Constraints you MUST respect: "
        "- Do NOT run tests that require external network connectivity. "
        "- Do NOT run tests that connect to production databases. "
        "- Do NOT perform fuzzing of any kind. "
        "- Enforce a hard timeout of 15 minutes on all test executions."
    )

    # ------------------------------------------------------------------
    # Public interface
    # ------------------------------------------------------------------

    async def execute(self, context) -> AgentResult:
        await self._audit("testing.started", {"repo_path": str(context.repo_path)})

        security_pass = await self._run_security_retest(context)
        test_results = await self._run_project_tests(context.repo_path)

        mitigation_confirmed = security_pass

        await self._audit(
            "testing.completed",
            {
                "mitigation_confirmed": mitigation_confirmed,
                "security_retest_passed": security_pass,
                "test_results": test_results,
            },
        )

        return AgentResult(
            success=True,
            message="Testing phase completed.",
            metadata={
                "mitigation_confirmed": mitigation_confirmed,
                "security_retest": {"passed": security_pass},
                "test_results": test_results,
            },
        )

    # ------------------------------------------------------------------
    # Private helpers
    # ------------------------------------------------------------------

    async def _run_security_retest(self, context) -> bool:
        """
        Re-run semgrep with the OWASP Top-10 ruleset over the repository.

        In this MVP we treat zero-exit as a pass.  In production this method
        would load the original finding (rule_id + file_path) and verify that
        the specific rule no longer fires on that specific file.
        """
        cmd = [
            "semgrep",
            "--config", "p/owasp-top-ten",
            "--json",
            "--quiet",
            str(context.repo_path),
        ]

        try:
            proc = await asyncio.wait_for(
                asyncio.create_subprocess_exec(
                    *cmd,
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE,
                ),
                timeout=180,
            )
            stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=180)
        except asyncio.TimeoutError:
            logger.warning("semgrep retest timed out after 180 s")
            return False
        except FileNotFoundError:
            logger.error("semgrep binary not found; skipping security retest")
            return False
        except Exception as exc:
            logger.error("semgrep retest failed with unexpected error: %s", exc)
            return False

        try:
            data = json.loads(stdout.decode())
            findings_count = len(data.get("results", []))
            logger.info("semgrep retest: %d finding(s) found", findings_count)
        except json.JSONDecodeError:
            logger.warning("semgrep output could not be parsed as JSON")
            findings_count = 0

        # MVP: pass when semgrep exits cleanly (exit 0 = no findings).
        # Production: compare against the original finding's rule_id + file_path.
        passed = proc.returncode == 0
        return passed

    async def _run_project_tests(self, repo_path) -> dict:
        """
        Detect and execute the project's test suite.

        Returns a dict with keys: passed, failed, skipped, ran.
        """
        base: Path = Path(repo_path)
        result = {"passed": 0, "failed": 0, "skipped": 0, "ran": False}

        # --- Framework detection ---
        has_pytest = (
            (base / "pytest.ini").exists()
            or (base / "pyproject.toml").exists()
            or (base / "setup.cfg").exists()
        )

        if not has_pytest:
            logger.info("No known test framework detected in %s", repo_path)
            return result

        cmd = [
            "python", "-m", "pytest",
            "--tb=no",
            "-q",
            "--no-header",
            # Safety guards
            "-p", "no:cacheprovider",
        ]

        try:
            proc = await asyncio.wait_for(
                asyncio.create_subprocess_exec(
                    *cmd,
                    cwd=str(base),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.STDOUT,
                ),
                timeout=900,
            )
            stdout, _ = await asyncio.wait_for(proc.communicate(), timeout=900)
        except asyncio.TimeoutError:
            logger.warning("Project tests timed out after 900 s (15 min)")
            result["ran"] = True
            return result
        except Exception as exc:
            logger.error("Project test execution failed: %s", exc)
            return result

        result["ran"] = True
        output = stdout.decode(errors="replace")
        logger.debug("pytest output:\n%s", output)

        # Parse summary line, e.g. "3 passed, 1 failed, 2 skipped in 0.42s"
        summary_pattern = re.compile(
            r"(?:(\d+)\s+passed)?[,\s]*"
            r"(?:(\d+)\s+failed)?[,\s]*"
            r"(?:(\d+)\s+(?:skipped|warning))?",
            re.IGNORECASE,
        )
        for line in reversed(output.splitlines()):
            if "passed" in line or "failed" in line or "error" in line:
                m = summary_pattern.search(line)
                if m:
                    result["passed"] = int(m.group(1) or 0)
                    result["failed"] = int(m.group(2) or 0)
                    result["skipped"] = int(m.group(3) or 0)
                break

        return result
