"""
secrets_agent.py — SecureGuard secrets detection agent.

Scans repositories for committed secrets using gitleaks and pattern matching.

SECURITY POLICY (enforced in code):
  - NUNCA almacena ni registra secretos completos.
  - Todo valor sensible se enmascara: primeros 3 chars + **** + últimos 4 chars.
  - NUNCA intenta usar, validar ni rotar secretos detectados.
  - code_snippet se deja SIEMPRE vacío en findings de secretos.
  - Si se detecta un archivo .env commiteado, la severidad es CRITICAL y se
    recomienda rotación inmediata de todas las credenciales expuestas.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
import uuid
from typing import Any

import structlog

from app.agents.base import (
    AgentCapability,
    AgentContext,
    AgentResult,
    BaseAgent,
)
from app.core.security import mask_secret

logger = structlog.get_logger(__name__)

# Extensions considered binary — skip during pattern scan
_BINARY_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".svg",
        ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
        ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
        ".exe", ".dll", ".so", ".dylib", ".bin", ".obj", ".o",
        ".mp3", ".mp4", ".avi", ".mov", ".wav", ".flac",
        ".ttf", ".woff", ".woff2", ".eot",
        ".pyc", ".pyo", ".pyd",
        ".jar", ".class",
        ".lock",           # lockfiles are large and contain no secrets of interest
    }
)

# Directories to skip entirely during pattern scan
_SKIP_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build"}
)

# .env filenames that should never be committed
_DOTENV_NAMES: frozenset[str] = frozenset(
    {".env", ".env.local", ".env.production", ".env.staging", ".env.development"}
)


class SecretsAgent(BaseAgent):
    """Detects committed secrets using gitleaks and regex pattern scanning."""

    AGENT_NAME = "secrets"
    CAPABILITIES: set[AgentCapability] = {
        AgentCapability.READ_CODE,
        AgentCapability.RUN_TOOLS,
    }

    SYSTEM_PROMPT: str = (
        "You are the SecureGuard Secrets Detection Agent.\n\n"
        "Your sole purpose is to DETECT — never to USE, VALIDATE, or ROTATE — "
        "any secret, credential, or sensitive token found in source code.\n\n"
        "MANDATORY RULES:\n"
        "1. You NEVER store, log, or transmit the full value of any detected secret.\n"
        "2. Every secret value MUST be masked before any storage or reporting: "
        "   format = first_3_chars + '****' + last_4_chars.  "
        "   Values shorter than 8 chars are replaced with '****' entirely.\n"
        "3. The code_snippet field in every finding MUST remain empty ('').  "
        "   Showing the line that contains the secret would expose it.\n"
        "4. If a .env file (or .env.local / .env.production / .env.staging) is "
        "   found committed to the repository, it is a CRITICAL severity finding.  "
        "   The recommended remediation is: rotate ALL credentials in that file "
        "   IMMEDIATELY, then add the file to .gitignore and purge it from git history.\n"
        "5. You do NOT attempt to validate whether a detected token is still active.\n"
        "6. You do NOT attempt to rotate or revoke any token.\n"
    )

    # ------------------------------------------------------------------
    # Secret type registry
    # ------------------------------------------------------------------

    SECRET_TYPES: dict[str, str] = {
        "github_personal_access_token": r"ghp_[a-zA-Z0-9]{36}",
        "github_oauth_token": r"gho_[a-zA-Z0-9]{36}",
        "github_app_token": r"ghs_[a-zA-Z0-9]{36}",
        "github_refresh_token": r"ghr_[a-zA-Z0-9]{76}",
        "openai_api_key": r"sk-[a-zA-Z0-9]{48}",
        "aws_access_key": r"AKIA[0-9A-Z]{16}",
        "slack_token": r"xox[baprs]-[0-9A-Za-z\-]{10,}",
        "private_key_rsa": r"-----BEGIN(?:\s+RSA|\s+EC|\s+OPENSSH)?\s+PRIVATE KEY-----",
    }

    # Pre-compiled patterns for performance
    _COMPILED_PATTERNS: dict[str, re.Pattern[str]] = {
        name: re.compile(pattern)
        for name, pattern in SECRET_TYPES.items()
    }

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def execute(self, context: AgentContext) -> AgentResult:
        """Run full secrets audit on the repository at context.repo_path."""
        scan_id: str = context.scan_id
        repo_path: str = context.repo_path

        await self._audit_action(
            action="secrets.started",
            resource_id=scan_id,
            details={"repo_path": repo_path, "branch": context.branch},
        )

        all_findings: list[dict[str, Any]] = []
        errors: list[str] = []

        # 1. Gitleaks scan
        try:
            gitleaks_findings = await self._run_gitleaks(repo_path, scan_id)
            all_findings.extend(gitleaks_findings)
        except FileNotFoundError:
            msg = "gitleaks binary not found; skipping gitleaks scan"
            self.logger.warning(msg)
            errors.append(msg)
        except Exception as exc:  # noqa: BLE001
            msg = f"gitleaks scan failed: {exc}"
            self.logger.error(msg, exc_info=True)
            errors.append(msg)

        # 2. Regex pattern scan
        try:
            pattern_findings = await self._run_pattern_scan(repo_path)
            all_findings.extend(pattern_findings)
        except Exception as exc:  # noqa: BLE001
            msg = f"pattern scan failed: {exc}"
            self.logger.error(msg, exc_info=True)
            errors.append(msg)

        # 3. .env file check
        try:
            dotenv_findings = await self._check_dotenv_files(repo_path)
            all_findings.extend(dotenv_findings)
        except Exception as exc:  # noqa: BLE001
            msg = f".env check failed: {exc}"
            self.logger.error(msg, exc_info=True)
            errors.append(msg)

        # 4. Deduplicate by (file_path, line_start, rule_id)
        deduplicated = self._deduplicate(all_findings)

        await self._audit_action(
            action="secrets.completed",
            resource_id=scan_id,
            details={
                "total_raw": len(all_findings),
                "total_deduped": len(deduplicated),
                "errors": errors,
            },
            result="success" if not errors else "partial",
        )

        return AgentResult(
            agent_name=self.AGENT_NAME,
            success=len(errors) == 0,
            findings=deduplicated,
            errors=errors,
            metadata={
                "raw_findings": len(all_findings),
                "deduped_findings": len(deduplicated),
            },
        )

    # ------------------------------------------------------------------
    # Gitleaks
    # ------------------------------------------------------------------

    async def _run_gitleaks(self, repo_path: str, scan_id: str) -> list[dict[str, Any]]:
        """Run gitleaks and parse its JSON report."""
        with tempfile.TemporaryDirectory(prefix="secureguard_gitleaks_") as tmpdir:
            report_path = os.path.join(tmpdir, f"gitleaks_{scan_id}.json")

            cmd = [
                "gitleaks",
                "detect",
                "--source", repo_path,
                "--report-format", "json",
                "--report-path", report_path,
                "--no-git",
                "--exit-code", "0",
            ]

            result = await self._run_subprocess(cmd, cwd=repo_path, timeout=180)

            if result["timed_out"]:
                raise TimeoutError("gitleaks scan timed out after 180 s")

            if not os.path.exists(report_path):
                self.logger.info(
                    "gitleaks.no_report",
                    exit_code=result["exit_code"],
                    stderr=result["stderr"][:500],
                )
                return []

            with open(report_path, "r", encoding="utf-8") as fh:
                raw = json.load(fh)

        return self._parse_gitleaks_output(raw if isinstance(raw, list) else [])

    def _parse_gitleaks_output(self, data: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Convert gitleaks JSON results to SecureGuard finding dicts.

        SECURITY: The full secret value is NEVER stored.  It is immediately
        passed through mask_secret() before being placed in any field.
        """
        findings: list[dict[str, Any]] = []

        for item in data:
            rule_id: str = item.get("RuleID", "unknown")
            secret_val: str = item.get("Secret", "") or ""
            file_path: str = item.get("File", "") or ""
            line_number: int = item.get("StartLine", 0) or 0
            commit_raw: str = item.get("Commit", "") or ""
            commit_short: str = commit_raw[:8] if commit_raw else "unknown"
            author: str = item.get("Author", "") or ""

            # MANDATORY: mask immediately, never store the full value
            masked: str = mask_secret(secret_val)

            finding: dict[str, Any] = {
                "id": str(uuid.uuid4()),
                "title": f"Secret detected: {rule_id}",
                "description": (
                    f"A potential secret of type '{rule_id}' was detected by gitleaks. "
                    "Rotate the credential immediately if this is a live secret."
                ),
                "severity": "critical",
                "category": "secrets",
                "file_path": file_path,
                "line_start": line_number,
                "line_end": line_number,
                # SECURITY: ALWAYS empty for secrets — never expose the line content
                "code_snippet": "",
                "rule_id": rule_id,
                "evidence": {
                    "tool": "gitleaks",
                    "masked_value": masked,
                    "commit": commit_short,
                    "author": author,
                },
                "secret_detail": {
                    "secret_type": rule_id,
                    "masked_value": masked,
                    "file_path": file_path,
                    "line_number": line_number,
                    "commit_sha": commit_raw,
                    "detector_name": "gitleaks",
                },
            }
            findings.append(finding)

        self.logger.info("gitleaks.parsed", count=len(findings))
        return findings

    # ------------------------------------------------------------------
    # Regex pattern scan
    # ------------------------------------------------------------------

    async def _run_pattern_scan(self, repo_path: str) -> list[dict[str, Any]]:
        """Walk the repository and search for secret patterns using regex."""
        findings: list[dict[str, Any]] = []

        for root, dirs, files in os.walk(repo_path):
            # Prune skip directories in-place to avoid descending into them
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]

            for filename in files:
                ext = os.path.splitext(filename)[1].lower()
                if ext in _BINARY_EXTENSIONS:
                    continue

                full_path = os.path.join(root, filename)
                rel_path = os.path.relpath(full_path, repo_path)

                try:
                    with open(full_path, "r", encoding="utf-8", errors="ignore") as fh:
                        lines = fh.readlines()
                except OSError:
                    continue

                for line_idx, line in enumerate(lines, start=1):
                    for secret_type, pattern in self._COMPILED_PATTERNS.items():
                        match = pattern.search(line)
                        if match:
                            matched_val: str = match.group(0)
                            masked: str = mask_secret(matched_val)

                            finding: dict[str, Any] = {
                                "id": str(uuid.uuid4()),
                                "title": f"Secret detected: {secret_type}",
                                "description": (
                                    f"Pattern matching detected a potential '{secret_type}' "
                                    f"in {rel_path} at line {line_idx}. "
                                    "Rotate the credential immediately if this is a live secret."
                                ),
                                "severity": "critical",
                                "category": "secrets",
                                "file_path": rel_path,
                                "line_start": line_idx,
                                "line_end": line_idx,
                                # SECURITY: NEVER show the line — it would expose the secret
                                "code_snippet": "",
                                "rule_id": secret_type,
                                "evidence": {
                                    "tool": "pattern_scan",
                                    "masked_value": masked,
                                    "pattern": secret_type,
                                },
                                "secret_detail": {
                                    "secret_type": secret_type,
                                    "masked_value": masked,
                                    "file_path": rel_path,
                                    "line_number": line_idx,
                                    "commit_sha": None,
                                    "detector_name": "regex_pattern_scan",
                                },
                            }
                            findings.append(finding)

        self.logger.info("pattern_scan.done", count=len(findings))
        return findings

    # ------------------------------------------------------------------
    # .env file detection
    # ------------------------------------------------------------------

    async def _check_dotenv_files(self, repo_path: str) -> list[dict[str, Any]]:
        """Detect committed .env files anywhere in the repository tree."""
        findings: list[dict[str, Any]] = []

        for root, dirs, files in os.walk(repo_path):
            dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]

            for filename in files:
                if filename in _DOTENV_NAMES:
                    full_path = os.path.join(root, filename)
                    rel_path = os.path.relpath(full_path, repo_path)

                    finding: dict[str, Any] = {
                        "id": str(uuid.uuid4()),
                        "title": f".env file committed to repository: {rel_path}",
                        "description": (
                            f"The file '{rel_path}' has been committed to the repository. "
                            "This file likely contains credentials, API keys, or other secrets. "
                            "IMMEDIATE ACTION REQUIRED: rotate ALL credentials contained in this "
                            "file, add it to .gitignore, and purge it from the git history using "
                            "'git filter-repo' or BFG Repo-Cleaner."
                        ),
                        "severity": "critical",
                        "category": "secrets",
                        "file_path": rel_path,
                        "line_start": None,
                        "line_end": None,
                        # SECURITY: never show content of .env files
                        "code_snippet": "",
                        "rule_id": "dotenv_committed",
                        "evidence": {
                            "tool": "dotenv_check",
                            "file": rel_path,
                            "recommendation": "rotate_immediately",
                        },
                        "secret_detail": {
                            "secret_type": "dotenv_file",
                            "masked_value": None,
                            "file_path": rel_path,
                            "line_number": None,
                            "commit_sha": None,
                            "detector_name": "dotenv_check",
                        },
                    }
                    findings.append(finding)
                    self.logger.warning(
                        "dotenv_file_found",
                        path=rel_path,
                        severity="critical",
                    )

        return findings

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    @staticmethod
    def _deduplicate(findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Deduplicate findings by (file_path, line_start, rule_id)."""
        seen: set[tuple[Any, Any, Any]] = set()
        result: list[dict[str, Any]] = []

        for finding in findings:
            key = (
                finding.get("file_path"),
                finding.get("line_start"),
                finding.get("rule_id"),
            )
            if key not in seen:
                seen.add(key)
                result.append(finding)

        return result
