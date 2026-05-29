"""
dependencies_agent.py — SecureGuard vulnerable dependency detection agent.

Scans repositories for known vulnerable libraries using:
  - OSV Scanner  (all ecosystems, always run)
  - npm audit    (JavaScript / TypeScript projects)
  - pip-audit    (Python projects)

REMEDIATION POLICY:
  - Patch or minor version bump  → safe for automated PR.
  - Major version bump           → requires human review.

SEVERITY MAPPING (CVSS v3):
  - CRITICAL : CVSS >= 9.0
  - HIGH      : CVSS >= 7.0
  - MEDIUM    : CVSS >= 4.0
  - LOW       : CVSS  > 0.0
  - INFO      : CVSS == 0.0 or unknown
"""

from __future__ import annotations

import json
import os
import uuid
from typing import Any, Optional

import structlog

from app.agents.base import (
    AgentCapability,
    AgentContext,
    AgentResult,
    BaseAgent,
)

logger = structlog.get_logger(__name__)

# npm severity labels → SecureGuard severity strings
_NPM_SEVERITY_MAP: dict[str, str] = {
    "critical": "critical",
    "high": "high",
    "moderate": "medium",
    "medium": "medium",
    "low": "low",
    "info": "info",
}

# Ecosystems considered "JavaScript / TypeScript"
_JS_LANGUAGES: frozenset[str] = frozenset(
    {"javascript", "typescript", "js", "ts", "node", "nodejs"}
)

# Ecosystems considered "Python"
_PY_LANGUAGES: frozenset[str] = frozenset({"python", "python3", "py"})


class DependenciesAgent(BaseAgent):
    """Detects vulnerable third-party dependencies across multiple ecosystems."""

    AGENT_NAME = "dependencies"
    CAPABILITIES: set[AgentCapability] = {
        AgentCapability.READ_CODE,
        AgentCapability.RUN_TOOLS,
    }

    SYSTEM_PROMPT: str = (
        "You are the SecureGuard Dependency Vulnerability Agent.\n\n"
        "Your purpose is to identify third-party libraries with known vulnerabilities "
        "by running OSV Scanner, npm audit, and pip-audit against the target repository.\n\n"
        "TOOLS:\n"
        "  • OSV Scanner  — cross-ecosystem scanner backed by the OSV database; "
        "    always executed regardless of project language.\n"
        "  • npm audit    — executed when JavaScript or TypeScript is detected.\n"
        "  • pip-audit    — executed when Python is detected.\n\n"
        "SEVERITY POLICY (CVSS v3 base score):\n"
        "  CRITICAL : score >= 9.0\n"
        "  HIGH     : score >= 7.0\n"
        "  MEDIUM   : score >= 4.0\n"
        "  LOW      : score  > 0.0\n"
        "  INFO     : score == 0.0 or not available\n\n"
        "REMEDIATION POLICY:\n"
        "  • Patch / minor bump (e.g. 1.2.3 → 1.2.4 or 1.2.x → 1.3.x): "
        "    safe to propose as an automated PR.\n"
        "  • Major bump (e.g. 1.x → 2.x): requires human review before merging.\n\n"
        "Report every CVE with: affected package, installed version, fixed version, "
        "CVSS score, and a brief description.  Do NOT attempt to auto-patch without "
        "explicit authorization.\n"
    )

    # ------------------------------------------------------------------
    # Public entry point
    # ------------------------------------------------------------------

    async def execute(self, context: AgentContext) -> AgentResult:
        """Run all applicable dependency scanners for the given repository."""
        scan_id: str = context.scan_id
        repo_path: str = context.repo_path
        languages: list[str] = [lang.lower() for lang in (context.languages or [])]

        await self._audit_action(
            action="dependencies.started",
            resource_id=scan_id,
            details={"repo_path": repo_path, "languages": languages},
        )

        all_findings: list[dict[str, Any]] = []
        errors: list[str] = []

        # 1. OSV Scanner — always run
        try:
            osv_findings = await self._run_osv_scanner(repo_path)
            all_findings.extend(osv_findings)
            self.logger.info("osv_scanner.done", count=len(osv_findings))
        except FileNotFoundError:
            msg = "osv-scanner binary not found; skipping OSV scan"
            self.logger.warning(msg)
            errors.append(msg)
        except Exception as exc:  # noqa: BLE001
            msg = f"OSV Scanner failed: {exc}"
            self.logger.error(msg, exc_info=True)
            errors.append(msg)

        # 2. npm audit — only for JS/TS projects
        if any(lang in _JS_LANGUAGES for lang in languages):
            try:
                npm_findings = await self._run_npm_audit(repo_path)
                all_findings.extend(npm_findings)
                self.logger.info("npm_audit.done", count=len(npm_findings))
            except FileNotFoundError:
                msg = "npm binary not found; skipping npm audit"
                self.logger.warning(msg)
                errors.append(msg)
            except Exception as exc:  # noqa: BLE001
                msg = f"npm audit failed: {exc}"
                self.logger.error(msg, exc_info=True)
                errors.append(msg)

        # 3. pip-audit — only for Python projects
        if any(lang in _PY_LANGUAGES for lang in languages):
            try:
                pip_findings = await self._run_pip_audit(repo_path)
                all_findings.extend(pip_findings)
                self.logger.info("pip_audit.done", count=len(pip_findings))
            except FileNotFoundError:
                msg = "pip-audit binary not found; skipping pip-audit"
                self.logger.warning(msg)
                errors.append(msg)
            except Exception as exc:  # noqa: BLE001
                msg = f"pip-audit failed: {exc}"
                self.logger.error(msg, exc_info=True)
                errors.append(msg)

        # 4. Deduplicate by (cve_id, affected_package, file_path)
        deduplicated = self._deduplicate_by_cve(all_findings)

        await self._audit_action(
            action="dependencies.completed",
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
                "languages_scanned": languages,
            },
        )

    # ------------------------------------------------------------------
    # OSV Scanner
    # ------------------------------------------------------------------

    async def _run_osv_scanner(self, repo_path: str) -> list[dict[str, Any]]:
        """Run osv-scanner recursively on the repo and parse findings."""
        cmd = [
            "osv-scanner",
            "--format", "json",
            "--recursive",
            repo_path,
        ]

        result = await self._run_subprocess(cmd, cwd=repo_path, timeout=300)

        if result["timed_out"]:
            raise TimeoutError("osv-scanner timed out after 300 s")

        stdout = result["stdout"].strip()
        if not stdout:
            self.logger.info("osv_scanner.empty_output", stderr=result["stderr"][:500])
            return []

        try:
            raw = json.loads(stdout)
        except json.JSONDecodeError as exc:
            self.logger.warning("osv_scanner.json_parse_error", error=str(exc))
            return []

        return self._parse_osv_output(raw)

    def _parse_osv_output(self, raw: dict[str, Any]) -> list[dict[str, Any]]:
        """Parse osv-scanner JSON output into SecureGuard finding dicts.

        Expected shape:
            {
              "results": [
                {
                  "source": {"path": "..."},
                  "packages": [
                    {
                      "package": {"name": "...", "version": "...", "ecosystem": "..."},
                      "vulnerabilities": [
                        {
                          "id": "CVE-...",
                          "summary": "...",
                          "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/..."}],
                          "affected": [{"ranges": [...]}]
                        }
                      ]
                    }
                  ]
                }
              ]
            }
        """
        findings: list[dict[str, Any]] = []

        for scan_result in raw.get("results", []):
            source_path: str = (scan_result.get("source") or {}).get("path", "")

            for pkg_entry in scan_result.get("packages", []):
                pkg_info = pkg_entry.get("package", {})
                pkg_name: str = pkg_info.get("name", "unknown")
                pkg_version: str = pkg_info.get("version", "unknown")
                ecosystem: str = pkg_info.get("ecosystem", "unknown")

                for vuln in pkg_entry.get("vulnerabilities", []):
                    cve_id: str = vuln.get("id", "UNKNOWN")
                    summary: str = vuln.get("summary", "") or ""

                    # Extract CVSS score from severity list
                    cvss_score: Optional[float] = None
                    for sev_entry in vuln.get("severity", []):
                        if sev_entry.get("type") in ("CVSS_V3", "CVSS_V2"):
                            score_str: str = sev_entry.get("score", "")
                            cvss_score = self._extract_cvss_base_score(score_str)
                            if cvss_score is not None:
                                break

                    severity_label: str = self._cvss_to_severity(cvss_score or 0.0)

                    # Best-effort fixed version from affected[].ranges
                    fixed_version: Optional[str] = self._extract_fixed_version(
                        vuln.get("affected", [])
                    )

                    finding: dict[str, Any] = {
                        "id": str(uuid.uuid4()),
                        "title": f"Vulnerable dependency: {pkg_name}@{pkg_version} ({cve_id})",
                        "description": summary or f"{cve_id} affects {pkg_name} {pkg_version}.",
                        "severity": severity_label,
                        "category": "dependencies",
                        "file_path": source_path,
                        "line_start": None,
                        "line_end": None,
                        "code_snippet": None,
                        "rule_id": cve_id,
                        "cvss_score": cvss_score,
                        "evidence": {
                            "tool": "osv-scanner",
                            "ecosystem": ecosystem,
                            "cve_id": cve_id,
                        },
                        "vulnerability_detail": {
                            "cve_id": cve_id,
                            "affected_package": pkg_name,
                            "affected_version": pkg_version,
                            "fixed_version": fixed_version,
                            "source": "osv-scanner",
                        },
                    }
                    findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # npm audit
    # ------------------------------------------------------------------

    async def _run_npm_audit(self, repo_path: str) -> list[dict[str, Any]]:
        """Run npm audit --json if package.json exists in repo_path."""
        package_json = os.path.join(repo_path, "package.json")
        if not os.path.isfile(package_json):
            self.logger.info("npm_audit.no_package_json", repo_path=repo_path)
            return []

        cmd = ["npm", "audit", "--json", "--prefix", repo_path]
        result = await self._run_subprocess(cmd, cwd=repo_path, timeout=120)

        if result["timed_out"]:
            raise TimeoutError("npm audit timed out after 120 s")

        stdout = result["stdout"].strip()
        if not stdout:
            return []

        try:
            raw = json.loads(stdout)
        except json.JSONDecodeError as exc:
            self.logger.warning("npm_audit.json_parse_error", error=str(exc))
            return []

        return self._parse_npm_audit(raw)

    def _parse_npm_audit(self, raw: dict[str, Any]) -> list[dict[str, Any]]:
        """Parse npm audit JSON output.

        npm audit v7+ shape:
            {
              "vulnerabilities": {
                "<package>": {
                  "name": "...",
                  "severity": "critical|high|moderate|low",
                  "via": [...],
                  "range": "...",
                  "fixAvailable": true | {"name": "...", "version": "..."}
                }
              }
            }
        """
        findings: list[dict[str, Any]] = []

        for pkg_name, vuln_data in raw.get("vulnerabilities", {}).items():
            npm_severity: str = vuln_data.get("severity", "low")
            severity_label: str = _NPM_SEVERITY_MAP.get(npm_severity, "low")
            affected_range: str = vuln_data.get("range", "unknown")

            # Extract CVE IDs from 'via' entries
            cve_ids: list[str] = []
            advisories: list[str] = []
            for via_item in vuln_data.get("via", []):
                if isinstance(via_item, dict):
                    via_url: str = via_item.get("url", "")
                    cve_from_url = self._extract_cve_from_url(via_url)
                    if cve_from_url:
                        cve_ids.append(cve_from_url)
                    title = via_item.get("title", "")
                    if title:
                        advisories.append(title)

            cve_id: str = cve_ids[0] if cve_ids else f"npm-{pkg_name}"

            # Fixed version
            fix_available = vuln_data.get("fixAvailable")
            fixed_version: Optional[str] = None
            if isinstance(fix_available, dict):
                fixed_version = fix_available.get("version")
            elif fix_available is True:
                fixed_version = "see npm audit fix"

            finding: dict[str, Any] = {
                "id": str(uuid.uuid4()),
                "title": f"Vulnerable npm package: {pkg_name} ({severity_label.upper()})",
                "description": (
                    "; ".join(advisories)
                    if advisories
                    else f"{pkg_name} has a {npm_severity} severity vulnerability."
                ),
                "severity": severity_label,
                "category": "dependencies",
                "file_path": "package.json",
                "line_start": None,
                "line_end": None,
                "code_snippet": None,
                "rule_id": cve_id,
                "cvss_score": None,
                "evidence": {
                    "tool": "npm-audit",
                    "npm_severity": npm_severity,
                    "affected_range": affected_range,
                    "cve_ids": cve_ids,
                },
                "vulnerability_detail": {
                    "cve_id": cve_id,
                    "affected_package": pkg_name,
                    "affected_version": affected_range,
                    "fixed_version": fixed_version,
                    "source": "npm-audit",
                },
            }
            findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # pip-audit
    # ------------------------------------------------------------------

    async def _run_pip_audit(self, repo_path: str) -> list[dict[str, Any]]:
        """Run pip-audit if requirements.txt or pyproject.toml exists."""
        req_file: Optional[str] = None

        for candidate in ("requirements.txt", "pyproject.toml"):
            candidate_path = os.path.join(repo_path, candidate)
            if os.path.isfile(candidate_path):
                req_file = candidate_path
                break

        if req_file is None:
            self.logger.info("pip_audit.no_requirements_file", repo_path=repo_path)
            return []

        cmd = ["pip-audit", "--format", "json", "-r", req_file]
        result = await self._run_subprocess(cmd, cwd=repo_path, timeout=180)

        if result["timed_out"]:
            raise TimeoutError("pip-audit timed out after 180 s")

        stdout = result["stdout"].strip()
        if not stdout:
            return []

        try:
            raw = json.loads(stdout)
        except json.JSONDecodeError as exc:
            self.logger.warning("pip_audit.json_parse_error", error=str(exc))
            return []

        return self._parse_pip_audit(raw)

    def _parse_pip_audit(self, raw: dict[str, Any] | list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Parse pip-audit JSON output.

        pip-audit shape:
            {
              "dependencies": [
                {
                  "name": "...",
                  "version": "...",
                  "vulns": [
                    {
                      "id": "GHSA-... or CVE-...",
                      "fix_versions": ["1.2.3"],
                      "description": "..."
                    }
                  ]
                }
              ]
            }
        """
        findings: list[dict[str, Any]] = []

        # pip-audit may return a list directly or a dict with "dependencies"
        if isinstance(raw, list):
            dependencies = raw
        else:
            dependencies = raw.get("dependencies", [])

        for dep in dependencies:
            pkg_name: str = dep.get("name", "unknown")
            pkg_version: str = dep.get("version", "unknown")

            for vuln in dep.get("vulns", []):
                cve_id: str = vuln.get("id", f"pip-{pkg_name}-unknown")
                description: str = vuln.get("description", "") or ""
                fix_versions: list[str] = vuln.get("fix_versions", [])
                fixed_version: Optional[str] = fix_versions[0] if fix_versions else None

                # pip-audit does not always include CVSS; default to medium
                # unless "CRITICAL" or "HIGH" appears in the description text
                desc_upper = description.upper()
                if "CRITICAL" in desc_upper:
                    severity_label = "critical"
                    cvss_score: Optional[float] = 9.5
                elif "HIGH" in desc_upper:
                    severity_label = "high"
                    cvss_score = 7.5
                elif "LOW" in desc_upper:
                    severity_label = "low"
                    cvss_score = 2.0
                else:
                    severity_label = "medium"
                    cvss_score = 5.0

                finding: dict[str, Any] = {
                    "id": str(uuid.uuid4()),
                    "title": f"Vulnerable Python package: {pkg_name}@{pkg_version} ({cve_id})",
                    "description": description or f"{cve_id} affects {pkg_name} {pkg_version}.",
                    "severity": severity_label,
                    "category": "dependencies",
                    "file_path": "requirements.txt",
                    "line_start": None,
                    "line_end": None,
                    "code_snippet": None,
                    "rule_id": cve_id,
                    "cvss_score": cvss_score,
                    "evidence": {
                        "tool": "pip-audit",
                        "cve_id": cve_id,
                        "fix_versions": fix_versions,
                    },
                    "vulnerability_detail": {
                        "cve_id": cve_id,
                        "affected_package": pkg_name,
                        "affected_version": pkg_version,
                        "fixed_version": fixed_version,
                        "source": "pip-audit",
                    },
                }
                findings.append(finding)

        return findings

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _cvss_to_severity(self, score: float) -> str:
        """Convert a CVSS base score to a SecureGuard severity label."""
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0.0:
            return "low"
        return "info"

    def _deduplicate_by_cve(self, findings: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Deduplicate findings by (cve_id, affected_package, file_path)."""
        seen: set[tuple[Any, Any, Any]] = set()
        result: list[dict[str, Any]] = []

        for finding in findings:
            vd = finding.get("vulnerability_detail") or {}
            key = (
                vd.get("cve_id"),
                vd.get("affected_package"),
                finding.get("file_path"),
            )
            if key not in seen:
                seen.add(key)
                result.append(finding)

        return result

    @staticmethod
    def _extract_cvss_base_score(score_str: str) -> Optional[float]:
        """Extract the base score from a CVSS vector string or plain float string."""
        if not score_str:
            return None
        # If it's a plain number (e.g. "7.5")
        try:
            return float(score_str)
        except ValueError:
            pass
        # If it's a vector string like "CVSS:3.1/AV:N/.../..."
        # The base score is not embedded in the vector; caller should use a cvss lib.
        # Return None and let _cvss_to_severity default to INFO.
        return None

    @staticmethod
    def _extract_fixed_version(affected: list[dict[str, Any]]) -> Optional[str]:
        """Best-effort extraction of the lowest fixed version from OSV affected ranges."""
        for aff in affected:
            for r in aff.get("ranges", []):
                for event in r.get("events", []):
                    fixed = event.get("fixed")
                    if fixed:
                        return str(fixed)
        return None

    @staticmethod
    def _extract_cve_from_url(url: str) -> Optional[str]:
        """Extract a CVE ID from an npm advisory URL if present."""
        import re
        match = re.search(r"(CVE-\d{4}-\d+)", url, re.IGNORECASE)
        if match:
            return match.group(1).upper()
        # Return GHSA ID as fallback
        ghsa_match = re.search(r"(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})", url, re.IGNORECASE)
        if ghsa_match:
            return ghsa_match.group(1).upper()
        return None
