from fastapi import HTTPException, status

class SecureGuardException(Exception):
    def __init__(self, message: str, code: str = "SECUREGUARD_ERROR", details: dict = None):
        self.message = message
        self.code = code
        self.details = details or {}
        super().__init__(message)

class UnauthorizedAction(SecureGuardException):
    status_code = status.HTTP_403_FORBIDDEN
    def __init__(self, action: str):
        super().__init__(f"Unauthorized action: {action}", code="UNAUTHORIZED_ACTION")

class PolicyViolation(SecureGuardException):
    status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
    def __init__(self, policy_name: str, rule: str, reason: str):
        super().__init__(
            f"Policy violation: {reason}",
            code="POLICY_VIOLATION",
            details={"policy": policy_name, "rule": rule}
        )

class RepositoryNotAllowed(SecureGuardException):
    status_code = status.HTTP_403_FORBIDDEN
    def __init__(self, repo_full_name: str):
        super().__init__(
            f"Repository not in allowlist: {repo_full_name}",
            code="REPO_NOT_ALLOWED",
            details={"repository": repo_full_name}
        )

class ScanAlreadyRunning(SecureGuardException):
    status_code = status.HTTP_409_CONFLICT
    def __init__(self, scan_id: str):
        super().__init__(
            f"Scan already running: {scan_id}",
            code="SCAN_ALREADY_RUNNING",
            details={"scan_id": scan_id}
        )

class RemediationNotSafe(SecureGuardException):
    status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
    def __init__(self, risk_level: str, reason: str):
        super().__init__(
            f"Remediation not safe to auto-apply: {reason}",
            code="REMEDIATION_NOT_SAFE",
            details={"risk_level": risk_level, "reason": reason}
        )

class MergeNotAllowed(SecureGuardException):
    """Los agentes NUNCA pueden hacer merge. Esta excepción se lanza si se intenta."""
    status_code = status.HTTP_403_FORBIDDEN
    def __init__(self):
        super().__init__(
            "Agents cannot perform merges. Pull Requests must be reviewed and merged by a human engineer via GitHub.",
            code="MERGE_NOT_ALLOWED"
        )

class SecretExposureDetected(SecureGuardException):
    status_code = status.HTTP_422_UNPROCESSABLE_ENTITY
    def __init__(self, location: str):
        super().__init__(
            f"Secret exposure detected at {location}. Value masked. Rotate immediately.",
            code="SECRET_EXPOSURE"
        )

class SandboxError(SecureGuardException):
    status_code = status.HTTP_500_INTERNAL_SERVER_ERROR

class GitHubIntegrationError(SecureGuardException):
    status_code = status.HTTP_502_BAD_GATEWAY

class LLMError(SecureGuardException):
    status_code = status.HTTP_502_BAD_GATEWAY
