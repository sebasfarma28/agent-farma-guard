from enum import Enum
from typing import Set
from functools import wraps
from fastapi import Depends, HTTPException, status
from app.api.deps import get_current_user

class Permission(str, Enum):
    READ_REPOS = "read:repos"
    TRIGGER_SCAN = "trigger:scan"
    VIEW_FINDINGS = "view:findings"
    MANAGE_POLICIES = "manage:policies"
    APPROVE_REMEDIATION_LOW = "approve:remediation:low"
    APPROVE_REMEDIATION_HIGH = "approve:remediation:high"
    APPROVE_REMEDIATION_CRITICAL = "approve:remediation:critical"
    VIEW_AUDIT = "view:audit"
    EXPORT_AUDIT = "export:audit"
    MANAGE_USERS = "manage:users"
    MANAGE_ORGS = "manage:orgs"

class Role(str, Enum):
    ADMIN = "admin"
    ANALYST = "analyst"
    DEVELOPER = "developer"
    VIEWER = "viewer"

ROLE_PERMISSIONS: dict[Role, Set[Permission]] = {
    Role.VIEWER: {
        Permission.READ_REPOS,
        Permission.VIEW_FINDINGS,
        Permission.VIEW_AUDIT,
    },
    Role.DEVELOPER: {
        Permission.READ_REPOS,
        Permission.TRIGGER_SCAN,
        Permission.VIEW_FINDINGS,
        Permission.VIEW_AUDIT,
        Permission.APPROVE_REMEDIATION_LOW,
    },
    Role.ANALYST: {
        Permission.READ_REPOS,
        Permission.TRIGGER_SCAN,
        Permission.VIEW_FINDINGS,
        Permission.VIEW_AUDIT,
        Permission.EXPORT_AUDIT,
        Permission.MANAGE_POLICIES,
        Permission.APPROVE_REMEDIATION_LOW,
        Permission.APPROVE_REMEDIATION_HIGH,
    },
    Role.ADMIN: {p for p in Permission},  # Todos los permisos
}

def has_permission(role: Role, permission: Permission) -> bool:
    return permission in ROLE_PERMISSIONS.get(role, set())

class RequirePermission:
    def __init__(self, permission: Permission):
        self.permission = permission

    def __call__(self, current_user=Depends(get_current_user)):
        user_role = Role(current_user.get("role", Role.VIEWER))
        if not has_permission(user_role, self.permission):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Permission required: {self.permission.value}"
            )
        return current_user
