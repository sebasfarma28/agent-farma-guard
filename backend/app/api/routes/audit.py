from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.database import get_db
from app.models.audit_log import AuditLog
from app.core.rbac import RequirePermission, Permission

router = APIRouter()

@router.get("/audit")
async def get_audit_logs(
    page: int = 1, per_page: int = 50,
    db: AsyncSession = Depends(get_db),
    _=Depends(RequirePermission(Permission.VIEW_AUDIT)),
):
    result = await db.execute(
        select(AuditLog).order_by(AuditLog.timestamp.desc()).offset((page - 1) * per_page).limit(per_page)
    )
    logs = result.scalars().all()
    return [{"id": str(l.id), "agent_name": l.agent_name, "action": l.action, "resource_type": l.resource_type, "result": l.result, "timestamp": l.timestamp} for l in logs]
