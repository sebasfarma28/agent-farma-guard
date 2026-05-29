from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID
from datetime import datetime, timezone
from app.database import get_db
from app.models.finding import Finding, FindingStatus
from app.models.remediation_task import RemediationTask, RemediationStatus
from app.core.rbac import RequirePermission, Permission

router = APIRouter()

@router.get("/findings")
async def list_findings(
    severity: str = None,
    status: str = None,
    repo_id: UUID = None,
    page: int = 1,
    per_page: int = 20,
    db: AsyncSession = Depends(get_db),
    _=Depends(RequirePermission(Permission.VIEW_FINDINGS)),
):
    query = select(Finding)
    if severity:
        query = query.where(Finding.severity == severity)
    if status:
        query = query.where(Finding.status == status)
    if repo_id:
        query = query.where(Finding.repo_id == repo_id)
    query = query.offset((page - 1) * per_page).limit(per_page)
    result = await db.execute(query)
    findings = result.scalars().all()
    return [{"id": str(f.id), "title": f.title, "severity": f.severity, "status": f.status, "file_path": f.file_path} for f in findings]

@router.post("/findings/{finding_id}/approve-remediation")
async def approve_remediation(
    finding_id: UUID,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(RequirePermission(Permission.APPROVE_REMEDIATION_HIGH)),
):
    result = await db.execute(select(Finding).where(Finding.id == finding_id))
    finding = result.scalar_one_or_none()
    if not finding:
        raise HTTPException(status_code=404, detail="Finding not found")
    task_result = await db.execute(select(RemediationTask).where(RemediationTask.finding_id == finding_id))
    task = task_result.scalar_one_or_none()
    if not task:
        raise HTTPException(status_code=404, detail="No remediation task found for this finding")
    import uuid
    task.status = RemediationStatus.APPROVED
    task.approved_by = uuid.UUID(current_user["sub"])
    task.approved_at = datetime.now(timezone.utc)
    await db.commit()
    from app.workers.tasks import run_full_scan
    return {"message": "Remediation approved. Processing will begin shortly.", "task_id": str(task.id)}
