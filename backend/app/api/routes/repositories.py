from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID
from app.database import get_db
from app.models.repository import Repository
from app.models.scan import Scan, ScanStatus, ScanType
from app.core.rbac import RequirePermission, Permission
from app.core.exceptions import RepositoryNotAllowed, ScanAlreadyRunning
from app.config import settings
import uuid as uuid_module

router = APIRouter()

@router.get("/repositories")
async def list_repositories(
    db: AsyncSession = Depends(get_db),
    _=Depends(RequirePermission(Permission.READ_REPOS)),
):
    result = await db.execute(select(Repository))
    repos = result.scalars().all()
    return [{"id": str(r.id), "full_name": r.full_name, "is_allowed": r.is_allowed, "last_scan_at": r.last_scan_at} for r in repos]

@router.post("/repositories/{repo_id}/scan")
async def trigger_scan(
    repo_id: UUID,
    background_tasks: BackgroundTasks,
    scan_type: ScanType = ScanType.FULL,
    branch: str = None,
    db: AsyncSession = Depends(get_db),
    current_user=Depends(RequirePermission(Permission.TRIGGER_SCAN)),
):
    result = await db.execute(select(Repository).where(Repository.id == repo_id))
    repo = result.scalar_one_or_none()
    if not repo:
        raise HTTPException(status_code=404, detail="Repository not found")
    if not repo.is_allowed:
        raise RepositoryNotAllowed(repo.full_name)
    # Verificar que no haya scan en curso
    running = await db.execute(
        select(Scan).where(Scan.repo_id == repo_id, Scan.status == ScanStatus.RUNNING)
    )
    if running.scalar_one_or_none():
        raise ScanAlreadyRunning("active")
    scan = Scan(
        id=uuid_module.uuid4(),
        repo_id=repo_id,
        triggered_by=current_user.get("sub", "unknown"),
        scan_type=scan_type,
        status=ScanStatus.PENDING,
        branch=branch or repo.default_branch,
    )
    db.add(scan)
    await db.commit()
    from app.workers.tasks import run_full_scan
    run_full_scan.apply_async(args=[str(scan.id)], queue="default")
    return {"scan_id": str(scan.id), "status": "pending", "message": "Scan queued successfully"}
