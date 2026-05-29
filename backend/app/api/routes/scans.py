from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID
from app.database import get_db
from app.models.scan import Scan
from app.core.rbac import RequirePermission, Permission

router = APIRouter()

@router.get("/scans/{scan_id}")
async def get_scan(scan_id: UUID, db: AsyncSession = Depends(get_db), _=Depends(RequirePermission(Permission.VIEW_FINDINGS))):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {
        "id": str(scan.id), "repo_id": str(scan.repo_id),
        "status": scan.status, "scan_type": scan.scan_type,
        "started_at": scan.started_at, "completed_at": scan.completed_at,
        "findings_count": scan.findings_count,
    }
