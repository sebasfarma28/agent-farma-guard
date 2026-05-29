from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID
from app.database import get_db
from app.models.pull_request import PullRequest
from app.core.rbac import RequirePermission, Permission
from app.core.exceptions import MergeNotAllowed

router = APIRouter()

@router.get("/pull-requests")
async def list_pull_requests(
    db: AsyncSession = Depends(get_db),
    _=Depends(RequirePermission(Permission.VIEW_FINDINGS)),
):
    result = await db.execute(select(PullRequest))
    prs = result.scalars().all()
    return [{"id": str(p.id), "title": p.title, "status": p.status, "github_pr_url": p.github_pr_url, "retest_passed": p.retest_passed} for p in prs]

@router.post("/pull-requests/{pr_id}/merge")
async def merge_pull_request(pr_id: UUID):
    # Este endpoint SIEMPRE lanza error. Los agentes no pueden hacer merge.
    raise MergeNotAllowed()
