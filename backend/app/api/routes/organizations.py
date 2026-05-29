from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from typing import List
from uuid import UUID
from app.database import get_db
from app.models.organization import Organization
from app.models.repository import Repository
from app.core.rbac import RequirePermission, Permission

router = APIRouter()

@router.get("/organizations", response_model=List[dict])
async def list_organizations(
    db: AsyncSession = Depends(get_db),
    _=Depends(RequirePermission(Permission.READ_REPOS)),
):
    result = await db.execute(select(Organization).where(Organization.is_active == True))
    orgs = result.scalars().all()
    return [{"id": str(o.id), "name": o.name, "slug": o.slug, "is_active": o.is_active} for o in orgs]

@router.get("/organizations/{org_id}", response_model=dict)
async def get_organization(
    org_id: UUID,
    db: AsyncSession = Depends(get_db),
    _=Depends(RequirePermission(Permission.READ_REPOS)),
):
    result = await db.execute(select(Organization).where(Organization.id == org_id))
    org = result.scalar_one_or_none()
    if not org:
        raise HTTPException(status_code=404, detail="Organization not found")
    return {"id": str(org.id), "name": org.name, "slug": org.slug, "github_org_id": org.github_org_id}
