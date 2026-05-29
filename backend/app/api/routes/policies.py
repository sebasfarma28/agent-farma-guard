from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from uuid import UUID
from app.database import get_db
from app.models.policy import Policy
from app.core.rbac import RequirePermission, Permission

router = APIRouter()

@router.get("/policies")
async def list_policies(db: AsyncSession = Depends(get_db), _=Depends(RequirePermission(Permission.MANAGE_POLICIES))):
    result = await db.execute(select(Policy).where(Policy.is_active == True))
    policies = result.scalars().all()
    return [{"id": str(p.id), "name": p.name, "is_active": p.is_active, "rules": p.rules} for p in policies]

@router.get("/policies/{policy_id}")
async def get_policy(policy_id: UUID, db: AsyncSession = Depends(get_db), _=Depends(RequirePermission(Permission.MANAGE_POLICIES))):
    result = await db.execute(select(Policy).where(Policy.id == policy_id))
    policy = result.scalar_one_or_none()
    if not policy:
        raise HTTPException(status_code=404, detail="Policy not found")
    return {"id": str(policy.id), "name": policy.name, "rules": policy.rules, "description": policy.description}
