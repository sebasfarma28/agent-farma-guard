from fastapi import APIRouter, Depends
from app.core.rbac import RequirePermission, Permission

router = APIRouter()

@router.get("/slack/config")
async def get_slack_config(_=Depends(RequirePermission(Permission.MANAGE_POLICIES))):
    return {"channel": "#security-alerts", "configured": True}

@router.post("/slack/test")
async def test_slack(_=Depends(RequirePermission(Permission.MANAGE_POLICIES))):
    from app.services.slack_service import SlackService
    svc = SlackService()
    ok = await svc.test_connection()
    return {"success": ok}
