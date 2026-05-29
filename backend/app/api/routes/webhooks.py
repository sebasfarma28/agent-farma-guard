from fastapi import APIRouter, Request, HTTPException, status
import hmac, hashlib
from app.config import settings

router = APIRouter()

@router.post("/webhooks/github")
async def github_webhook(request: Request):
    # Verificar firma HMAC
    signature = request.headers.get("X-Hub-Signature-256", "")
    payload = await request.body()
    expected = "sha256=" + hmac.new(
        settings.GITHUB_WEBHOOK_SECRET.encode(),
        payload,
        hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature, expected):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid webhook signature")
    event = request.headers.get("X-GitHub-Event", "")
    data = await request.json()
    # Manejar eventos relevantes
    if event == "push":
        pass  # Opcional: trigger scan on push
    elif event == "pull_request":
        action = data.get("action", "")
        if action == "closed" and data.get("pull_request", {}).get("merged"):
            # Registrar merge humano — actualizar PR status
            pass
    elif event == "installation":
        pass  # Registrar nueva instalacion
    return {"status": "received"}
