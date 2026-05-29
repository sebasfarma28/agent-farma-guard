from app.workers.celery_app import celery_app
from app.config import settings
import structlog

logger = structlog.get_logger()

@celery_app.task(bind=True, max_retries=3, default_retry_delay=60, queue="default")
def run_full_scan(self, scan_id: str):
    """Orquesta el scan completo de un repositorio."""
    import asyncio
    from app.agents.orchestrator import OrchestratorAgent
    try:
        logger.info("task.run_full_scan.start", scan_id=scan_id)
        # El agente orquestador maneja todo el flujo internamente
        asyncio.get_event_loop().run_until_complete(
            _run_orchestrator(scan_id)
        )
    except Exception as exc:
        logger.error("task.run_full_scan.error", scan_id=scan_id, error=str(exc))
        raise self.retry(exc=exc)

async def _run_orchestrator(scan_id: str):
    from app.database import AsyncSessionLocal
    from app.agents.orchestrator import OrchestratorAgent
    from app.services.llm_service import LLMService
    from app.services.audit_service import AuditService
    from app.services.github_service import GitHubService
    from app.services.slack_service import SlackService
    # Pasamos la factory AsyncSessionLocal para que el orquestador
    # abra/cierre sesiones según necesite (async with self.db() as session)
    agent = OrchestratorAgent(
        db=AsyncSessionLocal,
        llm_service=LLMService(),
        audit_service=AuditService(),
        settings=settings,
    )
    agent.github = GitHubService()
    agent.slack = SlackService()
    await agent.run(scan_id)

@celery_app.task(bind=True, max_retries=2, queue="reporting")
def send_slack_notification(self, notification_id: str):
    import asyncio
    try:
        asyncio.get_event_loop().run_until_complete(_send_notification(notification_id))
    except Exception as exc:
        raise self.retry(exc=exc)

async def _send_notification(notification_id: str):
    from app.database import AsyncSessionLocal
    from app.services.slack_service import SlackService
    async with AsyncSessionLocal() as db:
        svc = SlackService()
        await svc.send_pending_notification(db, notification_id)

@celery_app.task(queue="default")
def run_scheduled_scans():
    """Disparado por Celery Beat para repos con scan_schedule configurado."""
    import asyncio
    asyncio.get_event_loop().run_until_complete(_trigger_scheduled_scans())

async def _trigger_scheduled_scans():
    from app.database import AsyncSessionLocal
    from app.models.repository import Repository
    from sqlalchemy import select
    import croniter
    from datetime import datetime, timezone
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(Repository).where(
                Repository.is_allowed == True,
                Repository.scan_schedule.isnot(None)
            )
        )
        repos = result.scalars().all()
        for repo in repos:
            cron = croniter.croniter(repo.scan_schedule, datetime.now(timezone.utc))
            # Si el último scan fue antes del slot anterior del cron, disparar
            if repo.last_scan_at is None or repo.last_scan_at < cron.get_prev(datetime):
                from app.models.scan import Scan, ScanType, ScanStatus
                import uuid
                scan = Scan(
                    id=uuid.uuid4(),
                    repo_id=repo.id,
                    triggered_by="scheduled",
                    scan_type=ScanType.FULL,
                    status=ScanStatus.PENDING,
                    branch=repo.default_branch,
                )
                db.add(scan)
                await db.commit()
                run_full_scan.apply_async(args=[str(scan.id)], queue="default")
                logger.info("scheduled_scan.triggered", repo=repo.full_name, scan_id=str(scan.id))
