from celery import Celery
from kombu import Queue
from app.config import settings

celery_app = Celery(
    "secureguard",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=["app.workers.tasks"],
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_time_limit=3600,
    task_soft_time_limit=3300,
    worker_max_tasks_per_child=50,
    task_acks_late=True,
    worker_prefetch_multiplier=1,
    task_queues=(
        Queue("default"),
        Queue("sast"),
        Queue("secrets"),
        Queue("dependencies"),
        Queue("dast"),
        Queue("remediation"),
        Queue("testing"),
        Queue("reporting"),
        Queue("governance"),
    ),
    task_default_queue="default",
    beat_schedule={
        "scheduled-scans-every-hour": {
            "task": "app.workers.tasks.run_scheduled_scans",
            "schedule": 3600.0,
        },
    },
)
