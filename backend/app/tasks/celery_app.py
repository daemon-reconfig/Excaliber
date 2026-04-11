from celery import Celery
from celery.schedules import crontab
from app.core.config import get_settings

settings = get_settings()

celery_app = Celery(
    "itimap",
    broker=settings.REDIS_URL,
    backend=settings.REDIS_URL,
    include=[
        "app.tasks.analysis",
        "app.tasks.feeds",
        "app.tasks.correlation",
        "app.tasks.attck_sync",
    ],
)

celery_app.conf.update(
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_time_limit=600,
    task_soft_time_limit=540,
    worker_max_tasks_per_child=100,
)

# Periodic tasks
celery_app.conf.beat_schedule = {
    "poll-all-feeds": {
        "task": "app.tasks.feeds.poll_all_feeds",
        "schedule": crontab(minute="*/30"),  # Every 30 minutes
    },
    "run-correlation": {
        "task": "app.tasks.correlation.run_correlation_engine",
        "schedule": crontab(minute="*/15"),  # Every 15 minutes
    },
    "sync-attck-weekly": {
        "task": "app.tasks.attck_sync.sync_attck_database_task",
        "schedule": crontab(hour=2, minute=0, day_of_week=0),  # Sunday 2 AM
    },
}
