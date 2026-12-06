from celery import Celery
from app.core.config import settings
celery_app = Celery("discoeasm", broker=settings.celery_broker_url, backend=settings.celery_result_backend)
celery_app.conf.update(task_track_started=True, task_acks_late=True, worker_prefetch_multiplier=1, task_time_limit=settings.scan_timeout_seconds + 10, task_soft_time_limit=settings.scan_timeout_seconds, result_expires=3600, broker_connection_retry_on_startup=True)
celery_app.autodiscover_tasks(["app.worker"])
