"""Tâches Celery asynchrones pour le traitement des vérifications documentaires."""

import logging
import uuid

from celery import Task, shared_task
from django.conf import settings

from apps.verifications.services.processing import (
    VERIFICATIONS_QUEUE,
    get_max_processing_attempts,
    run_verification_processing,
)
from apps.verifications.services.recovery import recover_stalled_verifications
from apps.verifications.services.retention import purge_expired_verification_documents

logger = logging.getLogger(__name__)

MAINTENANCE_QUEUE = "maintenance"


@shared_task(
    bind=True,
    name="apps.verifications.tasks.process_verification",
    queue=VERIFICATIONS_QUEUE,
    acks_late=True,
    reject_on_worker_lost=True,
    ignore_result=True,
    soft_time_limit=settings.VERIFICATION_TASK_SOFT_TIME_LIMIT,
    time_limit=settings.VERIFICATION_TASK_TIME_LIMIT,
)
def process_verification(self: Task, verification_id: str) -> str:
    """Traite une vérification de façon idempotente avec retries bornés sur plafond unique."""
    try:
        parsed_id = uuid.UUID(str(verification_id))
    except (TypeError, ValueError):
        logger.warning("Identifiant UUID invalide reçu par la tâche process_verification.")
        return "invalid_id"

    outcome = run_verification_processing(parsed_id)
    if outcome.status == "retry_scheduled":
        raise self.retry(
            countdown=outcome.retry_countdown,
            max_retries=get_max_processing_attempts(),
        )
    return outcome.status


@shared_task(
    name="apps.verifications.tasks.recover_stalled_verifications",
    queue=MAINTENANCE_QUEUE,
    ignore_result=True,
)
def recover_stalled_verifications_task() -> dict[str, int]:
    """Tâche périodique Beat rattrapant les vérifications bloquées en processing ou pending."""
    summary = recover_stalled_verifications()
    return {
        "requeued_processing": summary.requeued_processing,
        "failed_processing": summary.failed_processing,
        "requeued_pending": summary.requeued_pending,
        "failed_pending": summary.failed_pending,
    }


@shared_task(
    name="apps.verifications.tasks.purge_expired_verification_documents",
    queue=MAINTENANCE_QUEUE,
    ignore_result=True,
)
def purge_expired_verification_documents_task() -> dict[str, int]:
    """Tâche périodique Beat purgeant les documents d'identité expirés."""
    summary = purge_expired_verification_documents()
    return {
        "purged_verifications": summary.purged_verifications,
        "deleted_documents": summary.deleted_documents,
        "deleted_files": summary.deleted_files,
        "skipped": summary.skipped,
        "errors": summary.errors,
    }
