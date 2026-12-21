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

logger = logging.getLogger(__name__)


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
