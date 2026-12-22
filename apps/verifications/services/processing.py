"""Machine à états atomique, idempotente et cloisonnée pour le traitement asynchrone."""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime

from billiard.exceptions import SoftTimeLimitExceeded
from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.verifications.engine import (
    DocumentProcessingEngine,
    EngineProcessingResult,
    PermanentProcessingError,
    TransientProcessingError,
    get_document_processing_engine,
    validate_engine_result_contract,
)
from apps.verifications.exceptions import PrivateStorageError
from apps.verifications.models import (
    Verification,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationStatus,
)
from apps.verifications.services.storage import read_private_document

logger = logging.getLogger(__name__)

VERIFICATIONS_QUEUE = "verifications"

ERROR_MISSING_REQUIRED_DOCUMENTS = "MISSING_REQUIRED_DOCUMENTS"
ERROR_DOCUMENT_FILE_MISSING = "DOCUMENT_FILE_MISSING"
ERROR_PROCESSING_ENGINE_ERROR = "PROCESSING_ENGINE_ERROR"
ERROR_PROCESSING_TIMEOUT = "PROCESSING_TIMEOUT"
ERROR_MAX_ATTEMPTS_EXCEEDED = "PROCESSING_MAX_ATTEMPTS_EXCEEDED"


@dataclass(frozen=True)
class AcquiredVerification:
    """Contexte technique non-PII d'une vérification verrouillée pour traitement."""

    verification_id: uuid.UUID
    company_id: uuid.UUID
    environment: str
    document_type: str
    country: str
    attempt: int


@dataclass(frozen=True)
class ProcessingOutcome:
    """Résultat minimal d'exécution pour la tâche Celery (jamais de données extraites)."""

    status: str
    error_code: str = ""
    retry_countdown: int | None = None
    attempt: int = 0


def get_max_processing_attempts() -> int:
    """Retourne le plafond unique cumulé (retries Celery + rattrapages Beat)."""
    return max(1, int(getattr(settings, "VERIFICATION_MAX_PROCESSING_ATTEMPTS", 4)))


def compute_retry_countdown(attempt: int) -> int:
    """Calcule un délai exponentiel borné (secondes) avant une nouvelle tentative."""
    base_delay = max(1, int(getattr(settings, "VERIFICATION_RETRY_BASE_DELAY_SECONDS", 10)))
    max_delay = max(
        base_delay,
        int(getattr(settings, "VERIFICATION_RETRY_MAX_DELAY_SECONDS", 120)),
    )
    exponent = max(0, attempt - 1)
    return min(base_delay * (2**exponent), max_delay)


def _record_processing_audit(
    *,
    verification: Verification,
    action: AuditAction,
    outcome: AuditOutcome,
    metadata: dict[str, object],
) -> None:
    """Enregistre une transition de traitement dans AuditLog sans donnée personnelle."""
    record_audit_event(
        action=action,
        actor_type=AuditActorType.SYSTEM,
        company=verification.company_id,
        target_type="verification",
        target=verification,
        outcome=outcome,
        metadata={"environment": verification.environment, **metadata},
    )


def acquire_verification_for_processing(
    verification_id: uuid.UUID,
    *,
    now: datetime | None = None,
) -> AcquiredVerification | None:
    """Effectue la transition atomique pending -> processing sous verrou SKIP LOCKED.

    Retourne None si la vérification n'existe pas, n'est plus en pending, est déjà
    verrouillée par un autre worker ou a déjà atteint le plafond de tentatives.
    """
    current_time = now or timezone.now()
    max_attempts = get_max_processing_attempts()
    with transaction.atomic():
        verification = (
            Verification.objects.select_for_update(skip_locked=True)
            .filter(pk=verification_id, status=VerificationStatus.PENDING)
            .first()
        )
        if verification is None:
            return None

        if verification.processing_attempts >= max_attempts:
            verification.status = VerificationStatus.FAILED
            verification.failed_at = current_time
            verification.completed_at = None
            verification.error_code = ERROR_MAX_ATTEMPTS_EXCEEDED
            verification.save(
                update_fields=["status", "failed_at", "completed_at", "error_code", "updated_at"]
            )
            _record_processing_audit(
                verification=verification,
                action=AuditAction.VERIFICATION_FAILED,
                outcome=AuditOutcome.FAILURE,
                metadata={
                    "attempt": verification.processing_attempts,
                    "error_code": ERROR_MAX_ATTEMPTS_EXCEEDED,
                },
            )
            return None

        verification.status = VerificationStatus.PROCESSING
        verification.processing_started_at = current_time
        verification.completed_at = None
        verification.failed_at = None
        verification.error_code = ""
        verification.processing_attempts += 1
        verification.save(
            update_fields=[
                "status",
                "processing_started_at",
                "completed_at",
                "failed_at",
                "error_code",
                "processing_attempts",
                "updated_at",
            ]
        )
        _record_processing_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_PROCESSING_STARTED,
            outcome=AuditOutcome.SUCCESS,
            metadata={"attempt": verification.processing_attempts},
        )
        return AcquiredVerification(
            verification_id=verification.id,
            company_id=verification.company_id,
            environment=verification.environment,
            document_type=verification.document_type,
            country=verification.country,
            attempt=verification.processing_attempts,
        )


def mark_verification_completed(
    verification_id: uuid.UUID,
    *,
    expected_attempt: int,
    now: datetime | None = None,
) -> bool:
    """Effectue la transition atomique processing -> completed avec fencing sur attempt."""
    current_time = now or timezone.now()
    with transaction.atomic():
        verification = (
            Verification.objects.select_for_update()
            .filter(
                pk=verification_id,
                status=VerificationStatus.PROCESSING,
                processing_attempts=expected_attempt,
            )
            .first()
        )
        if verification is None:
            return False

        verification.status = VerificationStatus.COMPLETED
        verification.completed_at = current_time
        verification.failed_at = None
        verification.error_code = ""
        verification.save(
            update_fields=["status", "completed_at", "failed_at", "error_code", "updated_at"]
        )
        _record_processing_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_COMPLETED,
            outcome=AuditOutcome.SUCCESS,
            metadata={"attempt": expected_attempt},
        )
        return True


def mark_verification_failed(
    verification_id: uuid.UUID,
    *,
    expected_attempt: int,
    error_code: str,
    now: datetime | None = None,
) -> bool:
    """Effectue la transition atomique processing -> failed avec fencing sur attempt."""
    normalized_code = (error_code or ERROR_PROCESSING_ENGINE_ERROR).strip()[:64]
    current_time = now or timezone.now()
    with transaction.atomic():
        verification = (
            Verification.objects.select_for_update()
            .filter(
                pk=verification_id,
                status=VerificationStatus.PROCESSING,
                processing_attempts=expected_attempt,
            )
            .first()
        )
        if verification is None:
            return False

        verification.status = VerificationStatus.FAILED
        verification.failed_at = current_time
        verification.completed_at = None
        verification.error_code = normalized_code
        verification.save(
            update_fields=["status", "failed_at", "completed_at", "error_code", "updated_at"]
        )
        _record_processing_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_FAILED,
            outcome=AuditOutcome.FAILURE,
            metadata={"attempt": expected_attempt, "error_code": normalized_code},
        )
        return True


def release_verification_for_retry(
    verification_id: uuid.UUID,
    *,
    expected_attempt: int,
    error_code: str,
) -> bool:
    """Repasse atomiquement processing -> pending sur erreur transitoire avec fencing."""
    normalized_code = (error_code or ERROR_PROCESSING_ENGINE_ERROR).strip()[:64]
    with transaction.atomic():
        verification = (
            Verification.objects.select_for_update()
            .filter(
                pk=verification_id,
                status=VerificationStatus.PROCESSING,
                processing_attempts=expected_attempt,
            )
            .first()
        )
        if verification is None:
            return False

        verification.status = VerificationStatus.PENDING
        verification.processing_started_at = None
        verification.completed_at = None
        verification.failed_at = None
        verification.error_code = ""
        verification.save(
            update_fields=[
                "status",
                "processing_started_at",
                "completed_at",
                "failed_at",
                "error_code",
                "updated_at",
            ]
        )
        _record_processing_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_RECOVERED,
            outcome=AuditOutcome.FAILURE,
            metadata={
                "attempt": expected_attempt,
                "reason": "transient_retry",
                "error_code": normalized_code,
            },
        )
        return True


def load_verification_document_pair(acquired: AcquiredVerification) -> tuple[bytes, bytes]:
    """Vérifie la présence du recto et du verso en base et lit leurs octets en stockage privé."""
    documents = list(
        VerificationDocument.objects.for_tenant(acquired.company_id, acquired.environment).filter(
            verification_id=acquired.verification_id
        )
    )
    docs_by_side = {doc.document_side: doc for doc in documents}
    front_doc = docs_by_side.get(VerificationDocumentSide.FRONT)
    back_doc = docs_by_side.get(VerificationDocumentSide.BACK)
    if front_doc is None or back_doc is None:
        raise PermanentProcessingError(
            "Les documents recto et verso sont requis avant traitement.",
            code=ERROR_MISSING_REQUIRED_DOCUMENTS,
        )

    try:
        front_bytes = read_private_document(front_doc.storage_key)
        back_bytes = read_private_document(back_doc.storage_key)
    except PrivateStorageError as exc:
        if exc.code == "DOCUMENT_NOT_FOUND":
            raise PermanentProcessingError(
                "Fichier documentaire absent du stockage privé.",
                code=ERROR_DOCUMENT_FILE_MISSING,
            ) from exc
        raise TransientProcessingError(
            "Erreur temporaire de lecture du stockage privé.",
            code=exc.code,
        ) from exc

    return front_bytes, back_bytes


def _validate_engine_result_without_persisting(result: EngineProcessingResult) -> None:
    """Contrôle la version de contrat et le statut d'erreur moteur sans stocker ni logger."""
    validate_engine_result_contract(result)
    if result.errors:
        raise PermanentProcessingError(
            "Le moteur documentaire a retourné une erreur de traitement.",
            code=ERROR_PROCESSING_ENGINE_ERROR,
        )


def _handle_transient_failure(
    acquired: AcquiredVerification,
    *,
    error_code: str,
) -> ProcessingOutcome:
    """Planifie une reprise si le plafond unique n'est pas atteint, sinon échoue."""
    if acquired.attempt < get_max_processing_attempts():
        released = release_verification_for_retry(
            acquired.verification_id,
            expected_attempt=acquired.attempt,
            error_code=error_code,
        )
        if not released:
            return ProcessingOutcome(status="skipped", attempt=acquired.attempt)
        return ProcessingOutcome(
            status="retry_scheduled",
            error_code=error_code,
            retry_countdown=compute_retry_countdown(acquired.attempt),
            attempt=acquired.attempt,
        )

    final_code = (
        ERROR_PROCESSING_TIMEOUT
        if error_code == ERROR_PROCESSING_TIMEOUT
        else ERROR_MAX_ATTEMPTS_EXCEEDED
    )
    failed = mark_verification_failed(
        acquired.verification_id,
        expected_attempt=acquired.attempt,
        error_code=final_code,
    )
    if not failed:
        return ProcessingOutcome(status="skipped", attempt=acquired.attempt)
    return ProcessingOutcome(status="failed", error_code=final_code, attempt=acquired.attempt)


def run_verification_processing(
    verification_id: uuid.UUID,
    *,
    engine: DocumentProcessingEngine | None = None,
) -> ProcessingOutcome:
    """Orchestre le traitement asynchrone atomique et idempotent d'une vérification."""
    acquired = acquire_verification_for_processing(verification_id)
    if acquired is None:
        return ProcessingOutcome(status="skipped")

    try:
        front_bytes, back_bytes = load_verification_document_pair(acquired)
        active_engine = engine or get_document_processing_engine()
        engine_result = active_engine.process_document(
            front_bytes,
            back_bytes,
            document_type=acquired.document_type,
            country=acquired.country,
        )
        # En Phase 4, le résultat simulé n'est ni persisté, ni loggé, ni mis en cache.
        _validate_engine_result_without_persisting(engine_result)
        del engine_result
    except PermanentProcessingError as exc:
        failed = mark_verification_failed(
            acquired.verification_id,
            expected_attempt=acquired.attempt,
            error_code=exc.code,
        )
        if not failed:
            return ProcessingOutcome(status="skipped", attempt=acquired.attempt)
        return ProcessingOutcome(status="failed", error_code=exc.code, attempt=acquired.attempt)
    except SoftTimeLimitExceeded:
        logger.warning(
            "Délai soft_time_limit dépassé pour verification_id=%s attempt=%s.",
            acquired.verification_id,
            acquired.attempt,
        )
        return _handle_transient_failure(acquired, error_code=ERROR_PROCESSING_TIMEOUT)
    except TransientProcessingError as exc:
        logger.warning(
            "Erreur transitoire de traitement pour verification_id=%s attempt=%s code=%s.",
            acquired.verification_id,
            acquired.attempt,
            exc.code,
        )
        return _handle_transient_failure(acquired, error_code=exc.code)
    except Exception as exc:
        # Ne jamais logger le message d'exception brut pour éviter toute fuite de chemin/PII.
        logger.error(
            "Erreur inattendue (%s) lors du traitement pour verification_id=%s attempt=%s.",
            type(exc).__name__,
            acquired.verification_id,
            acquired.attempt,
        )
        return _handle_transient_failure(acquired, error_code=ERROR_PROCESSING_ENGINE_ERROR)

    completed = mark_verification_completed(
        acquired.verification_id,
        expected_attempt=acquired.attempt,
    )
    if not completed:
        return ProcessingOutcome(status="skipped", attempt=acquired.attempt)
    return ProcessingOutcome(status="completed", attempt=acquired.attempt)


def enqueue_verification_processing(verification_id: uuid.UUID) -> bool:
    """Publie la tâche Celery de traitement avec l'UUID uniquement (jamais de PII)."""
    from apps.verifications.tasks import process_verification

    try:
        process_verification.apply_async(
            args=[str(verification_id)],
            queue=VERIFICATIONS_QUEUE,
        )
        return True
    except Exception as exc:
        # La vérification est déjà en base en pending ; le rattrapage Beat la reprendra.
        logger.error(
            "Échec de mise en file Celery (%s) pour verification_id=%s.",
            type(exc).__name__,
            verification_id,
        )
        return False
