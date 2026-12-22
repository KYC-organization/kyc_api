"""Machine à états atomique, idempotente et cloisonnée pour le traitement asynchrone."""

import logging
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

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
    build_safe_engine_metadata,
    get_document_processing_engine,
    validate_engine_metadata_whitelist,
    validate_engine_result_contract,
)
from apps.verifications.exceptions import PrivateStorageError
from apps.verifications.matching import (
    compare_declared_with_extraction,
    resolve_mrz_checksums,
)
from apps.verifications.models import (
    Verification,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services.crypto import VerificationCryptoError, decrypt_declared_data
from apps.verifications.services.storage import read_private_document

logger = logging.getLogger(__name__)

VERIFICATIONS_QUEUE = "verifications"

ERROR_MISSING_REQUIRED_DOCUMENTS = "MISSING_REQUIRED_DOCUMENTS"
ERROR_DOCUMENT_FILE_MISSING = "DOCUMENT_FILE_MISSING"
ERROR_PROCESSING_ENGINE_ERROR = "PROCESSING_ENGINE_ERROR"
ERROR_PROCESSING_TIMEOUT = "PROCESSING_TIMEOUT"
ERROR_MAX_ATTEMPTS_EXCEEDED = "PROCESSING_MAX_ATTEMPTS_EXCEEDED"
ERROR_DECLARED_DATA_UNAVAILABLE = "DECLARED_DATA_UNAVAILABLE"

# Hook post-commit enregistré par apps.webhooks.apps.WebhooksConfig.ready() (DAG sans cycle).
VerificationTerminalHook = Callable[[Verification], Any]
_verification_terminal_hook: VerificationTerminalHook | None = None
# Hook atomique intra-transactionnel enregistré par apps.usage.apps.UsageConfig.ready().
_verification_usage_recorder: VerificationTerminalHook | None = None


def register_verification_terminal_hook(hook: VerificationTerminalHook | None) -> None:
    """Enregistre le hook post-commit notifié lors d'une transition completed ou failed."""
    global _verification_terminal_hook
    _verification_terminal_hook = hook


def register_verification_usage_recorder(recorder: VerificationTerminalHook | None) -> None:
    """Enregistre le service atomique appelé dans la transaction de transition terminale."""
    global _verification_usage_recorder
    _verification_usage_recorder = recorder


def invoke_verification_usage_recorder(verification: Verification) -> None:
    """Enregistre le UsageRecord dans la transaction en cours (toute erreur provoque rollback)."""
    recorder = _verification_usage_recorder
    if recorder is None:
        return
    recorder(verification)


def schedule_verification_terminal_notification(verification: Verification) -> None:
    """Planifie le hook terminal en post-commit sans jamais faire échouer la transition."""
    hook = _verification_terminal_hook
    if hook is None:
        return
    verification_id = verification.id

    def _invoke_hook() -> None:
        try:
            hook(verification)
        except Exception as exc:
            # Une erreur webhook ne doit jamais invalider une transition terminale de vérification.
            logger.error(
                "Erreur du hook terminal webhook (%s) pour verification_id=%s.",
                type(exc).__name__,
                verification_id,
            )

    transaction.on_commit(_invoke_hook)


@dataclass(frozen=True)
class AcquiredVerification:
    """Contexte technique non-PII d'une vérification verrouillée pour traitement."""

    verification_id: uuid.UUID
    company_id: uuid.UUID
    environment: str
    mode: str
    document_type: str
    country: str
    attempt: int


@dataclass(frozen=True)
class LoadedDocumentPair:
    """Octets originaux et content_type recto/verso prêts pour le moteur (sans ré-encodage)."""

    front_bytes: bytes
    back_bytes: bytes
    front_content_type: str
    back_content_type: str


@dataclass(frozen=True)
class _EvaluationPayload:
    """Sortie strictement non-PII calculée en mémoire pour finaliser la vérification."""

    comparison_result: str
    field_verdicts: dict[str, Any]
    engine_metadata: dict[str, Any]
    verdict_counts: dict[str, int] | None = None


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
            # Effacement atomique des données déclarées dès l'état final failed.
            verification.declared_data_encrypted = ""
            verification.declared_data_key_version = None
            verification.save(
                update_fields=[
                    "status",
                    "failed_at",
                    "completed_at",
                    "error_code",
                    "declared_data_encrypted",
                    "declared_data_key_version",
                    "updated_at",
                ]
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
            invoke_verification_usage_recorder(verification)
            schedule_verification_terminal_notification(verification)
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
            mode=verification.mode,
            document_type=verification.document_type,
            country=verification.country,
            attempt=verification.processing_attempts,
        )


def mark_verification_completed(
    verification_id: uuid.UUID,
    *,
    expected_attempt: int,
    comparison_result: str = "",
    field_verdicts: dict[str, Any] | None = None,
    engine_metadata: dict[str, Any] | None = None,
    verdict_counts: dict[str, int] | None = None,
    now: datetime | None = None,
) -> bool:
    """Effectue la transition atomique processing -> completed et efface declared_data_encrypted."""
    safe_metadata = (
        validate_engine_metadata_whitelist(engine_metadata) if engine_metadata else {}
    )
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
        verification.comparison_result = comparison_result
        verification.field_verdicts = dict(field_verdicts) if field_verdicts else {}
        verification.engine_metadata = safe_metadata
        # Effacement atomique des données déclarées chiffrées dans la même transaction.
        verification.declared_data_encrypted = ""
        verification.declared_data_key_version = None
        verification.save(
            update_fields=[
                "status",
                "completed_at",
                "failed_at",
                "error_code",
                "comparison_result",
                "field_verdicts",
                "engine_metadata",
                "declared_data_encrypted",
                "declared_data_key_version",
                "updated_at",
            ]
        )
        audit_meta: dict[str, object] = {
            "attempt": expected_attempt,
            "mode": verification.mode,
            "comparison_result": comparison_result or None,
            "is_simulated": safe_metadata.get("is_simulated"),
        }
        if verdict_counts:
            audit_meta.update(verdict_counts)
        _record_processing_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_COMPLETED,
            outcome=AuditOutcome.SUCCESS,
            metadata=audit_meta,
        )
        invoke_verification_usage_recorder(verification)
        schedule_verification_terminal_notification(verification)
        return True


def mark_verification_failed(
    verification_id: uuid.UUID,
    *,
    expected_attempt: int,
    error_code: str,
    now: datetime | None = None,
) -> bool:
    """Effectue la transition atomique processing -> failed et efface declared_data_encrypted."""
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
        # Effacement atomique des données déclarées chiffrées dès l'état final failed.
        verification.declared_data_encrypted = ""
        verification.declared_data_key_version = None
        verification.save(
            update_fields=[
                "status",
                "failed_at",
                "completed_at",
                "error_code",
                "declared_data_encrypted",
                "declared_data_key_version",
                "updated_at",
            ]
        )
        _record_processing_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_FAILED,
            outcome=AuditOutcome.FAILURE,
            metadata={"attempt": expected_attempt, "error_code": normalized_code},
        )
        invoke_verification_usage_recorder(verification)
        schedule_verification_terminal_notification(verification)
        return True


def release_verification_for_retry(
    verification_id: uuid.UUID,
    *,
    expected_attempt: int,
    error_code: str,
) -> bool:
    """Repasse atomiquement processing -> pending sur erreur transitoire avec fencing.

    Conserve intentionnellement declared_data_encrypted afin que les retries et le
    rattrapage Beat puissent relancer la comparaison.
    """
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


def load_verification_document_pair(acquired: AcquiredVerification) -> LoadedDocumentPair:
    """Vérifie la présence du recto et du verso en base et lit leurs octets originaux."""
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

    return LoadedDocumentPair(
        front_bytes=front_bytes,
        back_bytes=back_bytes,
        front_content_type=front_doc.content_type,
        back_content_type=back_doc.content_type,
    )


def _load_declared_data_in_memory(acquired: AcquiredVerification) -> dict[str, str]:
    """Charge et déchiffre declared_data uniquement en mémoire pour le mode verification."""
    row = (
        Verification.objects.for_tenant(acquired.company_id, acquired.environment)
        .filter(pk=acquired.verification_id)
        .values("declared_data_encrypted", "declared_data_key_version")
        .first()
    )
    if not row or not row["declared_data_encrypted"] or not row["declared_data_key_version"]:
        raise PermanentProcessingError(
            "Les données déclarées chiffrées sont indisponibles pour la comparaison.",
            code=ERROR_DECLARED_DATA_UNAVAILABLE,
        )
    try:
        return decrypt_declared_data(
            row["declared_data_encrypted"],
            int(row["declared_data_key_version"]),
        )
    except VerificationCryptoError as exc:
        raise PermanentProcessingError(
            "Échec de déchiffrement des données déclarées.",
            code=ERROR_DECLARED_DATA_UNAVAILABLE,
        ) from exc


def _validate_engine_result_without_persisting(result: EngineProcessingResult) -> None:
    """Contrôle la version de contrat et le statut d'erreur moteur sans stocker ni logger."""
    validate_engine_result_contract(result)
    if result.errors:
        raise PermanentProcessingError(
            "Le moteur documentaire a retourné une erreur de traitement.",
            code=ERROR_PROCESSING_ENGINE_ERROR,
        )


def _evaluate_engine_result(
    acquired: AcquiredVerification,
    engine_result: EngineProcessingResult,
) -> _EvaluationPayload:
    """Calcule en mémoire les verdicts non-PII (verification) ou métadonnées (extraction)."""
    _validate_engine_result_without_persisting(engine_result)

    if acquired.mode == VerificationMode.VERIFICATION:
        declared_data: dict[str, str] | None = None
        try:
            declared_data = _load_declared_data_in_memory(acquired)
            outcome = compare_declared_with_extraction(declared_data, engine_result)
            return _EvaluationPayload(
                comparison_result=outcome.overall_result,
                field_verdicts=outcome.serialize_field_verdicts(),
                engine_metadata=outcome.engine_metadata,
                verdict_counts=outcome.count_verdict_statuses(),
            )
        finally:
            # Libération immédiate du dictionnaire en clair dès la fin du calcul.
            declared_data = None

    mrz_report = resolve_mrz_checksums(engine_result.mrz)
    safe_metadata = build_safe_engine_metadata(
        engine_result,
        mrz_checksums_valid=mrz_report.all_valid,
    )
    return _EvaluationPayload(
        comparison_result="",
        field_verdicts={},
        engine_metadata=safe_metadata,
        verdict_counts=None,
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
    """Orchestre le traitement asynchrone atomique, idempotent et sans persistance de PII."""
    acquired = acquire_verification_for_processing(verification_id)
    if acquired is None:
        return ProcessingOutcome(status="skipped")

    engine_result: EngineProcessingResult | None = None
    try:
        docs = load_verification_document_pair(acquired)
        active_engine = engine or get_document_processing_engine()
        engine_result = active_engine.process_document(
            docs.front_bytes,
            docs.back_bytes,
            document_type=acquired.document_type,
            country=acquired.country,
            front_content_type=docs.front_content_type,
            back_content_type=docs.back_content_type,
        )
        evaluation = _evaluate_engine_result(acquired, engine_result)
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
        # Ne jamais logger le message d'exception brut ni de variable locale sensible.
        logger.error(
            "Erreur inattendue (%s) lors du traitement pour verification_id=%s attempt=%s.",
            type(exc).__name__,
            acquired.verification_id,
            acquired.attempt,
        )
        return _handle_transient_failure(acquired, error_code=ERROR_PROCESSING_ENGINE_ERROR)
    finally:
        # Aucune valeur extraite n'est conservée en mémoire après évaluation.
        engine_result = None

    completed = mark_verification_completed(
        acquired.verification_id,
        expected_attempt=acquired.attempt,
        comparison_result=evaluation.comparison_result,
        field_verdicts=evaluation.field_verdicts,
        engine_metadata=evaluation.engine_metadata,
        verdict_counts=evaluation.verdict_counts,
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
        # L'erreur broker ne fait jamais échouer le POST : le rattrapage Beat reprendra la main.
        logger.error(
            "Échec d'enfilement Celery (%s) pour verification_id=%s ; reprise via rattrapage.",
            type(exc).__name__,
            verification_id,
        )
        return False
