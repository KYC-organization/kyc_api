"""Service de rattrapage périodique des vérifications bloquées en processing ou pending."""

import logging
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.verifications.models import Verification, VerificationStatus
from apps.verifications.services.processing import (
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    enqueue_verification_processing,
    get_max_processing_attempts,
    invoke_verification_usage_recorder,
    schedule_verification_terminal_notification,
)

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class StalledRecoverySummary:
    """Compteurs non sensibles d'une passe de rattrapage périodique."""

    requeued_processing: int = 0
    failed_processing: int = 0
    requeued_pending: int = 0
    failed_pending: int = 0


def _get_stale_processing_seconds() -> int:
    """Retourne le délai au-delà duquel une vérification en processing est jugée bloquée."""
    return max(1, int(getattr(settings, "VERIFICATION_STALE_PROCESSING_SECONDS", 300)))


def _get_stale_pending_seconds() -> int:
    """Retourne le délai au-delà duquel une vérification en pending doit être ré-enfilée."""
    return max(1, int(getattr(settings, "VERIFICATION_STALE_PENDING_SECONDS", 300)))


def _record_recovery_audit(
    *,
    verification: Verification,
    action: AuditAction,
    outcome: AuditOutcome,
    metadata: dict[str, object],
) -> None:
    """Enregistre un événement de rattrapage dans AuditLog sans donnée personnelle."""
    record_audit_event(
        action=action,
        actor_type=AuditActorType.SYSTEM,
        company=verification.company_id,
        target_type="verification",
        target=verification,
        outcome=outcome,
        metadata={"environment": verification.environment, **metadata},
    )


def _fail_verification_at_cap(
    *,
    verification: Verification,
    current_time: datetime,
    reason: str,
) -> None:
    """Bascule une vérification au plafond en failed et efface declared_data_encrypted."""
    verification.status = VerificationStatus.FAILED
    verification.failed_at = current_time
    verification.completed_at = None
    verification.error_code = ERROR_MAX_ATTEMPTS_EXCEEDED
    # Effacement atomique dès l'état final (ck_verif_decl_erased_terminal).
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
    _record_recovery_audit(
        verification=verification,
        action=AuditAction.VERIFICATION_FAILED,
        outcome=AuditOutcome.FAILURE,
        metadata={
            "attempt": verification.processing_attempts,
            "reason": reason,
            "error_code": ERROR_MAX_ATTEMPTS_EXCEEDED,
        },
    )
    invoke_verification_usage_recorder(verification)
    schedule_verification_terminal_notification(verification)


def _recover_single_stalled_processing(
    verification_id: uuid.UUID,
    *,
    expected_attempt: int,
    processing_cutoff: datetime,
    current_time: datetime,
    max_attempts: int,
) -> str:
    """Rattrape une vérification bloquée en processing avec fencing sur processing_attempts."""
    with transaction.atomic():
        verification = (
            Verification.objects.select_for_update(skip_locked=True)
            .filter(
                pk=verification_id,
                status=VerificationStatus.PROCESSING,
                processing_attempts=expected_attempt,
                processing_started_at__lte=processing_cutoff,
            )
            .first()
        )
        if verification is None:
            return "skipped"

        if verification.processing_attempts >= max_attempts:
            _fail_verification_at_cap(
                verification=verification,
                current_time=current_time,
                reason="stalled_processing_cap_reached",
            )
            return "failed"

        # Transition processing -> pending conforme à ck_verif_state_pending ;
        # processing_attempts est conservé pour partager le plafond unique.
        Verification.objects.filter(pk=verification.id).update(
            status=VerificationStatus.PENDING,
            processing_started_at=None,
            completed_at=None,
            failed_at=None,
            error_code="",
            updated_at=current_time,
        )
        _record_recovery_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_RECOVERED,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "attempt": expected_attempt,
                "reason": "stalled_processing",
            },
        )
        target_id = verification.id
        transaction.on_commit(lambda: enqueue_verification_processing(target_id))
        return "requeued"


def _recover_single_stalled_pending(
    verification_id: uuid.UUID,
    *,
    pending_cutoff: datetime,
    current_time: datetime,
    max_attempts: int,
) -> str:
    """Ré-enfile une vérification restée en pending trop longtemps (ou l'échoue au plafond)."""
    with transaction.atomic():
        verification = (
            Verification.objects.select_for_update(skip_locked=True)
            .filter(
                pk=verification_id,
                status=VerificationStatus.PENDING,
                created_at__lte=pending_cutoff,
                updated_at__lte=pending_cutoff,
            )
            .first()
        )
        if verification is None:
            return "skipped"

        if verification.processing_attempts >= max_attempts:
            _fail_verification_at_cap(
                verification=verification,
                current_time=current_time,
                reason="stalled_pending_cap_reached",
            )
            return "failed"

        # Rafraîchit updated_at avec current_time pour éviter les ré-enfilements en rafale.
        Verification.objects.filter(pk=verification.id).update(updated_at=current_time)
        _record_recovery_audit(
            verification=verification,
            action=AuditAction.VERIFICATION_RECOVERED,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "attempt": verification.processing_attempts,
                "reason": "stalled_pending",
            },
        )
        target_id = verification.id
        transaction.on_commit(lambda: enqueue_verification_processing(target_id))
        return "requeued"


def recover_stalled_verifications(
    *,
    now: datetime | None = None,
    batch_size: int = 100,
) -> StalledRecoverySummary:
    """Détecte et rattrape les vérifications bloquées en processing ou restées en pending."""
    current_time = now or timezone.now()
    limit = max(1, int(batch_size))
    max_attempts = get_max_processing_attempts()

    processing_cutoff = current_time - timedelta(seconds=_get_stale_processing_seconds())
    pending_cutoff = current_time - timedelta(seconds=_get_stale_pending_seconds())

    stale_processing_candidates = list(
        Verification.objects.filter(
            status=VerificationStatus.PROCESSING,
            processing_started_at__lte=processing_cutoff,
        )
        .order_by("processing_started_at")
        .values_list("id", "processing_attempts")[:limit]
    )

    requeued_processing = 0
    failed_processing = 0
    handled_processing_ids: list[uuid.UUID] = []
    for verification_id, attempt in stale_processing_candidates:
        outcome = _recover_single_stalled_processing(
            verification_id,
            expected_attempt=attempt,
            processing_cutoff=processing_cutoff,
            current_time=current_time,
            max_attempts=max_attempts,
        )
        if outcome == "requeued":
            requeued_processing += 1
            handled_processing_ids.append(verification_id)
        elif outcome == "failed":
            failed_processing += 1
            handled_processing_ids.append(verification_id)

    stale_pending_qs = Verification.objects.filter(
        status=VerificationStatus.PENDING,
        created_at__lte=pending_cutoff,
        updated_at__lte=pending_cutoff,
    )
    if handled_processing_ids:
        stale_pending_qs = stale_pending_qs.exclude(pk__in=handled_processing_ids)
    stale_pending_candidates = list(
        stale_pending_qs.order_by("created_at").values_list("id", flat=True)[:limit]
    )

    requeued_pending = 0
    failed_pending = 0
    for verification_id in stale_pending_candidates:
        outcome = _recover_single_stalled_pending(
            verification_id,
            pending_cutoff=pending_cutoff,
            current_time=current_time,
            max_attempts=max_attempts,
        )
        if outcome == "requeued":
            requeued_pending += 1
        elif outcome == "failed":
            failed_pending += 1

    summary = StalledRecoverySummary(
        requeued_processing=requeued_processing,
        failed_processing=failed_processing,
        requeued_pending=requeued_pending,
        failed_pending=failed_pending,
    )
    if any(
        (
            summary.requeued_processing,
            summary.failed_processing,
            summary.requeued_pending,
            summary.failed_pending,
        )
    ):
        logger.info(
            "Passe de rattrapage terminée : processing_requeued=%s processing_failed=%s "
            "pending_requeued=%s pending_failed=%s.",
            summary.requeued_processing,
            summary.failed_processing,
            summary.requeued_pending,
            summary.failed_pending,
        )
    return summary
