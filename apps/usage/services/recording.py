"""Enregistrement atomique et idempotent des UsageRecord sur transitions terminales."""

import uuid
from datetime import UTC, datetime

from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.usage.exceptions import UsageValidationError
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.verifications.models import Verification, VerificationMode, VerificationStatus

DEFAULT_VERIFICATION_UNITS = 1


def build_verification_idempotency_key(verification_id: uuid.UUID) -> str:
    """Construit la clé d'idempotence déterministe d'une vérification terminale."""
    return f"verification:{verification_id}:terminal"


def resolve_operation_type(mode: str) -> str:
    """Convertit un mode de vérification MVP en type d'opération de consommation."""
    if mode == VerificationMode.EXTRACTION:
        return UsageOperationType.DOCUMENT_EXTRACTION
    if mode == VerificationMode.VERIFICATION:
        return UsageOperationType.DOCUMENT_VERIFICATION
    raise UsageValidationError(
        f"Mode de vérification non comptabilisable : {mode!r}.",
        code="UNSUPPORTED_USAGE_OPERATION",
    )


def resolve_terminal_status(status: str) -> str:
    """Valide que le statut de la vérification est terminal (completed ou failed)."""
    if status == VerificationStatus.COMPLETED:
        return UsageVerificationStatus.COMPLETED
    if status == VerificationStatus.FAILED:
        return UsageVerificationStatus.FAILED
    raise UsageValidationError(
        "Un UsageRecord ne peut être créé que pour une vérification terminale.",
        code="NON_TERMINAL_VERIFICATION",
    )


def resolve_is_simulated(verification: Verification) -> bool:
    """Extrait l'indicateur booléen is_simulated des métadonnées moteur non sensibles."""
    metadata = verification.engine_metadata
    if not isinstance(metadata, dict):
        return False
    return metadata.get("is_simulated") is True


def determine_billing_status(
    *,
    environment: str,
    verification_status: str,
    is_simulated: bool,
) -> str:
    """Détermine le billing_status neutre sans prix, devise ni taxe.

    Règles Phase 7 :
    - sandbox ou simulation -> not_counted ;
    - live + réel + completed -> counted ;
    - live + réel + failed -> pending_rule (en attente des règles contractuelles).
    """
    if environment == APIKeyEnvironment.SANDBOX or is_simulated:
        return UsageBillingStatus.NOT_COUNTED
    if verification_status == UsageVerificationStatus.COMPLETED:
        return UsageBillingStatus.COUNTED
    if verification_status == UsageVerificationStatus.FAILED:
        return UsageBillingStatus.PENDING_RULE
    raise UsageValidationError(
        "Impossible de déterminer billing_status pour ce statut terminal.",
        code="INVALID_USAGE_BILLING_STATUS",
    )


def resolve_occurred_at(verification: Verification, terminal_status: str) -> datetime:
    """Retourne l'horodatage UTC de la transition terminale de la vérification."""
    raw_dt = (
        verification.completed_at
        if terminal_status == UsageVerificationStatus.COMPLETED
        else verification.failed_at
    )
    effective_dt = raw_dt or timezone.now()
    if timezone.is_naive(effective_dt):
        return timezone.make_aware(effective_dt, UTC)
    return effective_dt.astimezone(UTC)


def _find_matching_usage_record(
    *,
    verification_id: uuid.UUID,
    idempotency_key: str,
) -> UsageRecord | None:
    """Retourne un UsageRecord existant uniquement si verification_id et idempotency_key concordent.

    Lève une erreur explicite (USAGE_IDEMPOTENCY_CONFLICT) en cas de divergence afin de ne
    jamais masquer une collision entre une vérification et une autre clé d'idempotence.
    """
    by_verification = UsageRecord.objects.filter(verification_id=verification_id).first()
    if by_verification is not None:
        if by_verification.idempotency_key != idempotency_key:
            raise UsageValidationError(
                "Conflit d'idempotence : verification_id existe déjà avec une autre clé.",
                code="USAGE_IDEMPOTENCY_CONFLICT",
                http_status=409,
            )
        return by_verification

    by_key = UsageRecord.objects.filter(idempotency_key=idempotency_key).first()
    if by_key is not None and by_key.verification_id != verification_id:
        raise UsageValidationError(
            "Conflit d'idempotence : idempotency_key existe déjà pour une autre vérification.",
            code="USAGE_IDEMPOTENCY_CONFLICT",
            http_status=409,
        )
    return by_key


def _build_usage_record_kwargs(verification: Verification) -> dict[str, object]:
    """Construit le dictionnaire normalisé d'attributs immuables d'un UsageRecord."""
    terminal_status = resolve_terminal_status(verification.status)
    is_simulated = resolve_is_simulated(verification)
    is_completed = terminal_status == UsageVerificationStatus.COMPLETED
    return {
        "company_id": verification.company_id,
        "environment": verification.environment,
        "verification_id": verification.id,
        "api_key_id": verification.api_key_id,
        "idempotency_key": build_verification_idempotency_key(verification.id),
        "operation_type": resolve_operation_type(verification.mode),
        "document_type": verification.document_type,
        "country": verification.country.upper(),
        "verification_status": terminal_status,
        "comparison_result": verification.comparison_result if is_completed else "",
        "error_code": "" if is_completed else verification.error_code,
        "is_simulated": is_simulated,
        "units": DEFAULT_VERIFICATION_UNITS,
        "billing_status": determine_billing_status(
            environment=verification.environment,
            verification_status=terminal_status,
            is_simulated=is_simulated,
        ),
        "occurred_at": resolve_occurred_at(verification, terminal_status),
    }


def record_verification_usage(verification: Verification) -> tuple[UsageRecord, bool]:
    """Insère de façon idempotente le UsageRecord d'une vérification terminale.

    Doit être appelé à l'intérieur de la transaction atomique de transition terminale :
    - En cas de doublon exact (même verification_id et même idempotency_key), le savepoint
      absorbe la collision d'unicité et retourne ``(existing, False)`` sans annuler la
      transaction externe.
    - Si verification_id existe déjà avec une autre idempotency_key, une erreur explicite
      ``UsageValidationError`` (``USAGE_IDEMPOTENCY_CONFLICT``) est levée.
    - Toute autre erreur de base de données remonte afin de provoquer le rollback complet
      de la transition terminale (garantissant aucune vérification terminale sans UsageRecord).
    """
    fields = _build_usage_record_kwargs(verification)
    idempotency_key = str(fields["idempotency_key"])
    try:
        with transaction.atomic():
            return UsageRecord.objects.create(**fields), True
    except IntegrityError as exc:
        existing = _find_matching_usage_record(
            verification_id=verification.id,
            idempotency_key=idempotency_key,
        )
        if existing is not None:
            return existing, False
        raise exc
