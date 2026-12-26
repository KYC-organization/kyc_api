"""Services de diagnostic support sur les vérifications et la consommation UsageRecord."""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.db.models import Count, QuerySet

from apps.api_keys.models import APIKeyEnvironment
from apps.internal_admin.exceptions import InternalAdminNotFoundError
from apps.internal_admin.services.common import (
    parse_optional_bool,
    parse_optional_enum,
    parse_optional_uuid,
    resolve_internal_period_bounds,
)
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.verifications.models import Verification, VerificationMode, VerificationStatus


@dataclass(frozen=True)
class SupportVerificationFilters:
    """Filtres validés pour la vue support des vérifications (sans PII ni documents)."""

    company_id: uuid.UUID | None = None
    environment: str | None = None
    status: str | None = None
    mode: str | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None


@dataclass(frozen=True)
class SupportUsageFilters:
    """Filtres validés pour la vue support des enregistrements UsageRecord."""

    company_id: uuid.UUID | None = None
    environment: str | None = None
    billing_status: str | None = None
    verification_status: str | None = None
    operation_type: str | None = None
    is_simulated: bool | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None


def parse_support_verification_filters(query: Mapping[str, Any]) -> SupportVerificationFilters:
    """Valide les filtres de recherche support des vérifications."""
    date_from, date_to = resolve_internal_period_bounds(
        query,
        default_period=False,
        enforce_max_range=False,
    )
    return SupportVerificationFilters(
        company_id=parse_optional_uuid(query.get("company_id"), field_name="company_id"),
        environment=parse_optional_enum(
            query.get("environment"),
            allowed=APIKeyEnvironment.values,
            field_name="environment",
        ),
        status=parse_optional_enum(
            query.get("status"),
            allowed=VerificationStatus.values,
            field_name="status",
        ),
        mode=parse_optional_enum(
            query.get("mode"),
            allowed=VerificationMode.values,
            field_name="mode",
        ),
        date_from=date_from,
        date_to=date_to,
    )


def list_support_verifications(
    filters: SupportVerificationFilters,
) -> QuerySet[Verification]:
    """Retourne les vérifications filtrées avec document_count sans charger les documents."""
    queryset = Verification.objects.annotate(document_count=Count("documents"))
    exact_filters = {
        "company_id": filters.company_id,
        "environment": filters.environment,
        "status": filters.status,
        "mode": filters.mode,
        "created_at__gte": filters.date_from,
        "created_at__lt": filters.date_to,
    }
    active = {key: value for key, value in exact_filters.items() if value is not None}
    if active:
        queryset = queryset.filter(**active)
    return queryset.order_by("-created_at")


def get_support_verification_detail(verification_id: uuid.UUID) -> Verification:
    """Retourne le détail technique sûr d'une vérification ou lève 404."""
    verification = (
        Verification.objects.annotate(document_count=Count("documents"))
        .filter(pk=verification_id)
        .first()
    )
    if verification is None:
        raise InternalAdminNotFoundError(
            "Vérification introuvable.",
            code="VERIFICATION_NOT_FOUND",
        )
    return verification


def serialize_support_verification(verification: Verification) -> dict[str, Any]:
    """Projette une Verification sans CNI, storage_key, sha256 ni données déclarées."""
    doc_count = getattr(verification, "document_count", None)
    if doc_count is None:
        doc_count = verification.documents.count()
    return {
        "id": str(verification.id),
        "company_id": str(verification.company_id),
        "environment": verification.environment,
        "api_key_id": str(verification.api_key_id),
        "mode": verification.mode,
        "document_type": verification.document_type,
        "country": verification.country,
        "external_reference": verification.external_reference,
        "status": verification.status,
        "comparison_result": verification.comparison_result,
        "field_verdicts": dict(verification.field_verdicts or {}),
        "error_code": verification.error_code,
        "processing_attempts": verification.processing_attempts,
        "document_count": int(doc_count),
        "processing_started_at": (
            verification.processing_started_at.isoformat()
            if verification.processing_started_at
            else None
        ),
        "completed_at": (
            verification.completed_at.isoformat() if verification.completed_at else None
        ),
        "failed_at": verification.failed_at.isoformat() if verification.failed_at else None,
        "documents_purged_at": (
            verification.documents_purged_at.isoformat()
            if verification.documents_purged_at
            else None
        ),
        "created_at": verification.created_at.isoformat(),
        "expires_at": verification.expires_at.isoformat(),
    }


def parse_support_usage_filters(query: Mapping[str, Any]) -> SupportUsageFilters:
    """Valide les filtres de recherche support sur UsageRecord."""
    date_from, date_to = resolve_internal_period_bounds(
        query,
        default_period=False,
        enforce_max_range=False,
    )
    return SupportUsageFilters(
        company_id=parse_optional_uuid(query.get("company_id"), field_name="company_id"),
        environment=parse_optional_enum(
            query.get("environment"),
            allowed=APIKeyEnvironment.values,
            field_name="environment",
        ),
        billing_status=parse_optional_enum(
            query.get("billing_status"),
            allowed=UsageBillingStatus.values,
            field_name="billing_status",
        ),
        verification_status=parse_optional_enum(
            query.get("verification_status"),
            allowed=UsageVerificationStatus.values,
            field_name="verification_status",
        ),
        operation_type=parse_optional_enum(
            query.get("operation_type"),
            allowed=UsageOperationType.values,
            field_name="operation_type",
        ),
        is_simulated=parse_optional_bool(
            query.get("is_simulated"),
            field_name="is_simulated",
        ),
        date_from=date_from,
        date_to=date_to,
    )


def list_support_usage_records(filters: SupportUsageFilters) -> QuerySet[UsageRecord]:
    """Retourne les enregistrements UsageRecord filtrés sans PII ni montants."""
    exact_filters = {
        "company_id": filters.company_id,
        "environment": filters.environment,
        "billing_status": filters.billing_status,
        "verification_status": filters.verification_status,
        "operation_type": filters.operation_type,
        "is_simulated": filters.is_simulated,
        "occurred_at__gte": filters.date_from,
        "occurred_at__lt": filters.date_to,
    }
    active = {key: value for key, value in exact_filters.items() if value is not None}
    queryset = UsageRecord.objects.filter(**active) if active else UsageRecord.objects.all()
    return queryset.order_by("-occurred_at", "-created_at")


def serialize_support_usage_record(record: UsageRecord) -> dict[str, Any]:
    """Projette un UsageRecord sans données personnelles ni prix."""
    return {
        "id": str(record.id),
        "company_id": str(record.company_id),
        "environment": record.environment,
        "verification_id": str(record.verification_id),
        "api_key_id": str(record.api_key_id),
        "operation_type": record.operation_type,
        "document_type": record.document_type,
        "country": record.country,
        "verification_status": record.verification_status,
        "comparison_result": record.comparison_result,
        "error_code": record.error_code,
        "is_simulated": record.is_simulated,
        "units": record.units,
        "billing_status": record.billing_status,
        "occurred_at": record.occurred_at.isoformat(),
        "created_at": record.created_at.isoformat(),
    }
