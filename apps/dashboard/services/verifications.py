"""Service Dashboard de recherche et détail des vérifications (zéro PII, tenant-scoped)."""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from apps.api_keys.models import APIKeyEnvironment
from apps.companies.models import Company
from apps.dashboard.exceptions import DashboardNotFoundError, DashboardValidationError
from apps.dashboard.services.common import (
    clean_optional_str,
    parse_optional_enum,
    parse_optional_uuid,
    resolve_period_bounds,
)
from apps.verifications.exceptions import VerificationValidationError
from apps.verifications.models import (
    Verification,
    VerificationComparisonResult,
    VerificationDocumentType,
    VerificationMode,
    VerificationQuerySet,
    VerificationStatus,
)
from apps.verifications.services.verifications import (
    filter_verifications_for_tenant,
    validate_external_reference,
)


@dataclass(frozen=True)
class DashboardVerificationFilters:
    """Filtres validés pour l'historique et l'export des vérifications Dashboard."""

    date_from: datetime | None = None
    date_to: datetime | None = None
    environment: str | None = None
    status: str | None = None
    mode: str | None = None
    document_type: str | None = None
    comparison_result: str | None = None
    api_key_id: uuid.UUID | None = None
    external_reference: str | None = None

    def to_metadata_dict(self) -> dict[str, str | None]:
        """Expose les filtres actifs sous forme sérialisable non sensible."""
        return {
            "environment": self.environment,
            "status": self.status,
            "mode": self.mode,
            "document_type": self.document_type,
            "comparison_result": self.comparison_result,
            "api_key_id": str(self.api_key_id) if self.api_key_id else None,
            "has_external_reference": "true" if self.external_reference else None,
        }


def _parse_external_reference_filter(raw_value: Any) -> str | None:
    """Valide le filtre external_reference avec les règles métier de verifications."""
    cleaned = clean_optional_str(raw_value)
    if cleaned is None:
        return None
    try:
        return validate_external_reference(cleaned)
    except VerificationValidationError as exc:
        raise DashboardValidationError(exc.message, code=exc.code) from exc


def _parse_enum_verification_filters(query: Mapping[str, Any]) -> dict[str, str | None]:
    """Valide les filtres énumérés de recherche des vérifications."""
    specs = (
        ("environment", APIKeyEnvironment.values),
        ("status", VerificationStatus.values),
        ("mode", VerificationMode.values),
        ("document_type", VerificationDocumentType.values),
        ("comparison_result", VerificationComparisonResult.values),
    )
    return {
        field: parse_optional_enum(query.get(field), allowed=allowed, field_name=field)
        for field, allowed in specs
    }


def parse_dashboard_verification_filters(
    query: Mapping[str, Any],
    *,
    default_period: bool = False,
    enforce_max_range: bool = False,
) -> DashboardVerificationFilters:
    """Valide l'ensemble des filtres Dashboard de recherche/export des vérifications."""
    date_from, date_to = resolve_period_bounds(
        query,
        default_period=default_period,
        enforce_max_range=enforce_max_range,
    )
    enums = _parse_enum_verification_filters(query)
    return DashboardVerificationFilters(
        date_from=date_from,
        date_to=date_to,
        **enums,
        api_key_id=parse_optional_uuid(query.get("api_key_id"), field_name="api_key_id"),
        external_reference=_parse_external_reference_filter(query.get("external_reference")),
    )


def _base_verification_queryset(
    company: Company,
    filters: DashboardVerificationFilters,
) -> VerificationQuerySet:
    """Construit le QuerySet initial en réutilisant le service de apps.verifications."""
    if filters.environment is not None:
        return filter_verifications_for_tenant(
            company=company,
            environment=filters.environment,
            status_filter=filters.status,
            external_reference=filters.external_reference,
        )
    queryset = Verification.objects.filter(company_id=company.id).prefetch_related("documents")
    if filters.status is not None:
        queryset = queryset.filter(status=filters.status)
    if filters.external_reference is not None:
        queryset = queryset.filter(external_reference=filters.external_reference)
    return queryset


def list_dashboard_verifications(
    *,
    company: Company,
    filters: DashboardVerificationFilters,
) -> VerificationQuerySet:
    """Retourne les vérifications filtrées pour l'entreprise (intervalle UTC ``[from, to)``)."""
    queryset = _base_verification_queryset(company, filters)
    if filters.date_from is not None:
        queryset = queryset.filter(created_at__gte=filters.date_from)
    if filters.date_to is not None:
        queryset = queryset.filter(created_at__lt=filters.date_to)
    if filters.mode is not None:
        queryset = queryset.filter(mode=filters.mode)
    if filters.document_type is not None:
        queryset = queryset.filter(document_type=filters.document_type)
    if filters.comparison_result is not None:
        queryset = queryset.filter(comparison_result=filters.comparison_result)
    if filters.api_key_id is not None:
        queryset = queryset.filter(api_key_id=filters.api_key_id)
    return queryset.order_by("-created_at")


def get_dashboard_verification(
    *,
    company: Company,
    verification_id: uuid.UUID,
) -> Verification:
    """Retourne un dossier appartenant strictement à company ; lève 404 sinon."""
    verification = (
        Verification.objects.filter(company_id=company.id, pk=verification_id)
        .prefetch_related("documents")
        .first()
    )
    if verification is None:
        raise DashboardNotFoundError(
            "Dossier de vérification introuvable pour cette entreprise.",
            code="VERIFICATION_NOT_FOUND",
        )
    return verification
