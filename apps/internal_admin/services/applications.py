"""Services de consultation globale des dossiers CompanyApplication (onboarding / prod)."""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from django.db.models import F, QuerySet

from apps.companies.models import (
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
)
from apps.internal_admin.exceptions import InternalAdminNotFoundError
from apps.internal_admin.services.common import parse_optional_enum, parse_optional_uuid


@dataclass(frozen=True)
class InternalApplicationFilters:
    """Filtres validés pour la liste des dossiers d'entreprises."""

    status: str | None = None
    application_type: str | None = None
    company_id: uuid.UUID | None = None


def parse_application_filters(query: Mapping[str, Any]) -> InternalApplicationFilters:
    """Valide les paramètres de filtrage des dossiers d'entreprise."""
    return InternalApplicationFilters(
        status=parse_optional_enum(
            query.get("status"),
            allowed=CompanyApplicationStatus.values,
            field_name="status",
            code="INVALID_APPLICATION_STATUS",
        ),
        application_type=parse_optional_enum(
            query.get("application_type"),
            allowed=CompanyApplicationType.values,
            field_name="application_type",
            code="INVALID_APPLICATION_TYPE",
        ),
        company_id=parse_optional_uuid(query.get("company_id"), field_name="company_id"),
    )


def list_internal_applications(
    filters: InternalApplicationFilters,
) -> QuerySet[CompanyApplication]:
    """Retourne les dossiers CompanyApplication filtrés, du plus récent au plus ancien."""
    queryset = CompanyApplication.objects.select_related("company").all()
    if filters.status is not None:
        queryset = queryset.filter(status=filters.status)
    if filters.application_type is not None:
        queryset = queryset.filter(application_type=filters.application_type)
    if filters.company_id is not None:
        queryset = queryset.filter(company_id=filters.company_id)
    return queryset.order_by(F("submitted_at").desc(nulls_last=True), "-created_at")


def get_internal_application_detail(application_id: uuid.UUID) -> CompanyApplication:
    """Retourne un dossier CompanyApplication par UUID ou lève 404."""
    application = (
        CompanyApplication.objects.select_related("company")
        .filter(pk=application_id)
        .first()
    )
    if application is None:
        raise InternalAdminNotFoundError(
            "Dossier entreprise introuvable.",
            code="COMPANY_APPLICATION_NOT_FOUND",
        )
    return application
