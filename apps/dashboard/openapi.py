"""Déclarations OpenAPI des paramètres de requête du Dashboard client."""

from drf_spectacular.utils import OpenApiParameter, OpenApiTypes

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditActorType, AuditOutcome
from apps.dashboard.services.activity import TENANT_VISIBLE_AUDIT_ACTIONS
from apps.dashboard.services.common import DASHBOARD_ALLOWED_GRANULARITIES
from apps.dashboard.services.exports import EXPORT_ALLOWED_FORMATS
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageVerificationStatus,
)
from apps.verifications.models import (
    VerificationComparisonResult,
    VerificationDocumentType,
    VerificationMode,
    VerificationStatus,
)


def _period_parameters(*, default_hint: str) -> list[OpenApiParameter]:
    """Déclare les bornes temporelles UTC ``[from, to)`` partagées."""
    return [
        OpenApiParameter(
            name="from",
            type=OpenApiTypes.STR,
            required=False,
            description=f"Borne de début inclusive en UTC (YYYY-MM-DD ou ISO-8601). {default_hint}",
        ),
        OpenApiParameter(
            name="to",
            type=OpenApiTypes.STR,
            required=False,
            description=f"Borne de fin exclusive en UTC (YYYY-MM-DD ou ISO-8601). {default_hint}",
        ),
    ]


def _pagination_parameters() -> list[OpenApiParameter]:
    """Déclare les paramètres de pagination standards du Dashboard."""
    return [
        OpenApiParameter(name="page", type=OpenApiTypes.INT, required=False),
        OpenApiParameter(name="page_size", type=OpenApiTypes.INT, required=False),
    ]


def _verification_filter_parameters(*, default_hint: str) -> list[OpenApiParameter]:
    """Déclare les filtres communs de recherche et d'export des vérifications."""
    enum_specs = (
        ("environment", list(APIKeyEnvironment.values)),
        ("status", list(VerificationStatus.values)),
        ("mode", list(VerificationMode.values)),
        ("document_type", list(VerificationDocumentType.values)),
        ("comparison_result", list(VerificationComparisonResult.values)),
    )
    params = _period_parameters(default_hint=default_hint)
    params.extend(
        OpenApiParameter(name=name, type=OpenApiTypes.STR, enum=choices, required=False)
        for name, choices in enum_specs
    )
    params.extend(
        [
            OpenApiParameter(name="api_key_id", type=OpenApiTypes.UUID, required=False),
            OpenApiParameter(
                name="external_reference",
                type=OpenApiTypes.STR,
                required=False,
                description=(
                    "Référence client exacte (sans donnée personnelle : ne jamais y stocker "
                    "de nom, date de naissance ou numéro de CNI)."
                ),
            ),
        ]
    )
    return params


def _export_format_parameter() -> OpenApiParameter:
    """Déclare le paramètre export_format (évite toute collision avec ?format= de DRF)."""
    return OpenApiParameter(
        name="export_format",
        type=OpenApiTypes.STR,
        enum=list(EXPORT_ALLOWED_FORMATS),
        required=False,
        description="Format d'export (csv par défaut ou json). Ne pas utiliser ?format=.",
    )


def build_summary_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI de GET /api/v1/companies/{company_id}/dashboard/summary."""
    params = _period_parameters(default_hint="Par défaut : 30 derniers jours UTC.")
    params.extend(
        [
            OpenApiParameter(
                name="environment",
                type=OpenApiTypes.STR,
                enum=list(APIKeyEnvironment.values),
                required=False,
            ),
            OpenApiParameter(
                name="granularity",
                type=OpenApiTypes.STR,
                enum=list(DASHBOARD_ALLOWED_GRANULARITIES),
                required=False,
                description="Granularité UTC (day par défaut, max 366 jours).",
            ),
        ]
    )
    return params


def build_verifications_list_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI de GET /api/v1/companies/{company_id}/dashboard/verifications."""
    return [
        *_verification_filter_parameters(default_hint="Optionnel pour l'historique paginé."),
        *_pagination_parameters(),
    ]


def build_activity_list_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI de GET /api/v1/companies/{company_id}/dashboard/activity."""
    params = _period_parameters(default_hint="Optionnel pour l'activité paginée.")
    params.extend(
        [
            OpenApiParameter(
                name="action",
                type=OpenApiTypes.STR,
                enum=sorted(TENANT_VISIBLE_AUDIT_ACTIONS),
                required=False,
            ),
            OpenApiParameter(
                name="outcome",
                type=OpenApiTypes.STR,
                enum=list(AuditOutcome.values),
                required=False,
            ),
            OpenApiParameter(
                name="actor_type",
                type=OpenApiTypes.STR,
                enum=list(AuditActorType.values),
                required=False,
            ),
            OpenApiParameter(name="target_type", type=OpenApiTypes.STR, required=False),
            OpenApiParameter(name="target_id", type=OpenApiTypes.UUID, required=False),
            *_pagination_parameters(),
        ]
    )
    return params


def build_export_verifications_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI de GET .../dashboard/exports/verifications."""
    return [
        _export_format_parameter(),
        *_verification_filter_parameters(default_hint="Par défaut : 30 j UTC (max 366 j)."),
    ]


def build_export_usage_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI de GET .../dashboard/exports/usage."""
    enum_specs = (
        ("environment", list(APIKeyEnvironment.values)),
        ("verification_status", list(UsageVerificationStatus.values)),
        ("billing_status", list(UsageBillingStatus.values)),
        ("operation_type", list(UsageOperationType.values)),
        ("document_type", list(VerificationDocumentType.values)),
        ("comparison_result", list(VerificationComparisonResult.values)),
    )
    params = [
        _export_format_parameter(),
        *_period_parameters(default_hint="Par défaut : 30 j UTC (max 366 j)."),
    ]
    params.extend(
        OpenApiParameter(name=name, type=OpenApiTypes.STR, enum=choices, required=False)
        for name, choices in enum_specs
    )
    params.append(OpenApiParameter(name="api_key_id", type=OpenApiTypes.UUID, required=False))
    return params
