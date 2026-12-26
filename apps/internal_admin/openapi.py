"""Constructeurs de paramètres OpenAPI pour l'administration interne et le support."""

from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiParameter

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditActorType, AuditOutcome
from apps.companies.models import CompanyApplicationStatus, CompanyApplicationType
from apps.internal_admin.models import InternalSupportNoteCategory
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageVerificationStatus,
)
from apps.verifications.models import VerificationMode, VerificationStatus
from apps.webhooks.models import WebhookDeliveryStatus, WebhookEventType


def _utc_bounds_parameters() -> list[OpenApiParameter]:
    """Paramètres standards de fenêtre temporelle UTC [from, to)."""
    return [
        OpenApiParameter(
            name="from",
            type=OpenApiTypes.DATETIME,
            location=OpenApiParameter.QUERY,
            required=False,
            description="Borne UTC de début inclusive (ISO-8601).",
        ),
        OpenApiParameter(
            name="to",
            type=OpenApiTypes.DATETIME,
            location=OpenApiParameter.QUERY,
            required=False,
            description="Borne UTC de fin exclusive (ISO-8601).",
        ),
    ]


def _pagination_parameters() -> list[OpenApiParameter]:
    """Paramètres standards de pagination bornée."""
    return [
        OpenApiParameter(
            name="page",
            type=OpenApiTypes.INT,
            location=OpenApiParameter.QUERY,
            required=False,
            description="Numéro de page (défaut : 1).",
        ),
        OpenApiParameter(
            name="page_size",
            type=OpenApiTypes.INT,
            location=OpenApiParameter.QUERY,
            required=False,
            description="Taille de page (défaut : 25, max : 100).",
        ),
    ]


def build_overview_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI pour GET /api/v1/internal/overview."""
    return [
        *_utc_bounds_parameters(),
        OpenApiParameter(
            name="granularity",
            type=OpenApiTypes.STR,
            location=OpenApiParameter.QUERY,
            required=False,
            enum=["day", "month"],
            description="Granularité de série temporelle (day par défaut, max 366j, ou month).",
        ),
    ]


def build_applications_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI pour GET /api/v1/internal/applications."""
    return [
        OpenApiParameter(
            name="status",
            type=OpenApiTypes.STR,
            location=OpenApiParameter.QUERY,
            required=False,
            enum=CompanyApplicationStatus.values,
        ),
        OpenApiParameter(
            name="application_type",
            type=OpenApiTypes.STR,
            location=OpenApiParameter.QUERY,
            required=False,
            enum=CompanyApplicationType.values,
        ),
        OpenApiParameter(
            name="company_id",
            type=OpenApiTypes.UUID,
            location=OpenApiParameter.QUERY,
            required=False,
        ),
        *_pagination_parameters(),
    ]


def build_audit_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI pour GET /api/v1/internal/audit-logs."""
    return [
        OpenApiParameter(name="company_id", type=OpenApiTypes.UUID, required=False),
        OpenApiParameter(name="action", type=OpenApiTypes.STR, required=False),
        OpenApiParameter(
            name="outcome",
            type=OpenApiTypes.STR,
            required=False,
            enum=AuditOutcome.values,
        ),
        OpenApiParameter(
            name="actor_type",
            type=OpenApiTypes.STR,
            required=False,
            enum=AuditActorType.values,
        ),
        OpenApiParameter(name="actor_user_id", type=OpenApiTypes.UUID, required=False),
        OpenApiParameter(name="target_type", type=OpenApiTypes.STR, required=False),
        OpenApiParameter(name="target_id", type=OpenApiTypes.UUID, required=False),
        *_utc_bounds_parameters(),
        *_pagination_parameters(),
    ]


def build_support_notes_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI pour GET /api/v1/internal/support/companies/{company_id}/notes."""
    return [
        OpenApiParameter(
            name="category",
            type=OpenApiTypes.STR,
            required=False,
            enum=InternalSupportNoteCategory.values,
        ),
        *_pagination_parameters(),
    ]


def build_support_verifications_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI pour GET /api/v1/internal/support/verifications."""
    return [
        OpenApiParameter(name="company_id", type=OpenApiTypes.UUID, required=False),
        OpenApiParameter(
            name="environment",
            type=OpenApiTypes.STR,
            required=False,
            enum=APIKeyEnvironment.values,
        ),
        OpenApiParameter(
            name="status",
            type=OpenApiTypes.STR,
            required=False,
            enum=VerificationStatus.values,
        ),
        OpenApiParameter(
            name="mode",
            type=OpenApiTypes.STR,
            required=False,
            enum=VerificationMode.values,
        ),
        *_utc_bounds_parameters(),
        *_pagination_parameters(),
    ]


def build_support_usage_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI pour GET /api/v1/internal/support/usage."""
    return [
        OpenApiParameter(name="company_id", type=OpenApiTypes.UUID, required=False),
        OpenApiParameter(
            name="environment",
            type=OpenApiTypes.STR,
            required=False,
            enum=APIKeyEnvironment.values,
        ),
        OpenApiParameter(
            name="billing_status",
            type=OpenApiTypes.STR,
            required=False,
            enum=UsageBillingStatus.values,
        ),
        OpenApiParameter(
            name="verification_status",
            type=OpenApiTypes.STR,
            required=False,
            enum=UsageVerificationStatus.values,
        ),
        OpenApiParameter(
            name="operation_type",
            type=OpenApiTypes.STR,
            required=False,
            enum=UsageOperationType.values,
        ),
        OpenApiParameter(name="is_simulated", type=OpenApiTypes.BOOL, required=False),
        *_utc_bounds_parameters(),
        *_pagination_parameters(),
    ]


def build_support_webhook_deliveries_parameters() -> list[OpenApiParameter]:
    """Paramètres OpenAPI pour GET /api/v1/internal/support/webhook-deliveries."""
    return [
        OpenApiParameter(name="company_id", type=OpenApiTypes.UUID, required=False),
        OpenApiParameter(
            name="environment",
            type=OpenApiTypes.STR,
            required=False,
            enum=APIKeyEnvironment.values,
        ),
        OpenApiParameter(
            name="status",
            type=OpenApiTypes.STR,
            required=False,
            enum=WebhookDeliveryStatus.values,
        ),
        OpenApiParameter(
            name="event_type",
            type=OpenApiTypes.STR,
            required=False,
            enum=WebhookEventType.values,
        ),
        OpenApiParameter(name="endpoint_id", type=OpenApiTypes.UUID, required=False),
        *_utc_bounds_parameters(),
        *_pagination_parameters(),
    ]
