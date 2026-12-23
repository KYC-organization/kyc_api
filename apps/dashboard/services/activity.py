"""Service d'activité récente tenant basé sur AuditLog (liste blanche stricte, zéro interne)."""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.db.models import Q, QuerySet

from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.audit_logs.services import sanitize_audit_metadata
from apps.companies.models import Company, InternalRoleAssignment
from apps.dashboard.services.common import (
    clean_optional_str,
    parse_optional_enum,
    parse_optional_uuid,
    resolve_period_bounds,
)

# Liste blanche stricte d'actions visibles par le tenant.
# Exclut explicitement internal.*, auth.*, mfa.* et api_key.auth_failed.
TENANT_VISIBLE_AUDIT_ACTIONS: frozenset[str] = frozenset(
    {
        AuditAction.COMPANY_ONBOARDING_SUBMITTED,
        AuditAction.COMPANY_PRODUCTION_SUBMITTED,
        AuditAction.COMPANY_OWNERSHIP_TRANSFERRED,
        AuditAction.COMPANY_CLOSED,
        AuditAction.COMPANY_SUSPENDED,
        AuditAction.COMPANY_REACTIVATED,
        AuditAction.MEMBERSHIP_INVITED,
        AuditAction.MEMBERSHIP_INVITATION_REVOKED,
        AuditAction.MEMBERSHIP_JOINED,
        AuditAction.MEMBERSHIP_ROLE_CHANGED,
        AuditAction.MEMBERSHIP_SUSPENDED,
        AuditAction.MEMBERSHIP_REACTIVATED,
        AuditAction.MEMBERSHIP_REMOVED,
        AuditAction.ROLE_CREATED,
        AuditAction.ROLE_UPDATED,
        AuditAction.ROLE_DELETED,
        AuditAction.API_KEY_CREATED,
        AuditAction.API_KEY_ROTATED,
        AuditAction.API_KEY_REVOKED,
        AuditAction.API_KEY_EXPIRED,
        AuditAction.VERIFICATION_CREATED,
        AuditAction.VERIFICATION_DOCUMENT_STORED,
        AuditAction.VERIFICATION_REJECTED,
        AuditAction.VERIFICATION_PROCESSING_STARTED,
        AuditAction.VERIFICATION_COMPLETED,
        AuditAction.VERIFICATION_FAILED,
        AuditAction.VERIFICATION_RECOVERED,
        AuditAction.VERIFICATION_DOCUMENTS_PURGED,
        AuditAction.WEBHOOK_CREATED,
        AuditAction.WEBHOOK_UPDATED,
        AuditAction.WEBHOOK_SECRET_ROTATED,
        AuditAction.WEBHOOK_DELETED,
        AuditAction.WEBHOOK_DELIVERY_SUCCEEDED,
        AuditAction.WEBHOOK_DELIVERY_FAILED,
        AuditAction.DASHBOARD_REPORT_EXPORTED,
    }
)

# Clés additionnelles jamais retournées dans metadata côté Dashboard client.
_STRIPPED_METADATA_KEYS: frozenset[str] = frozenset(
    {
        "ip_address",
        "user_agent",
        "remote_addr",
        "email",
        "raw_email",
        "email_sha256",
        "email_hash",
        "incident_ref",
        "internal_note",
    }
)


@dataclass(frozen=True)
class DashboardActivityFilters:
    """Filtres validés pour la consultation de l'activité récente de l'entreprise."""

    date_from: datetime | None = None
    date_to: datetime | None = None
    action: str | None = None
    outcome: str | None = None
    actor_type: str | None = None
    target_type: str | None = None
    target_id: uuid.UUID | None = None


def parse_dashboard_activity_filters(query: Mapping[str, Any]) -> DashboardActivityFilters:
    """Valide les filtres d'activité tenant (rejet 400 pour internal.*/auth.*/mfa.*)."""
    date_from, date_to = resolve_period_bounds(
        query,
        default_period=False,
        enforce_max_range=False,
    )
    return DashboardActivityFilters(
        date_from=date_from,
        date_to=date_to,
        action=parse_optional_enum(
            query.get("action"),
            allowed=TENANT_VISIBLE_AUDIT_ACTIONS,
            field_name="action",
            code="INVALID_ACTIVITY_ACTION",
        ),
        outcome=parse_optional_enum(
            query.get("outcome"),
            allowed=AuditOutcome.values,
            field_name="outcome",
        ),
        actor_type=parse_optional_enum(
            query.get("actor_type"),
            allowed=AuditActorType.values,
            field_name="actor_type",
        ),
        target_type=clean_optional_str(query.get("target_type")),
        target_id=parse_optional_uuid(query.get("target_id"), field_name="target_id"),
    )


def _strip_disallowed_metadata(raw_metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Assainit récursivement et retire les clés réseau/personnelles/internes résiduelles."""
    sanitized = sanitize_audit_metadata(raw_metadata)
    return _drop_keys_recursive(sanitized)


def _drop_keys_recursive(value: Any) -> Any:
    """Retire récursivement les clés interdites d'un arbre JSON."""
    if isinstance(value, dict):
        return {
            key: _drop_keys_recursive(item)
            for key, item in value.items()
            if str(key).strip().lower() not in _STRIPPED_METADATA_KEYS
        }
    if isinstance(value, list):
        return [_drop_keys_recursive(item) for item in value]
    return value


def sanitize_activity_metadata(raw_metadata: Mapping[str, Any] | None) -> dict[str, Any]:
    """Retourne un dictionnaire de métadonnées d'activité sûr pour exposition Dashboard."""
    return _strip_disallowed_metadata(raw_metadata)


def _apply_activity_filters(
    queryset: QuerySet[AuditLog],
    filters: DashboardActivityFilters,
) -> QuerySet[AuditLog]:
    """Applique les filtres UTC et dimensions sur le QuerySet d'activité tenant."""
    if filters.date_from is not None:
        queryset = queryset.filter(created_at__gte=filters.date_from)
    if filters.date_to is not None:
        queryset = queryset.filter(created_at__lt=filters.date_to)
    if filters.action is not None:
        queryset = queryset.filter(action=filters.action)
    if filters.outcome is not None:
        queryset = queryset.filter(outcome=filters.outcome)
    if filters.actor_type is not None:
        queryset = queryset.filter(actor_type=filters.actor_type)
    if filters.target_type is not None:
        queryset = queryset.filter(target_type=filters.target_type)
    if filters.target_id is not None:
        queryset = queryset.filter(target_id=filters.target_id)
    return queryset


def list_dashboard_activity(
    *,
    company: Company,
    filters: DashboardActivityFilters,
) -> QuerySet[AuditLog]:
    """Retourne les événements d'audit strictement tenant et hors staff interne SikaID."""
    internal_user_ids = InternalRoleAssignment.objects.values("user_id")
    queryset = (
        AuditLog.objects.filter(
            company_id=company.id,
            action__in=TENANT_VISIBLE_AUDIT_ACTIONS,
        )
        # Préserve explicitement les événements SYSTEM/API_KEY où actor_user_id est NULL.
        .filter(Q(actor_user_id__isnull=True) | ~Q(actor_user_id__in=internal_user_ids))
    )
    return _apply_activity_filters(queryset, filters).order_by("-created_at")
