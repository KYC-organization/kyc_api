"""Service de consultation globale du journal d'audit (sans IP ni User-Agent)."""

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.db.models import QuerySet

from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.audit_logs.services import sanitize_audit_metadata
from apps.internal_admin.services.common import (
    clean_optional_str,
    parse_optional_enum,
    parse_optional_uuid,
    resolve_internal_period_bounds,
)


@dataclass(frozen=True)
class InternalAuditFilters:
    """Filtres validés pour la consultation globale de AuditLog en UTC."""

    company_id: uuid.UUID | None = None
    action: str | None = None
    outcome: str | None = None
    actor_type: str | None = None
    actor_user_id: uuid.UUID | None = None
    target_type: str | None = None
    target_id: uuid.UUID | None = None
    date_from: datetime | None = None
    date_to: datetime | None = None


def parse_audit_filters(query: Mapping[str, Any]) -> InternalAuditFilters:
    """Valide les filtres multi-dimensions et les bornes UTC [from, to) d'audit global."""
    date_from, date_to = resolve_internal_period_bounds(
        query,
        default_period=False,
        enforce_max_range=False,
    )
    return InternalAuditFilters(
        company_id=parse_optional_uuid(query.get("company_id"), field_name="company_id"),
        action=parse_optional_enum(
            query.get("action"),
            allowed=AuditAction.values,
            field_name="action",
            code="INVALID_AUDIT_ACTION",
        ),
        outcome=parse_optional_enum(
            query.get("outcome"),
            allowed=AuditOutcome.values,
            field_name="outcome",
            code="INVALID_AUDIT_OUTCOME",
        ),
        actor_type=parse_optional_enum(
            query.get("actor_type"),
            allowed=AuditActorType.values,
            field_name="actor_type",
            code="INVALID_AUDIT_ACTOR_TYPE",
        ),
        actor_user_id=parse_optional_uuid(
            query.get("actor_user_id"),
            field_name="actor_user_id",
        ),
        target_type=clean_optional_str(query.get("target_type")),
        target_id=parse_optional_uuid(query.get("target_id"), field_name="target_id"),
        date_from=date_from,
        date_to=date_to,
    )


def _apply_audit_filters(
    queryset: QuerySet[AuditLog],
    filters: InternalAuditFilters,
) -> QuerySet[AuditLog]:
    """Applique les filtres exacts et temporels UTC sur AuditLog."""
    exact_filters = {
        "company_id": filters.company_id,
        "action": filters.action,
        "outcome": filters.outcome,
        "actor_type": filters.actor_type,
        "actor_user_id": filters.actor_user_id,
        "target_type": filters.target_type,
        "target_id": filters.target_id,
        "created_at__gte": filters.date_from,
        "created_at__lt": filters.date_to,
    }
    active = {key: value for key, value in exact_filters.items() if value is not None}
    return queryset.filter(**active) if active else queryset


def list_internal_audit_logs(filters: InternalAuditFilters) -> QuerySet[AuditLog]:
    """Retourne les entrées AuditLog filtrées et triées de la plus récente à la plus ancienne."""
    return _apply_audit_filters(AuditLog.objects.all(), filters).order_by("-created_at")


def serialize_internal_audit_entry(entry: AuditLog) -> dict[str, Any]:
    """Projette un AuditLog sans ip_address ni user_agent avec metadata réassainie."""
    return {
        "id": str(entry.id),
        "company_id": str(entry.company_id) if entry.company_id else None,
        "actor_type": entry.actor_type,
        "actor_user_id": str(entry.actor_user_id) if entry.actor_user_id else None,
        "actor_api_key_id": str(entry.actor_api_key_id) if entry.actor_api_key_id else None,
        "action": entry.action,
        "target_type": entry.target_type,
        "target_id": str(entry.target_id) if entry.target_id else None,
        "outcome": entry.outcome,
        "metadata": sanitize_audit_metadata(entry.metadata),
        "request_id": entry.request_id,
        "created_at": entry.created_at.isoformat(),
    }
