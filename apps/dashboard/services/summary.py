"""Service de synthèse Dashboard (UTC ``[from, to)``, zéro PII, zéro prix)."""

import uuid
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any

from django.db.models import Count, Q
from django.db.models.functions import TruncDay, TruncMonth
from django.utils import timezone

from apps.api_keys.models import APIKey, APIKeyEnvironment, APIKeyStatus
from apps.companies.models import Company, Membership, MembershipStatus
from apps.dashboard.exceptions import DashboardValidationError
from apps.dashboard.services.common import (
    DASHBOARD_GRANULARITY_DAY,
    parse_granularity,
    parse_optional_enum,
    resolve_period_bounds,
)
from apps.usage.exceptions import UsageValidationError
from apps.usage.services.aggregations import build_usage_summary
from apps.usage.services.queries import parse_usage_summary_filters
from apps.verifications.models import (
    Verification,
    VerificationComparisonResult,
    VerificationQuerySet,
    VerificationStatus,
)
from apps.webhooks.models import WebhookEndpoint

_VERIF_BREAKDOWN_FIELDS: tuple[str, ...] = (
    "status",
    "mode",
    "document_type",
)


def _verification_totals_annotations() -> dict[str, Any]:
    """Construit les annotations SQL de comptage par statut technique et verdict."""
    return {
        "total": Count("id"),
        "pending": Count("id", filter=Q(status=VerificationStatus.PENDING)),
        "processing": Count("id", filter=Q(status=VerificationStatus.PROCESSING)),
        "completed": Count("id", filter=Q(status=VerificationStatus.COMPLETED)),
        "failed": Count("id", filter=Q(status=VerificationStatus.FAILED)),
        "match": Count("id", filter=Q(comparison_result=VerificationComparisonResult.MATCH)),
        "mismatch": Count("id", filter=Q(comparison_result=VerificationComparisonResult.MISMATCH)),
        "inconclusive": Count(
            "id",
            filter=Q(comparison_result=VerificationComparisonResult.INCONCLUSIVE),
        ),
    }


def _compute_verification_totals(queryset: VerificationQuerySet) -> dict[str, int]:
    """Agrège les totaux opérationnels des vérifications sans aucune PII."""
    row = queryset.aggregate(**_verification_totals_annotations())
    return {key: int(row.get(key) or 0) for key in _verification_totals_annotations()}


def _compute_verification_breakdown(
    queryset: VerificationQuerySet,
    field_name: str,
) -> list[dict[str, Any]]:
    """Ventile les vérifications par dimension non sensible."""
    rows = (
        queryset.values(field_name)
        .annotate(count=Count("id"))
        .order_by(field_name)
    )
    return [{"key": str(row[field_name]), "count": int(row["count"])} for row in rows]


def _compute_comparison_breakdown(queryset: VerificationQuerySet) -> list[dict[str, Any]]:
    """Ventile les verdicts de comparaison uniquement (valeurs vides exclues)."""
    rows = (
        queryset.exclude(comparison_result="")
        .values("comparison_result")
        .annotate(count=Count("id"))
        .order_by("comparison_result")
    )
    return [{"key": str(row["comparison_result"]), "count": int(row["count"])} for row in rows]


def _format_period_bucket(value: datetime, granularity: str) -> str:
    """Formate un seau temporel UTC en ``YYYY-MM-DD`` ou ``YYYY-MM``."""
    utc_value = value.astimezone(UTC)
    if granularity == DASHBOARD_GRANULARITY_DAY:
        return utc_value.strftime("%Y-%m-%d")
    return utc_value.strftime("%Y-%m")


def _timeseries_annotations() -> dict[str, Any]:
    """Construit les compteurs par seau temporel pour les vérifications."""
    return {
        "total": Count("id"),
        "completed": Count("id", filter=Q(status=VerificationStatus.COMPLETED)),
        "failed": Count("id", filter=Q(status=VerificationStatus.FAILED)),
        "match": Count("id", filter=Q(comparison_result=VerificationComparisonResult.MATCH)),
        "mismatch": Count("id", filter=Q(comparison_result=VerificationComparisonResult.MISMATCH)),
        "inconclusive": Count(
            "id",
            filter=Q(comparison_result=VerificationComparisonResult.INCONCLUSIVE),
        ),
    }


def _compute_verification_timeseries(
    queryset: VerificationQuerySet,
    granularity: str,
) -> list[dict[str, Any]]:
    """Calcule la série temporelle des vérifications tronquée en UTC."""
    trunc_expr = (
        TruncDay("created_at", tzinfo=UTC)
        if granularity == DASHBOARD_GRANULARITY_DAY
        else TruncMonth("created_at", tzinfo=UTC)
    )
    rows = (
        queryset.annotate(bucket=trunc_expr)
        .values("bucket")
        .annotate(**_timeseries_annotations())
        .order_by("bucket")
    )
    return [
        {
            "period": _format_period_bucket(row["bucket"], granularity),
            **{key: int(row[key]) for key in _timeseries_annotations()},
        }
        for row in rows
        if row["bucket"] is not None
    ]


def _compute_resource_counters(company_id: uuid.UUID, environment: str | None) -> dict[str, int]:
    """Compte les ressources actives de l'entreprise (membres, clés API, webhooks)."""
    active_members = Membership.objects.filter(
        company_id=company_id,
        status=MembershipStatus.ACTIVE,
    ).count()

    api_keys_qs = APIKey.objects.filter(
        company_id=company_id,
        status=APIKeyStatus.ACTIVE,
        expires_at__gt=timezone.now(),
    )
    webhooks_qs = WebhookEndpoint.objects.filter(
        company_id=company_id,
        is_active=True,
        deleted_at__isnull=True,
    )
    if environment is not None:
        api_keys_qs = api_keys_qs.filter(environment=environment)
        webhooks_qs = webhooks_qs.filter(environment=environment)

    return {
        "active_members": active_members,
        "active_api_keys": api_keys_qs.count(),
        "active_webhook_endpoints": webhooks_qs.count(),
    }


def _build_usage_section(
    *,
    company_id: uuid.UUID,
    date_from: datetime,
    date_to: datetime,
    environment: str | None,
    granularity: str,
) -> dict[str, Any]:
    """Réutilise apps.usage.services.aggregations.build_usage_summary sans duplication."""
    usage_query = {
        "from": date_from.isoformat(),
        "to": date_to.isoformat(),
        "granularity": granularity,
        "environment": environment,
    }
    try:
        usage_filters = parse_usage_summary_filters(usage_query)
    except UsageValidationError as exc:
        raise DashboardValidationError(exc.message, code=exc.code) from exc
    return build_usage_summary(company_id=company_id, filters=usage_filters)


def _build_verifications_section(
    *,
    company_id: uuid.UUID,
    date_from: datetime,
    date_to: datetime,
    environment: str | None,
    granularity: str,
) -> dict[str, Any]:
    """Assemble totaux, ventilations et série temporelle des vérifications."""
    queryset = Verification.objects.filter(
        company_id=company_id,
        created_at__gte=date_from,
        created_at__lt=date_to,
    )
    if environment is not None:
        queryset = queryset.filter(environment=environment)

    breakdowns = {
        f"by_{field}": _compute_verification_breakdown(queryset, field)
        for field in _VERIF_BREAKDOWN_FIELDS
    }
    breakdowns["by_comparison_result"] = _compute_comparison_breakdown(queryset)

    return {
        "totals": _compute_verification_totals(queryset),
        **breakdowns,
        "timeseries": _compute_verification_timeseries(queryset, granularity),
    }


def build_dashboard_summary(
    *,
    company: Company,
    query: Mapping[str, Any],
) -> dict[str, Any]:
    """Construit la vue d'ensemble Dashboard en UTC ``[from, to)`` sans PII ni prix."""
    granularity = parse_granularity(query.get("granularity"))
    environment = parse_optional_enum(
        query.get("environment"),
        allowed=APIKeyEnvironment.values,
        field_name="environment",
    )
    date_from, date_to = resolve_period_bounds(
        query,
        default_period=True,
        enforce_max_range=(granularity == DASHBOARD_GRANULARITY_DAY),
    )
    assert date_from is not None and date_to is not None

    return {
        "timezone": "UTC",
        "granularity": granularity,
        "period": {
            "from": date_from.astimezone(UTC).isoformat(),
            "to": date_to.astimezone(UTC).isoformat(),
        },
        "environment": environment,
        "verifications": _build_verifications_section(
            company_id=company.id,
            date_from=date_from,
            date_to=date_to,
            environment=environment,
            granularity=granularity,
        ),
        "usage": _build_usage_section(
            company_id=company.id,
            date_from=date_from,
            date_to=date_to,
            environment=environment,
            granularity=granularity,
        ),
        "resources": _compute_resource_counters(company.id, environment),
    }
