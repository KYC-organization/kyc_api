"""Agrégations SQL en UTC sur UsageRecord (zéro PII, zéro prix, zéro devise).

Toutes les périodes suivent la règle ``[from, to)`` en UTC (voir ``queries.py``) et les
séries temporelles sont tronquées par jour ou par mois calendaire UTC.
"""

import uuid
from datetime import UTC, datetime
from typing import Any

from django.db.models import Count, Q, Sum
from django.db.models.functions import Coalesce, TruncDay, TruncMonth

from apps.usage.models import (
    UsageBillingStatus,
    UsageRecordQuerySet,
    UsageVerificationStatus,
)
from apps.usage.services.queries import (
    USAGE_GRANULARITY_DAY,
    USAGE_GRANULARITY_MONTH,
    UsageQueryFilters,
    build_usage_queryset,
)

USAGE_AGGREGATION_TIMEZONE = "UTC"
# Axes de ventilation exposés (aucune donnée personnelle).
USAGE_BREAKDOWN_FIELDS: tuple[str, ...] = (
    "environment",
    "verification_status",
    "billing_status",
    "operation_type",
    "document_type",
)


def _units_sum(billing_status: str | None = None) -> Coalesce:
    """Somme SQL des unités, éventuellement restreinte à un billing_status (jamais NULL)."""
    if billing_status is None:
        return Coalesce(Sum("units"), 0)
    return Coalesce(Sum("units", filter=Q(billing_status=billing_status)), 0)


def _unit_annotations() -> dict[str, Any]:
    """Annotations communes : nombre d'enregistrements et unités par billing_status."""
    # L'alias 'units_sum' évite de masquer la colonne modèle 'units' dans les Sum suivants.
    return {
        "records": Count("id"),
        "units_sum": _units_sum(),
        "counted_units": _units_sum(UsageBillingStatus.COUNTED),
        "not_counted_units": _units_sum(UsageBillingStatus.NOT_COUNTED),
        "pending_rule_units": _units_sum(UsageBillingStatus.PENDING_RULE),
    }


def _status_count_annotations() -> dict[str, Any]:
    """Annotations de comptage par statut terminal (completed / failed)."""
    return {
        "completed_records": Count(
            "id",
            filter=Q(verification_status=UsageVerificationStatus.COMPLETED),
        ),
        "failed_records": Count(
            "id",
            filter=Q(verification_status=UsageVerificationStatus.FAILED),
        ),
    }


def _serialize_unit_row(row: dict[str, Any]) -> dict[str, int]:
    """Convertit une ligne agrégée SQL en compteurs entiers exposables."""
    return {
        "records": int(row["records"]),
        "units": int(row["units_sum"]),
        "counted_units": int(row["counted_units"]),
        "not_counted_units": int(row["not_counted_units"]),
        "pending_rule_units": int(row["pending_rule_units"]),
    }


def compute_usage_totals(queryset: UsageRecordQuerySet) -> dict[str, int]:
    """Calcule les totaux globaux d'enregistrements et d'unités en une requête SQL."""
    raw = queryset.aggregate(
        **_unit_annotations(),
        **_status_count_annotations(),
        simulated_records=Count("id", filter=Q(is_simulated=True)),
    )
    return {
        "total_records": int(raw["records"]),
        "total_units": int(raw["units_sum"]),
        "counted_units": int(raw["counted_units"]),
        "not_counted_units": int(raw["not_counted_units"]),
        "pending_rule_units": int(raw["pending_rule_units"]),
        "completed_records": int(raw["completed_records"]),
        "failed_records": int(raw["failed_records"]),
        "simulated_records": int(raw["simulated_records"]),
    }


def compute_usage_breakdown(
    queryset: UsageRecordQuerySet,
    *,
    field_name: str,
    exclude_empty: bool = False,
) -> list[dict[str, Any]]:
    """Ventile les unités et comptes par valeur distincte d'un axe métier sans PII."""
    scoped = queryset.exclude(**{field_name: ""}) if exclude_empty else queryset
    rows = scoped.values(field_name).annotate(**_unit_annotations()).order_by(field_name)
    return [{"key": row[field_name], **_serialize_unit_row(row)} for row in rows]


def _build_trunc_expression(granularity: str) -> TruncDay | TruncMonth:
    """Retourne l'expression de troncature temporelle PostgreSQL en UTC."""
    if granularity == USAGE_GRANULARITY_MONTH:
        return TruncMonth("occurred_at", tzinfo=UTC)
    return TruncDay("occurred_at", tzinfo=UTC)


def _format_utc_bucket(bucket_dt: datetime, granularity: str) -> str:
    """Formate un seau temporel en date (YYYY-MM-DD) ou mois (YYYY-MM) UTC."""
    utc_dt = bucket_dt.astimezone(UTC)
    if granularity == USAGE_GRANULARITY_MONTH:
        return utc_dt.strftime("%Y-%m")
    return utc_dt.strftime("%Y-%m-%d")


def compute_usage_timeseries(
    queryset: UsageRecordQuerySet,
    *,
    granularity: str = USAGE_GRANULARITY_DAY,
) -> list[dict[str, Any]]:
    """Agrège la consommation par jour ou par mois calendaire strictement en UTC."""
    rows = (
        queryset.annotate(bucket=_build_trunc_expression(granularity))
        .values("bucket")
        .annotate(**_unit_annotations(), **_status_count_annotations())
        .order_by("bucket")
    )
    return [
        {
            "period": _format_utc_bucket(row["bucket"], granularity),
            **_serialize_unit_row(row),
            "completed_records": int(row["completed_records"]),
            "failed_records": int(row["failed_records"]),
        }
        for row in rows
    ]


def compute_all_breakdowns(queryset: UsageRecordQuerySet) -> dict[str, list[dict[str, Any]]]:
    """Calcule toutes les ventilations exposées, dont comparison_result sans valeur vide."""
    breakdowns = {
        f"by_{field}": compute_usage_breakdown(queryset, field_name=field)
        for field in USAGE_BREAKDOWN_FIELDS
    }
    breakdowns["by_comparison_result"] = compute_usage_breakdown(
        queryset,
        field_name="comparison_result",
        exclude_empty=True,
    )
    return breakdowns


def _serialize_period(filters: UsageQueryFilters) -> dict[str, str | None]:
    """Expose la période effective ``[from, to)`` au format ISO-8601 UTC."""
    return {
        "from": filters.date_from.isoformat() if filters.date_from else None,
        "to": filters.date_to.isoformat() if filters.date_to else None,
    }


def build_usage_summary(
    *,
    company_id: uuid.UUID,
    filters: UsageQueryFilters,
) -> dict[str, Any]:
    """Construit le résumé agrégé complet en UTC (zéro PII, zéro tarification)."""
    queryset = build_usage_queryset(company_id=company_id, filters=filters)
    return {
        "timezone": USAGE_AGGREGATION_TIMEZONE,
        "granularity": filters.granularity,
        "period": _serialize_period(filters),
        "filters": filters.to_metadata_dict(),
        "totals": compute_usage_totals(queryset),
        **compute_all_breakdowns(queryset),
        "timeseries": compute_usage_timeseries(queryset, granularity=filters.granularity),
    }
