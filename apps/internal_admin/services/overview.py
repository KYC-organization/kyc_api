"""Services d'agrégation globale de la plateforme (UTC, Decimal strict, zéro PII)."""

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import ROUND_HALF_UP, Decimal
from typing import Any

from django.db.models import Count, F, Q, Sum
from django.db.models.functions import Coalesce, TruncDay, TruncMonth
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.billing.models import Invoice, InvoiceStatus, PaymentRecord
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    CompanyStatus,
)
from apps.internal_admin.services.common import (
    INTERNAL_GRANULARITY_DAY,
    parse_granularity,
    resolve_internal_period_bounds,
)
from apps.usage.models import UsageBillingStatus, UsageRecord
from apps.verifications.models import Verification, VerificationStatus
from apps.webhooks.models import WebhookDelivery, WebhookDeliveryStatus, WebhookEndpoint

DECIMAL_ZERO = Decimal("0.00")
MONEY_QUANTIZER = Decimal("0.01")
_PENDING_APP_STATUSES: tuple[str, ...] = (
    CompanyApplicationStatus.SUBMITTED,
    CompanyApplicationStatus.UNDER_REVIEW,
    CompanyApplicationStatus.CHANGES_REQUESTED,
)


@dataclass(frozen=True)
class InternalOverviewFilters:
    """Filtres temporels UTC validés pour la vue d'ensemble plateforme."""

    date_from: datetime
    date_to: datetime
    granularity: str = INTERNAL_GRANULARITY_DAY


def _quantize_money(value: Decimal | None) -> Decimal:
    """Arrondit strictement un montant Decimal à 2 décimales avec ROUND_HALF_UP."""
    if value is None:
        return DECIMAL_ZERO
    return value.quantize(MONEY_QUANTIZER, rounding=ROUND_HALF_UP)


def parse_overview_filters(query: Mapping[str, Any]) -> InternalOverviewFilters:
    """Valide granularity et bornes UTC [from, to) (défaut 30 j, max 366 j sur day)."""
    granularity = parse_granularity(query.get("granularity"))
    date_from, date_to = resolve_internal_period_bounds(
        query,
        default_period=True,
        enforce_max_range=(granularity == INTERNAL_GRANULARITY_DAY),
    )
    assert date_from is not None and date_to is not None
    return InternalOverviewFilters(
        date_from=date_from,
        date_to=date_to,
        granularity=granularity,
    )


def _build_companies_summary() -> dict[str, Any]:
    """Agrège le nombre d'entreprises par statut sans données personnelles."""
    by_status = {status: 0 for status in CompanyStatus.values}
    rows = Company.objects.values("status").annotate(total=Count("id"))
    for row in rows:
        by_status[row["status"]] = int(row["total"])
    return {"total": sum(by_status.values()), "by_status": by_status}


def _build_applications_summary() -> dict[str, Any]:
    """Agrège les dossiers d'onboarding/production par statut et type."""
    by_status = {status: 0 for status in CompanyApplicationStatus.values}
    by_type = {app_type: 0 for app_type in CompanyApplicationType.values}
    for row in CompanyApplication.objects.values("status").annotate(total=Count("id")):
        by_status[row["status"]] = int(row["total"])
    for row in CompanyApplication.objects.values("application_type").annotate(total=Count("id")):
        by_type[row["application_type"]] = int(row["total"])
    pending_review = sum(by_status[status] for status in _PENDING_APP_STATUSES)
    return {
        "total": sum(by_status.values()),
        "pending_review": pending_review,
        "by_status": by_status,
        "by_type": by_type,
    }


def _build_verifications_summary(date_from: datetime, date_to: datetime) -> dict[str, Any]:
    """Agrège les vérifications créées dans l'intervalle UTC [date_from, date_to)."""
    queryset = Verification.objects.filter(created_at__gte=date_from, created_at__lt=date_to)
    by_status = {status: 0 for status in VerificationStatus.values}
    by_env = {env: 0 for env in APIKeyEnvironment.values}
    for row in queryset.values("status").annotate(total=Count("id")):
        by_status[row["status"]] = int(row["total"])
    for row in queryset.values("environment").annotate(total=Count("id")):
        by_env[row["environment"]] = int(row["total"])
    return {
        "total": sum(by_status.values()),
        "by_status": by_status,
        "by_environment": by_env,
    }


def _build_usage_timeline(
    queryset: Any,
    granularity: str,
) -> list[dict[str, Any]]:
    """Construit la série temporelle UTC sandbox/live des UsageRecord."""
    trunc_fn = (
        TruncDay("occurred_at", tzinfo=UTC)
        if granularity == INTERNAL_GRANULARITY_DAY
        else TruncMonth("occurred_at", tzinfo=UTC)
    )
    rows = (
        queryset.annotate(bucket=trunc_fn)
        .values("bucket")
        .annotate(
            sandbox_units=Coalesce(
                Sum("units", filter=Q(environment=APIKeyEnvironment.SANDBOX)),
                0,
            ),
            live_units=Coalesce(
                Sum("units", filter=Q(environment=APIKeyEnvironment.LIVE)),
                0,
            ),
            total_units=Coalesce(Sum("units"), 0),
        )
        .order_by("bucket")
    )
    return [
        {
            "bucket": row["bucket"].isoformat(),
            "sandbox_units": int(row["sandbox_units"]),
            "live_units": int(row["live_units"]),
            "total_units": int(row["total_units"]),
        }
        for row in rows
    ]


def _build_usage_summary(
    date_from: datetime,
    date_to: datetime,
    granularity: str,
) -> dict[str, Any]:
    """Agrège les unités UsageRecord sandbox/live dans la fenêtre UTC [date_from, date_to)."""
    queryset = UsageRecord.objects.filter(occurred_at__gte=date_from, occurred_at__lt=date_to)
    by_env = {env: {"records": 0, "units": 0} for env in APIKeyEnvironment.values}
    for row in queryset.values("environment").annotate(
        records=Count("id"),
        units=Coalesce(Sum("units"), 0),
    ):
        by_env[row["environment"]] = {
            "records": int(row["records"]),
            "units": int(row["units"]),
        }
    by_billing_status = {status: 0 for status in UsageBillingStatus.values}
    for row in queryset.values("billing_status").annotate(units=Coalesce(Sum("units"), 0)):
        by_billing_status[row["billing_status"]] = int(row["units"])
    return {
        "total_units": sum(entry["units"] for entry in by_env.values()),
        "by_environment": by_env,
        "by_billing_status": by_billing_status,
        "timeline": _build_usage_timeline(queryset, granularity),
    }


def _build_webhooks_summary(date_from: datetime, date_to: datetime) -> dict[str, Any]:
    """Agrège l'état des livraisons webhook sur la période et les endpoints actifs."""
    deliveries = WebhookDelivery.objects.filter(
        created_at__gte=date_from,
        created_at__lt=date_to,
    )
    by_status = {status: 0 for status in WebhookDeliveryStatus.values}
    for row in deliveries.values("status").annotate(total=Count("id")):
        by_status[row["status"]] = int(row["total"])
    active_endpoints = WebhookEndpoint.objects.active().count()
    return {
        "active_endpoints": active_endpoints,
        "total_deliveries": sum(by_status.values()),
        "by_status": by_status,
    }


def _empty_currency_bucket() -> dict[str, Any]:
    """Initialise un agrégat monétaire nul pour une devise donnée."""
    return {
        "invoices_total": 0,
        "by_status": {status: 0 for status in InvoiceStatus.values},
        "overdue_count": 0,
        "invoiced_amount": DECIMAL_ZERO,
        "collected_amount": DECIMAL_ZERO,
        "outstanding_amount": DECIMAL_ZERO,
    }


def _accumulate_invoice_snapshots(
    by_currency: dict[str, dict[str, Any]],
    now_utc: datetime,
) -> None:
    """Agrège les compteurs de factures par statut, échues et encours restant dû."""
    snapshot_rows = Invoice.objects.values("currency", "status").annotate(
        total=Count("id"),
        overdue=Count(
            "id",
            filter=Q(
                status__in=[InvoiceStatus.ISSUED, InvoiceStatus.PARTIALLY_PAID],
                due_at__lt=now_utc,
            ),
        ),
        outstanding=Coalesce(
            Sum(
                F("total_amount") - F("amount_paid"),
                filter=Q(status__in=[InvoiceStatus.ISSUED, InvoiceStatus.PARTIALLY_PAID]),
            ),
            DECIMAL_ZERO,
        ),
    )
    for row in snapshot_rows:
        bucket = by_currency.setdefault(row["currency"], _empty_currency_bucket())
        count = int(row["total"])
        bucket["invoices_total"] += count
        bucket["by_status"][row["status"]] = count
        bucket["overdue_count"] += int(row["overdue"])
        bucket["outstanding_amount"] = _quantize_money(
            bucket["outstanding_amount"] + (row["outstanding"] or DECIMAL_ZERO)
        )


def _accumulate_period_billing_amounts(
    by_currency: dict[str, dict[str, Any]],
    date_from: datetime,
    date_to: datetime,
) -> None:
    """Agrège les montants facturés et encaissés en Decimal sur [date_from, date_to)."""
    issued_rows = (
        Invoice.objects.filter(
            status__in=[InvoiceStatus.ISSUED, InvoiceStatus.PARTIALLY_PAID, InvoiceStatus.PAID],
        )
        .filter(
            Q(issued_at__gte=date_from, issued_at__lt=date_to)
            | Q(issued_at__isnull=True, created_at__gte=date_from, created_at__lt=date_to)
        )
        .values("currency")
        .annotate(total=Coalesce(Sum("total_amount"), DECIMAL_ZERO))
    )
    for row in issued_rows:
        bucket = by_currency.setdefault(row["currency"], _empty_currency_bucket())
        bucket["invoiced_amount"] = _quantize_money(row["total"])

    payment_rows = (
        PaymentRecord.objects.filter(paid_at__gte=date_from, paid_at__lt=date_to)
        .values("currency")
        .annotate(total=Coalesce(Sum("amount"), DECIMAL_ZERO))
    )
    for row in payment_rows:
        bucket = by_currency.setdefault(row["currency"], _empty_currency_bucket())
        bucket["collected_amount"] = _quantize_money(row["total"])


def _build_billing_summary(date_from: datetime, date_to: datetime) -> dict[str, Any]:
    """Construit la synthèse financière par devise strictement en Decimal."""
    by_currency: dict[str, dict[str, Any]] = {}
    _accumulate_invoice_snapshots(by_currency, timezone.now())
    _accumulate_period_billing_amounts(by_currency, date_from, date_to)
    return {"by_currency": dict(sorted(by_currency.items()))}


def get_internal_overview(filters: InternalOverviewFilters) -> dict[str, Any]:
    """Retourne les indicateurs agrégés de la plateforme SikaID en UTC sans PII."""
    return {
        "period": {
            "from": filters.date_from.isoformat(),
            "to": filters.date_to.isoformat(),
            "granularity": filters.granularity,
        },
        "companies": _build_companies_summary(),
        "applications": _build_applications_summary(),
        "verifications": _build_verifications_summary(filters.date_from, filters.date_to),
        "usage": _build_usage_summary(
            filters.date_from,
            filters.date_to,
            filters.granularity,
        ),
        "webhooks": _build_webhooks_summary(filters.date_from, filters.date_to),
        "billing": _build_billing_summary(filters.date_from, filters.date_to),
    }
