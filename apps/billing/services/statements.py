"""Calcul des relevés de facturation UTC à partir de UsageRecord et des tarifs historisés.

Règle de tarification par paliers (progressive / tranche par tranche) :
Pour un volume V sur un même couple (operation_type, document_type) et une même grille
tarifaire en vigueur à la date UTC des opérations :
- chaque palier [tier_min, tier_max] ne s'applique qu'aux unités comprises dans cette tranche ;
- par exemple, avec 100 unités à 50,00 (1..100) puis 40,00 (101..500), un volume de 150
  est facturé (100 × 50,00) + (50 × 40,00) = 7 000,00 ;
- si aucun palier ne couvre une partie du volume, le service échoue explicitement (400).
"""

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from decimal import Decimal
from typing import Any

from django.db.models import Q

from apps.api_keys.models import APIKeyEnvironment
from apps.billing.exceptions import BillingValidationError
from apps.billing.models import (
    DECIMAL_ZERO,
    CompanyPricingAssignment,
    PricingPlan,
    PricingPlanRate,
)
from apps.billing.services.common import quantize_money, resolve_default_period
from apps.companies.models import Company
from apps.usage.models import UsageBillingStatus, UsageRecord


@dataclass(frozen=True)
class StatementLine:
    """Ligne de relevé calculée en Decimal strict (ROUND_HALF_UP), zéro PII."""

    operation_type: str
    document_type: str
    description: str
    tier_min: int
    tier_max: int | None
    units: int
    unit_price: Decimal
    line_amount: Decimal


@dataclass(frozen=True)
class BillingStatement:
    """Relevé périodique UTC sans écriture en base, prêt à être exposé ou facturé."""

    company_id: str
    period_start: datetime
    period_end: datetime
    currency: str
    tax_rate_percent: Decimal
    billable_units: int
    excluded_units: int
    subtotal_amount: Decimal
    tax_amount: Decimal
    total_amount: Decimal
    plan_snapshot: dict[str, Any]
    lines: list[StatementLine] = field(default_factory=list)


def _load_period_assignments(
    company: Company,
    period_start: datetime,
    period_end: datetime,
) -> list[CompanyPricingAssignment]:
    """Charge les rattachements de plan chevauchant [period_start, period_end) en UTC."""
    return list(
        CompanyPricingAssignment.objects.select_related("plan")
        .filter(company_id=company.id, effective_from__lt=period_end)
        .filter(Q(effective_to__isnull=True) | Q(effective_to__gt=period_start))
        .order_by("effective_from")
    )


def _load_plan_rates(
    plan_ids: set[Any],
    period_start: datetime,
    period_end: datetime,
) -> dict[Any, list[PricingPlanRate]]:
    """Charge en une seule requête tous les tarifs des plans chevauchant la période UTC."""
    rates_by_plan: dict[Any, list[PricingPlanRate]] = defaultdict(list)
    if not plan_ids:
        return rates_by_plan
    queryset = (
        PricingPlanRate.objects.filter(plan_id__in=plan_ids, effective_from__lt=period_end)
        .filter(Q(effective_to__isnull=True) | Q(effective_to__gt=period_start))
        .order_by("tier_min", "effective_from")
    )
    for rate in queryset:
        rates_by_plan[rate.plan_id].append(rate)
    return rates_by_plan


def _find_assignment_at(
    assignments: list[CompanyPricingAssignment],
    at_ts: datetime,
) -> CompanyPricingAssignment | None:
    """Retourne le rattachement actif à l'instant UTC donné depuis la liste préchargée."""
    for assignment in assignments:
        if assignment.effective_from <= at_ts and (
            assignment.effective_to is None or assignment.effective_to > at_ts
        ):
            return assignment
    return None


def _find_rates_at(
    plan_rates: list[PricingPlanRate],
    operation_type: str,
    document_type: str,
    at_ts: datetime,
) -> list[PricingPlanRate]:
    """Filtre les paliers tarifaires actifs à l'instant UTC donné, triés par tier_min."""
    return [
        rate
        for rate in plan_rates
        if rate.operation_type == operation_type
        and rate.document_type == document_type
        and rate.effective_from <= at_ts
        and (rate.effective_to is None or rate.effective_to > at_ts)
    ]


def _price_volume_by_tiers(
    *,
    operation_type: str,
    document_type: str,
    units: int,
    tiers: list[PricingPlanRate],
) -> list[StatementLine]:
    """Ventile un volume sur les paliers progressifs et vérifie la couverture complète."""
    lines: list[StatementLine] = []
    covered_units = 0
    for tier in sorted(tiers, key=lambda r: r.tier_min):
        start_unit = max(1, tier.tier_min)
        end_unit = units if tier.tier_max is None else min(units, tier.tier_max)
        if start_unit > end_unit:
            continue
        tier_units = end_unit - start_unit + 1
        covered_units += tier_units
        amount = quantize_money(Decimal(tier_units) * tier.unit_price)
        label = (
            f"{operation_type} ({document_type}) "
            f"[{tier.tier_min}-{tier.tier_max if tier.tier_max is not None else '∞'}]"
        )
        lines.append(
            StatementLine(
                operation_type=operation_type,
                document_type=document_type,
                description=label,
                tier_min=tier.tier_min,
                tier_max=tier.tier_max,
                units=tier_units,
                unit_price=tier.unit_price,
                line_amount=amount,
            )
        )
    if covered_units < units:
        raise BillingValidationError(
            "Les paliers tarifaires ne couvrent pas l'intégralité du volume facturable.",
            code="INCOMPLETE_PRICING_TIERS",
        )
    return lines


def _build_plan_snapshot(plans: list[PricingPlan]) -> dict[str, Any]:
    """Construit un cliché JSON non sensible des plans appliqués sur la période."""
    unique_plans: dict[str, PricingPlan] = {}
    for plan in plans:
        unique_plans[str(plan.id)] = plan
    ordered = list(unique_plans.values())
    primary = ordered[-1]
    return {
        "plan_id": str(primary.id),
        "plan_ref": primary.code,
        "name": primary.name,
        "currency": primary.currency,
        "tax_rate_percent": str(primary.tax_rate_percent),
        "bill_failed_requests": primary.bill_failed_requests,
        "plans": [
            {
                "plan_id": str(plan.id),
                "plan_ref": plan.code,
                "tax_rate_percent": str(plan.tax_rate_percent),
                "bill_failed_requests": plan.bill_failed_requests,
            }
            for plan in ordered
        ],
    }


def _aggregate_billable_buckets(
    *,
    company: Company,
    period_start: datetime,
    period_end: datetime,
    assignments: list[CompanyPricingAssignment],
    rates_by_plan: dict[Any, list[PricingPlanRate]],
) -> tuple[dict[tuple[Any, ...], tuple[PricingPlan, list[PricingPlanRate], int]], int, set[Any]]:
    """Regroupe les unités facturables live par grille tarifaire active à occurred_at."""
    # sandbox et is_simulated=True sont TOUJOURS exclus de la facturation.
    records = (
        UsageRecord.objects.for_tenant(company.id, APIKeyEnvironment.LIVE)
        .filter(
            is_simulated=False,
            occurred_at__gte=period_start,
            occurred_at__lt=period_end,
        )
        .values_list("operation_type", "document_type", "billing_status", "units", "occurred_at")
    )
    buckets: dict[tuple[Any, ...], list[Any]] = {}
    excluded_units = 0
    used_plan_ids: set[Any] = set()

    for op_type, doc_type, billing_status, units, occurred_at in records:
        assignment = _find_assignment_at(assignments, occurred_at)
        if assignment is None:
            raise BillingValidationError(
                "Aucun plan tarifaire actif à la date d'une opération facturable.",
                code="NO_ACTIVE_PRICING_PLAN",
            )
        plan = assignment.plan
        if billing_status == UsageBillingStatus.NOT_COUNTED or (
            billing_status == UsageBillingStatus.PENDING_RULE and not plan.bill_failed_requests
        ):
            excluded_units += units
            continue
        tiers = _find_rates_at(rates_by_plan[plan.id], op_type, doc_type, occurred_at)
        if not tiers:
            raise BillingValidationError(
                f"Aucun tarif actif pour {op_type}/{doc_type} dans le plan '{plan.code}'.",
                code="MISSING_PRICING_RATE",
            )
        used_plan_ids.add(plan.id)
        schedule_key = (
            plan.id,
            op_type,
            doc_type,
            tuple(r.id for r in tiers),
        )
        if schedule_key not in buckets:
            buckets[schedule_key] = [plan, tiers, 0]
        buckets[schedule_key][2] += units

    normalized = {key: (val[0], val[1], val[2]) for key, val in buckets.items()}
    return normalized, excluded_units, used_plan_ids


def _validate_single_currency(plans: list[PricingPlan]) -> str:
    """Vérifie qu'une période ne mélange pas plusieurs devises de facturation."""
    currencies = {plan.currency for plan in plans}
    if len(currencies) > 1:
        raise BillingValidationError(
            "Impossible de consolider plusieurs devises sur un même relevé ou une même facture.",
            code="MIXED_BILLING_CURRENCIES",
        )
    return next(iter(currencies))


def build_billing_statement(
    company: Company,
    *,
    period_start: datetime | None = None,
    period_end: datetime | None = None,
) -> BillingStatement:
    """Calcule le relevé UTC de facturation d'une entreprise sans PII ni mutation DB."""
    start_utc, end_utc = resolve_default_period(period_start, period_end)
    assignments = _load_period_assignments(company, start_utc, end_utc)
    if not assignments:
        raise BillingValidationError(
            "Aucun plan tarifaire assigné à cette entreprise sur la période demandée.",
            code="NO_ACTIVE_PRICING_PLAN",
        )

    plan_by_id = {assignment.plan_id: assignment.plan for assignment in assignments}
    rates_by_plan = _load_plan_rates(set(plan_by_id.keys()), start_utc, end_utc)
    buckets, excluded_units, used_plan_ids = _aggregate_billable_buckets(
        company=company,
        period_start=start_utc,
        period_end=end_utc,
        assignments=assignments,
        rates_by_plan=rates_by_plan,
    )

    active_plans = [plan_by_id[pid] for pid in used_plan_ids] or [assignments[-1].plan]
    currency = _validate_single_currency(active_plans)

    lines: list[StatementLine] = []
    subtotals_by_plan: dict[Any, Decimal] = defaultdict(lambda: DECIMAL_ZERO)
    billable_units = 0

    for (_, op_type, doc_type, _), (plan, tiers, units) in buckets.items():
        bucket_lines = _price_volume_by_tiers(
            operation_type=op_type,
            document_type=doc_type,
            units=units,
            tiers=tiers,
        )
        lines.extend(bucket_lines)
        billable_units += units
        for line in bucket_lines:
            subtotals_by_plan[plan.id] += line.line_amount

    subtotal_amount = quantize_money(sum(subtotals_by_plan.values(), DECIMAL_ZERO))
    tax_amount = quantize_money(
        sum(
            (
                quantize_money(plan_subtotal * plan_by_id[pid].tax_rate_percent / Decimal("100"))
                for pid, plan_subtotal in subtotals_by_plan.items()
            ),
            DECIMAL_ZERO,
        )
    )
    total_amount = quantize_money(subtotal_amount + tax_amount)
    primary_plan = active_plans[-1]

    return BillingStatement(
        company_id=str(company.id),
        period_start=start_utc,
        period_end=end_utc,
        currency=currency,
        tax_rate_percent=primary_plan.tax_rate_percent,
        billable_units=billable_units,
        excluded_units=excluded_units,
        subtotal_amount=subtotal_amount,
        tax_amount=tax_amount,
        total_amount=total_amount,
        plan_snapshot=_build_plan_snapshot(active_plans),
        lines=lines,
    )
