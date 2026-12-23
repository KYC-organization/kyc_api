"""Services de gestion des plans tarifaires, tarifs par paliers et rattachements historisés."""

import logging
import re
from datetime import datetime
from decimal import Decimal
from typing import Any

from django.db import IntegrityError, transaction
from django.db.models import Q

from apps.audit_logs.models import AuditAction
from apps.billing.exceptions import (
    BillingConflictError,
    BillingValidationError,
)
from apps.billing.models import (
    DEFAULT_BILLING_CURRENCY,
    CompanyPricingAssignment,
    PricingPlan,
    PricingPlanRate,
)
from apps.billing.services.common import (
    ensure_utc,
    normalize_currency,
    periods_overlap,
    quantize_money,
    record_billing_audit,
    to_decimal,
)
from apps.companies.models import Company
from apps.usage.models import UsageOperationType
from apps.verifications.models import VerificationDocumentType

logger = logging.getLogger(__name__)
_PLAN_CODE_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


def _tiers_overlap(
    min_a: int,
    max_a: int | None,
    min_b: int,
    max_b: int | None,
) -> bool:
    """Retourne True si deux paliers inclusifs [min, max] se chevauchent."""
    a_before_b_end = max_b is None or min_a <= max_b
    b_before_a_end = max_a is None or min_b <= max_a
    return a_before_b_end and b_before_a_end


def _validate_effective_window(
    effective_from: datetime,
    effective_to: datetime | None,
) -> tuple[datetime, datetime | None]:
    """Valide une fenêtre d'effet UTC semi-ouverte [effective_from, effective_to)."""
    start_utc = ensure_utc(effective_from, label="effective_from")
    end_utc = ensure_utc(effective_to, label="effective_to") if effective_to else None
    if end_utc is not None and end_utc <= start_utc:
        raise BillingValidationError(
            "effective_to doit être strictement postérieur à effective_from."
        )
    return start_utc, end_utc


def _validate_tax_rate(raw_tax_rate: Decimal | int | str) -> Decimal:
    """Valide un taux de taxe compris entre 0.00 et 100.00 en Decimal strict."""
    tax_rate = quantize_money(to_decimal(raw_tax_rate, label="tax_rate_percent"))
    if tax_rate < Decimal("0.00") or tax_rate > Decimal("100.00"):
        raise BillingValidationError("tax_rate_percent doit être compris entre 0.00 et 100.00.")
    return tax_rate


def create_pricing_plan(
    *,
    code: str,
    name: str,
    description: str = "",
    currency: str = DEFAULT_BILLING_CURRENCY,
    tax_rate_percent: Decimal | int | str = Decimal("0.00"),
    bill_failed_requests: bool = False,
    actor_user: Any = None,
    request_id: str = "",
) -> PricingPlan:
    """Crée un plan tarifaire B2B et journalise l'action billing.plan_created."""
    normalized_code = (code or "").strip().lower()
    if not _PLAN_CODE_RE.match(normalized_code):
        raise BillingValidationError(
            "Le code de plan doit être en minuscules alphanumériques (tiret/underscore autorisés)."
        )
    normalized_name = (name or "").strip()
    if not normalized_name:
        raise BillingValidationError("Le nom du plan tarifaire est obligatoire.")

    normalized_currency = normalize_currency(currency)
    validated_tax = _validate_tax_rate(tax_rate_percent)

    try:
        with transaction.atomic():
            plan = PricingPlan.objects.create(
                code=normalized_code,
                name=normalized_name[:128],
                description=(description or "").strip()[:255],
                currency=normalized_currency,
                tax_rate_percent=validated_tax,
                bill_failed_requests=bool(bill_failed_requests),
            )
            # Clé 'plan_ref' pour éviter le masquage de 'code' par audit_logs.
            record_billing_audit(
                action=AuditAction.BILLING_PLAN_CREATED,
                actor_user=actor_user,
                company=None,
                target_type="pricing_plan",
                target=plan,
                metadata={
                    "plan_id": plan.id,
                    "plan_ref": plan.code,
                    "currency": plan.currency,
                    "tax_rate_percent": str(plan.tax_rate_percent),
                    "bill_failed_requests": plan.bill_failed_requests,
                },
                request_id=request_id,
            )
    except IntegrityError as exc:
        raise BillingConflictError(
            f"Un plan tarifaire avec le code '{normalized_code}' existe déjà.",
            code="PRICING_PLAN_CODE_EXISTS",
        ) from exc

    logger.info("Plan tarifaire créé : plan_id=%s devise=%s", plan.id, plan.currency)
    return plan


def _validate_rate_params(
    *,
    operation_type: str,
    document_type: str,
    unit_price: Decimal | int | str,
    tier_min: int,
    tier_max: int | None,
) -> Decimal:
    """Valide les paramètres métier d'une ligne de tarif et retourne le prix quantifié."""
    if operation_type not in UsageOperationType.values:
        raise BillingValidationError(f"operation_type invalide : {operation_type!r}.")
    if document_type not in VerificationDocumentType.values:
        raise BillingValidationError(f"document_type invalide : {document_type!r}.")
    price = quantize_money(to_decimal(unit_price, label="unit_price"))
    if price < Decimal("0.00"):
        raise BillingValidationError("unit_price ne peut pas être négatif.")
    if isinstance(tier_min, bool) or tier_min < 1:
        raise BillingValidationError("tier_min doit être un entier supérieur ou égal à 1.")
    if tier_max is not None and (isinstance(tier_max, bool) or tier_max < tier_min):
        raise BillingValidationError("tier_max doit être supérieur ou égal à tier_min.")
    return price


def add_plan_rate(
    *,
    plan: PricingPlan,
    operation_type: str,
    document_type: str = VerificationDocumentType.NATIONAL_ID,
    unit_price: Decimal | int | str,
    effective_from: datetime,
    effective_to: datetime | None = None,
    tier_min: int = 1,
    tier_max: int | None = None,
    actor_user: Any = None,
    request_id: str = "",
) -> PricingPlanRate:
    """Ajoute un tarif historisé après vérification transactionnelle de non-chevauchement."""
    price = _validate_rate_params(
        operation_type=operation_type,
        document_type=document_type,
        unit_price=unit_price,
        tier_min=tier_min,
        tier_max=tier_max,
    )
    start_utc, end_utc = _validate_effective_window(effective_from, effective_to)

    with transaction.atomic():
        # Verrou sur le plan parent pour sérialiser les ajouts concurrents sans btree_gist.
        locked_plan = PricingPlan.objects.select_for_update().get(pk=plan.pk)
        existing_rates = PricingPlanRate.objects.filter(
            plan=locked_plan,
            operation_type=operation_type,
            document_type=document_type,
        )
        for existing in existing_rates:
            if periods_overlap(
                start_utc, end_utc, existing.effective_from, existing.effective_to
            ) and _tiers_overlap(tier_min, tier_max, existing.tier_min, existing.tier_max):
                raise BillingConflictError(
                    "Ce tarif chevauche un tarif existant sur la même période et le même palier.",
                    code="PRICING_RATE_OVERLAP",
                )

        rate = PricingPlanRate.objects.create(
            plan=locked_plan,
            operation_type=operation_type,
            document_type=document_type,
            unit_price=price,
            tier_min=tier_min,
            tier_max=tier_max,
            effective_from=start_utc,
            effective_to=end_utc,
        )
        record_billing_audit(
            action=AuditAction.BILLING_PLAN_RATE_ADDED,
            actor_user=actor_user,
            company=None,
            target_type="pricing_plan_rate",
            target=rate,
            metadata={
                "plan_id": locked_plan.id,
                "plan_ref": locked_plan.code,
                "operation_type": rate.operation_type,
                "document_type": rate.document_type,
                "unit_price": str(rate.unit_price),
                "tier_min": rate.tier_min,
                "tier_max": rate.tier_max,
                "effective_from": rate.effective_from,
                "effective_to": rate.effective_to,
            },
            request_id=request_id,
        )

    logger.info("Tarif ajouté : plan_id=%s rate_id=%s", locked_plan.id, rate.id)
    return rate


def assign_company_plan(
    *,
    company: Company,
    plan: PricingPlan,
    effective_from: datetime,
    effective_to: datetime | None = None,
    actor_user: Any = None,
    notes: str = "",
    request_id: str = "",
) -> CompanyPricingAssignment:
    """Rattache un plan tarifaire à une entreprise sans chevauchement de dates d'effet."""
    start_utc, end_utc = _validate_effective_window(effective_from, effective_to)
    if not plan.is_active:
        raise BillingValidationError("Impossible d'assigner un plan tarifaire inactif.")

    with transaction.atomic():
        # Verrou sur l'entreprise pour garantir l'absence de chevauchement en concurrence.
        locked_company = Company.objects.select_for_update().get(pk=company.pk)
        for existing in CompanyPricingAssignment.objects.filter(company=locked_company):
            if periods_overlap(
                start_utc, end_utc, existing.effective_from, existing.effective_to
            ):
                raise BillingConflictError(
                    "Ce rattachement chevauche un plan déjà assigné sur cette période.",
                    code="COMPANY_PLAN_OVERLAP",
                )

        assignment = CompanyPricingAssignment.objects.create(
            company=locked_company,
            plan=plan,
            effective_from=start_utc,
            effective_to=end_utc,
            assigned_by_user_id=getattr(actor_user, "id", None),
            notes=(notes or "").strip()[:255],
        )
        record_billing_audit(
            action=AuditAction.BILLING_COMPANY_PLAN_ASSIGNED,
            actor_user=actor_user,
            company=locked_company,
            target_type="company_pricing_assignment",
            target=assignment,
            metadata={
                "plan_id": plan.id,
                "plan_ref": plan.code,
                "currency": plan.currency,
                "effective_from": assignment.effective_from,
                "effective_to": assignment.effective_to,
            },
            request_id=request_id,
        )

    logger.info(
        "Plan assigné : company_id=%s plan_id=%s assignment_id=%s",
        locked_company.id,
        plan.id,
        assignment.id,
    )
    return assignment


def get_active_company_assignment(
    company: Company,
    at_timestamp: datetime,
) -> CompanyPricingAssignment | None:
    """Retourne le rattachement de plan actif pour l'entreprise à l'instant UTC donné."""
    at_utc = ensure_utc(at_timestamp, label="at_timestamp")
    return (
        CompanyPricingAssignment.objects.select_related("plan")
        .filter(company_id=company.id, effective_from__lte=at_utc)
        .filter(Q(effective_to__isnull=True) | Q(effective_to__gt=at_utc))
        .first()
    )


def resolve_applicable_rates(
    *,
    plan: PricingPlan,
    operation_type: str,
    document_type: str,
    at_timestamp: datetime,
) -> list[PricingPlanRate]:
    """Retourne les paliers tarifaires du plan actifs à l'instant UTC donné, triés par tier_min."""
    at_utc = ensure_utc(at_timestamp, label="at_timestamp")
    candidates = PricingPlanRate.objects.filter(
        plan_id=plan.id,
        operation_type=operation_type,
        document_type=document_type,
        effective_from__lte=at_utc,
    ).order_by("tier_min", "effective_from")
    return [
        rate
        for rate in candidates
        if rate.effective_to is None or rate.effective_to > at_utc
    ]
