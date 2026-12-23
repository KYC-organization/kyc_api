"""Tests Lot 2 Phase 9 : services tarifaires, relevés UTC, factures, règlements et audit."""

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditAction, AuditLog
from apps.billing.exceptions import (
    BillingConflictError,
    BillingOverpaymentError,
    BillingValidationError,
)
from apps.billing.models import (
    Invoice,
    InvoiceStatus,
    PaymentMethod,
    PaymentRecord,
)
from apps.billing.services import (
    add_plan_rate,
    assign_company_plan,
    build_billing_statement,
    create_invoice_draft,
    create_pricing_plan,
    get_active_company_assignment,
    issue_invoice,
    record_manual_payment,
    resolve_applicable_rates,
    void_invoice,
)
from apps.companies.models import Company, CompanyStatus
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.verifications.models import VerificationDocumentType

pytestmark = pytest.mark.django_db


def _create_company(prefix: str) -> Company:
    """Crée une entreprise active dédiée à un test de service de facturation."""
    token = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Billing Svc {prefix}-{token}",
        slug=f"billing-svc-{prefix}-{token}",
        status=CompanyStatus.ACTIVE,
    )


def _create_usage(
    company: Company,
    *,
    occurred_at: datetime,
    environment: str = APIKeyEnvironment.LIVE,
    is_simulated: bool = False,
    billing_status: str = UsageBillingStatus.COUNTED,
    verification_status: str = UsageVerificationStatus.COMPLETED,
    operation_type: str = UsageOperationType.DOCUMENT_VERIFICATION,
    document_type: str = VerificationDocumentType.NATIONAL_ID,
    units: int = 1,
) -> UsageRecord:
    """Crée un UsageRecord conforme aux contraintes CHECK sans PII."""
    error_code = "" if verification_status == UsageVerificationStatus.COMPLETED else "OCR_FAILED"
    comparison_result = (
        "match" if verification_status == UsageVerificationStatus.COMPLETED else ""
    )
    return UsageRecord.objects.create(
        company=company,
        environment=environment,
        verification_id=uuid.uuid4(),
        api_key_id=uuid.uuid4(),
        idempotency_key=f"idem-{uuid.uuid4().hex}",
        operation_type=operation_type,
        document_type=document_type,
        country="TG",
        verification_status=verification_status,
        comparison_result=comparison_result,
        error_code=error_code,
        is_simulated=is_simulated,
        units=units,
        billing_status=billing_status,
        occurred_at=occurred_at,
    )


def test_pricing_plan_rejects_float_bool_and_validates_audit() -> None:
    """Refuse float/bool pour les montants et journalise plan_ref sans masquage."""
    with pytest.raises(BillingValidationError, match="float interdit"):
        create_pricing_plan(code="float-bad", name="Float Bad", tax_rate_percent=18.0)  # type: ignore[arg-type]
    with pytest.raises(BillingValidationError, match="booléen"):
        create_pricing_plan(code="bool-bad", name="Bool Bad", tax_rate_percent=True)  # type: ignore[arg-type]

    plan = create_pricing_plan(
        code="starter-xof",
        name="Starter XOF",
        currency="xof",
        tax_rate_percent=Decimal("18.00"),
    )
    assert plan.currency == "XOF"
    assert plan.bill_failed_requests is False

    with pytest.raises(BillingConflictError) as exc_info:
        create_pricing_plan(code="starter-xof", name="Duplicate")
    assert exc_info.value.code == "PRICING_PLAN_CODE_EXISTS"

    audit = AuditLog.objects.get(action=AuditAction.BILLING_PLAN_CREATED, target_id=plan.id)
    assert audit.metadata["plan_ref"] == "starter-xof"
    assert audit.metadata["currency"] == "XOF"


def test_non_overlapping_rates_and_company_assignments() -> None:
    """Autorise les intervalles adjacents et paliers disjoints, refuse tout chevauchement."""
    company = _create_company("overlap")
    plan = create_pricing_plan(code="tiers-plan", name="Tiers Plan")
    t1 = datetime(2026, 1, 1, tzinfo=UTC)
    t2 = datetime(2026, 2, 1, tzinfo=UTC)
    t3 = datetime(2026, 3, 1, tzinfo=UTC)

    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("50.00"),
        tier_min=1,
        tier_max=100,
        effective_from=t1,
        effective_to=t2,
    )
    # Palier disjoint sur la même période : autorisé.
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("40.00"),
        tier_min=101,
        tier_max=None,
        effective_from=t1,
        effective_to=t2,
    )
    # Période adjacente [t2, t3) : autorisée.
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("45.00"),
        tier_min=1,
        tier_max=None,
        effective_from=t2,
        effective_to=t3,
    )
    # Chevauchement de palier (100 inclus dans 1..100) et de période : refusé (409).
    with pytest.raises(BillingConflictError) as exc_rate:
        add_plan_rate(
            plan=plan,
            operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
            unit_price=Decimal("30.00"),
            tier_min=100,
            tier_max=200,
            effective_from=t1,
            effective_to=t2,
        )
    assert exc_rate.value.code == "PRICING_RATE_OVERLAP"

    assign_company_plan(company=company, plan=plan, effective_from=t1, effective_to=t2)
    assign_company_plan(company=company, plan=plan, effective_from=t2, effective_to=None)
    assert get_active_company_assignment(company, t1) is not None
    assert len(
        resolve_applicable_rates(
            plan=plan,
            operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
            document_type=VerificationDocumentType.NATIONAL_ID,
            at_timestamp=t1,
        )
    ) == 2

    with pytest.raises(BillingConflictError) as exc_assign:
        assign_company_plan(
            company=company,
            plan=plan,
            effective_from=datetime(2026, 1, 15, tzinfo=UTC),
            effective_to=datetime(2026, 2, 15, tzinfo=UTC),
        )
    assert exc_assign.value.code == "COMPANY_PLAN_OVERLAP"


def test_statement_excludes_sandbox_simulated_and_respects_bill_failed_flag() -> None:
    """Exclut toujours sandbox et simulé ; pilote pending_rule par bill_failed_requests."""
    company = _create_company("rules")
    start = datetime(2026, 3, 1, tzinfo=UTC)
    end = datetime(2026, 4, 1, tzinfo=UTC)
    plan = create_pricing_plan(
        code="strict-plan",
        name="Strict",
        tax_rate_percent=Decimal("18.00"),
        bill_failed_requests=False,
    )
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("100.00"),
        effective_from=start,
    )
    assign_company_plan(company=company, plan=plan, effective_from=start)

    _create_usage(company, occurred_at=start + timedelta(days=1), units=2)  # facturé (2)
    _create_usage(
        company,
        occurred_at=start + timedelta(days=2),
        environment=APIKeyEnvironment.SANDBOX,
        units=50,
    )
    _create_usage(
        company,
        occurred_at=start + timedelta(days=3),
        is_simulated=True,
        units=20,
    )
    _create_usage(
        company,
        occurred_at=start + timedelta(days=4),
        billing_status=UsageBillingStatus.NOT_COUNTED,
        units=3,
    )
    _create_usage(
        company,
        occurred_at=start + timedelta(days=5),
        billing_status=UsageBillingStatus.PENDING_RULE,
        verification_status=UsageVerificationStatus.FAILED,
        units=4,
    )

    stmt = build_billing_statement(company, period_start=start, period_end=end)
    assert stmt.billable_units == 2
    assert stmt.excluded_units == 7  # 3 not_counted + 4 pending_rule
    assert stmt.subtotal_amount == Decimal("200.00")
    assert stmt.tax_amount == Decimal("36.00")
    assert stmt.total_amount == Decimal("236.00")

    # Même test avec bill_failed_requests=True sur une autre entreprise.
    company_b = _create_company("rules-bill-failed")
    plan_b = create_pricing_plan(
        code="bill-failed-plan",
        name="Bill Failed",
        bill_failed_requests=True,
    )
    add_plan_rate(
        plan=plan_b,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("100.00"),
        effective_from=start,
    )
    assign_company_plan(company=company_b, plan=plan_b, effective_from=start)
    _create_usage(company_b, occurred_at=start + timedelta(days=1), units=2)
    _create_usage(
        company_b,
        occurred_at=start + timedelta(days=2),
        billing_status=UsageBillingStatus.PENDING_RULE,
        verification_status=UsageVerificationStatus.FAILED,
        units=4,
    )
    stmt_b = build_billing_statement(company_b, period_start=start, period_end=end)
    assert stmt_b.billable_units == 6
    assert stmt_b.total_amount == Decimal("600.00")


def test_statement_progressive_tiers_and_incomplete_tiers_error() -> None:
    """Calcule la facturation progressive par paliers et rejette un trou de palier."""
    company = _create_company("tiers-calc")
    start = datetime(2026, 4, 1, tzinfo=UTC)
    end = datetime(2026, 5, 1, tzinfo=UTC)
    plan = create_pricing_plan(code="graduated", name="Graduated")
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("50.00"),
        tier_min=1,
        tier_max=100,
        effective_from=start,
    )
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("40.00"),
        tier_min=101,
        tier_max=500,
        effective_from=start,
    )
    assign_company_plan(company=company, plan=plan, effective_from=start)
    _create_usage(company, occurred_at=start + timedelta(days=1), units=150)

    stmt = build_billing_statement(company, period_start=start, period_end=end)
    assert stmt.billable_units == 150
    assert len(stmt.lines) == 2
    assert stmt.lines[0].units == 100
    assert stmt.lines[0].line_amount == Decimal("5000.00")
    assert stmt.lines[1].units == 50
    assert stmt.lines[1].line_amount == Decimal("2000.00")
    assert stmt.subtotal_amount == Decimal("7000.00")

    # Dépassement au-delà du dernier palier (500) -> erreur explicite.
    _create_usage(company, occurred_at=start + timedelta(days=2), units=400)
    with pytest.raises(BillingValidationError) as exc_info:
        build_billing_statement(company, period_start=start, period_end=end)
    assert exc_info.value.code == "INCOMPLETE_PRICING_TIERS"


def test_historical_rates_and_issued_invoice_immutability() -> None:
    """Applique le tarif en vigueur à la date des opérations et fige les factures émises."""
    company = _create_company("history")
    jan_start = datetime(2026, 1, 1, tzinfo=UTC)
    feb_start = datetime(2026, 2, 1, tzinfo=UTC)
    mar_start = datetime(2026, 3, 1, tzinfo=UTC)
    plan = create_pricing_plan(
        code="hist-plan",
        name="Historic",
        tax_rate_percent=Decimal("18.50"),
    )
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("33.33"),
        effective_from=jan_start,
        effective_to=feb_start,
    )
    assign_company_plan(company=company, plan=plan, effective_from=jan_start)
    _create_usage(company, occurred_at=jan_start + timedelta(days=10), units=3)

    # 99.99 * 18.50% = 18.49815 -> ROUND_HALF_UP = 18.50 ; TTC = 118.49
    draft = create_invoice_draft(company=company, period_start=jan_start, period_end=feb_start)
    issued = issue_invoice(invoice=draft, issued_at=feb_start)
    assert issued.subtotal_amount == Decimal("99.99")
    assert issued.tax_amount == Decimal("18.50")
    assert issued.total_amount == Decimal("118.49")

    # Nouveau tarif futur plus élevé en février : ne change ni janvier ni la facture émise.
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("250.00"),
        effective_from=feb_start,
        effective_to=mar_start,
    )
    _create_usage(company, occurred_at=feb_start + timedelta(days=5), units=1)

    past_stmt = build_billing_statement(company, period_start=jan_start, period_end=feb_start)
    assert past_stmt.total_amount == Decimal("118.49")
    issued.refresh_from_db()
    assert issued.total_amount == Decimal("118.49")

    feb_stmt = build_billing_statement(company, period_start=feb_start, period_end=mar_start)
    assert feb_stmt.subtotal_amount == Decimal("250.00")


def test_invoice_sequence_idempotency_void_and_rebill() -> None:
    """Numérote SIK-YYYY-NNNNNN à l'émission, garantit l'idempotence et permet réémission."""
    company = _create_company("seq-idem")
    start = datetime(2026, 5, 1, tzinfo=UTC)
    end = datetime(2026, 6, 1, tzinfo=UTC)
    plan = create_pricing_plan(code="seq-plan", name="Seq Plan")
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("100.00"),
        effective_from=start,
    )
    assign_company_plan(company=company, plan=plan, effective_from=start)
    _create_usage(company, occurred_at=start + timedelta(days=1), units=5)

    draft1 = create_invoice_draft(company=company, period_start=start, period_end=end)
    assert draft1.invoice_number is None
    assert draft1.status == InvoiceStatus.DRAFT

    with pytest.raises(BillingConflictError) as dup_exc:
        create_invoice_draft(company=company, period_start=start, period_end=end)
    assert dup_exc.value.code == "INVOICE_PERIOD_EXISTS"

    issued1 = issue_invoice(invoice=draft1, issued_at=datetime(2026, 6, 2, tzinfo=UTC))
    assert issued1.invoice_number == "SIK-2026-000001"
    assert issued1.status == InvoiceStatus.ISSUED

    voided1 = void_invoice(invoice=issued1, reason="Erreur de périmètre")
    assert voided1.status == InvoiceStatus.VOIDED
    assert Invoice.objects.filter(pk=voided1.pk).exists()

    # Après annulation, une nouvelle facture peut être créée et obtient le numéro suivant.
    draft2 = create_invoice_draft(company=company, period_start=start, period_end=end)
    issued2 = issue_invoice(invoice=draft2, issued_at=datetime(2026, 6, 3, tzinfo=UTC))
    assert issued2.invoice_number == "SIK-2026-000002"
    assert voided1.invoice_number != issued2.invoice_number


def test_payments_partial_full_overpayment_guard_and_overdue() -> None:
    """Valide partiel -> payé, garde anti-trop-perçu, doublon de référence et is_overdue."""
    company = _create_company("payments")
    start = datetime(2026, 1, 1, tzinfo=UTC)
    end = datetime(2026, 2, 1, tzinfo=UTC)
    plan = create_pricing_plan(code="pay-plan", name="Pay Plan")
    add_plan_rate(
        plan=plan,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("100.00"),
        effective_from=start,
    )
    assign_company_plan(company=company, plan=plan, effective_from=start)
    _create_usage(company, occurred_at=start + timedelta(days=1), units=10)

    draft = create_invoice_draft(company=company, period_start=start, period_end=end)
    with pytest.raises(BillingConflictError) as draft_pay_exc:
        record_manual_payment(
            invoice=draft,
            amount=Decimal("100.00"),
            currency="XOF",
            method=PaymentMethod.BANK_TRANSFER,
            reference="REF-DRAFT",
        )
    assert draft_pay_exc.value.code == "INVOICE_NOT_PAYABLE"

    past_issue = timezone.now() - timedelta(days=40)
    issued = issue_invoice(invoice=draft, issued_at=past_issue, due_days=10)
    assert issued.is_overdue is True

    # Trop-perçu refusé (400 INVOICE_OVERPAYMENT).
    with pytest.raises(BillingOverpaymentError) as over_exc:
        record_manual_payment(
            invoice=issued,
            amount=Decimal("1000.01"),
            currency="XOF",
            method=PaymentMethod.BANK_TRANSFER,
            reference="REF-OVER",
        )
    assert over_exc.value.code == "INVOICE_OVERPAYMENT"

    # Devise incompatible refusée.
    with pytest.raises(BillingValidationError) as cur_exc:
        record_manual_payment(
            invoice=issued,
            amount=Decimal("100.00"),
            currency="EUR",
            method=PaymentMethod.BANK_TRANSFER,
            reference="REF-EUR",
        )
    assert cur_exc.value.code == "CURRENCY_MISMATCH"

    # Float refusé.
    with pytest.raises(BillingValidationError, match="float interdit"):
        record_manual_payment(
            invoice=issued,
            amount=100.0,  # type: ignore[arg-type]
            currency="XOF",
            method=PaymentMethod.BANK_TRANSFER,
            reference="REF-FLOAT",
        )

    # Paiement partiel -> partially_paid (toujours échu).
    payment1, inv1 = record_manual_payment(
        invoice=issued,
        amount=Decimal("400.00"),
        currency="XOF",
        method=PaymentMethod.BANK_TRANSFER,
        reference="VIR-001",
    )
    assert inv1.status == InvoiceStatus.PARTIALLY_PAID
    assert inv1.amount_paid == Decimal("400.00")
    assert inv1.amount_due == Decimal("600.00")
    assert inv1.is_overdue is True

    # Référence en doublon refusée.
    with pytest.raises(BillingConflictError) as dup_ref_exc:
        record_manual_payment(
            invoice=inv1,
            amount=Decimal("100.00"),
            currency="XOF",
            method=PaymentMethod.BANK_TRANSFER,
            reference="VIR-001",
        )
    assert dup_ref_exc.value.code == "DUPLICATE_PAYMENT_REFERENCE"

    # Trop-perçu cumulé refusé.
    with pytest.raises(BillingOverpaymentError):
        record_manual_payment(
            invoice=inv1,
            amount=Decimal("600.01"),
            currency="XOF",
            method=PaymentMethod.CASH,
            reference="CASH-TOO-MUCH",
        )

    # Solde exact -> paid (plus échu).
    payment2, inv2 = record_manual_payment(
        invoice=inv1,
        amount=Decimal("600.00"),
        currency="XOF",
        method=PaymentMethod.MOBILE_MONEY_MANUAL,
        reference="MM-002",
    )
    assert inv2.status == InvoiceStatus.PAID
    assert inv2.amount_paid == Decimal("1000.00")
    assert inv2.paid_at is not None
    assert inv2.is_overdue is False
    assert PaymentRecord.objects.filter(invoice=inv2).count() == 2
    assert {payment1.reference, payment2.reference} == {"VIR-001", "MM-002"}

    # Impossible d'annuler une facture soldée.
    with pytest.raises(BillingConflictError):
        void_invoice(invoice=inv2, reason="Tentative interdite")

    # Toutes les actions d'audit billing.* sont présentes sans PII.
    logged_actions = set(
        AuditLog.objects.filter(action__startswith="billing.").values_list("action", flat=True)
    )
    assert {
        AuditAction.BILLING_PLAN_CREATED.value,
        AuditAction.BILLING_PLAN_RATE_ADDED.value,
        AuditAction.BILLING_COMPANY_PLAN_ASSIGNED.value,
        AuditAction.BILLING_INVOICE_DRAFT_CREATED.value,
        AuditAction.BILLING_INVOICE_ISSUED.value,
        AuditAction.BILLING_PAYMENT_RECORDED.value,
    }.issubset(logged_actions)


def test_missing_plan_and_mixed_currencies_fail_cleanly() -> None:
    """Échoue explicitement sans créer de facture si plan absent ou devises mixtes."""
    company_no_plan = _create_company("no-plan")
    start = datetime(2026, 7, 1, tzinfo=UTC)
    end = datetime(2026, 8, 1, tzinfo=UTC)
    with pytest.raises(BillingValidationError) as no_plan_exc:
        create_invoice_draft(company=company_no_plan, period_start=start, period_end=end)
    assert no_plan_exc.value.code == "NO_ACTIVE_PRICING_PLAN"
    assert Invoice.objects.filter(company=company_no_plan).count() == 0

    company_mix = _create_company("mix-cur")
    mid = datetime(2026, 7, 15, tzinfo=UTC)
    plan_xof = create_pricing_plan(code="mix-xof", name="Mix XOF", currency="XOF")
    plan_eur = create_pricing_plan(code="mix-eur", name="Mix EUR", currency="EUR")
    add_plan_rate(
        plan=plan_xof,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("100.00"),
        effective_from=start,
    )
    add_plan_rate(
        plan=plan_eur,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        unit_price=Decimal("0.20"),
        effective_from=mid,
    )
    assign_company_plan(company=company_mix, plan=plan_xof, effective_from=start, effective_to=mid)
    assign_company_plan(company=company_mix, plan=plan_eur, effective_from=mid)
    _create_usage(company_mix, occurred_at=start + timedelta(days=2), units=1)
    _create_usage(company_mix, occurred_at=mid + timedelta(days=2), units=1)

    with pytest.raises(BillingValidationError) as mix_exc:
        build_billing_statement(company_mix, period_start=start, period_end=end)
    assert mix_exc.value.code == "MIXED_BILLING_CURRENCIES"


def test_zero_usage_period_produces_zero_statement_and_draft() -> None:
    """Produit un relevé et un brouillon à 0.00 si un plan couvre une période sans trafic."""
    company = _create_company("zero")
    start = datetime(2026, 8, 1, tzinfo=UTC)
    end = datetime(2026, 9, 1, tzinfo=UTC)
    plan = create_pricing_plan(code="zero-plan", name="Zero Plan")
    assign_company_plan(company=company, plan=plan, effective_from=start)

    stmt = build_billing_statement(company, period_start=start, period_end=end)
    assert stmt.billable_units == 0
    assert stmt.total_amount == Decimal("0.00")
    assert stmt.lines == []

    draft = create_invoice_draft(company=company, period_start=start, period_end=end)
    assert draft.total_amount == Decimal("0.00")
    assert draft.billable_units == 0
