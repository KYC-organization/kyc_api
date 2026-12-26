"""Tests Lot 1 Phase 9 : modèles facturation, contraintes PG, triggers, RBAC et AuditLog."""

import uuid
from datetime import UTC, datetime, timedelta
from decimal import Decimal

import pytest
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction
from apps.billing.exceptions import BillingImmutabilityError
from apps.billing.models import (
    CompanyPricingAssignment,
    Invoice,
    InvoiceLine,
    InvoiceStatus,
    PaymentMethod,
    PaymentRecord,
    PricingPlan,
    PricingPlanRate,
)
from apps.companies.models import (
    Company,
    CompanyStatus,
    PlatformPermission,
    RBACScope,
    Role,
    RolePermission,
)
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.dashboard.services.activity import TENANT_VISIBLE_AUDIT_ACTIONS
from apps.usage.models import UsageOperationType
from apps.verifications.models import VerificationDocumentType

pytestmark = pytest.mark.django_db


def _create_company(prefix: str) -> Company:
    """Crée une entreprise active dédiée aux tests billing."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Billing Co {prefix}-{suffix}",
        slug=f"billing-{prefix}-{suffix}",
        status=CompanyStatus.ACTIVE,
    )


def _create_plan(prefix: str = "std") -> PricingPlan:
    """Crée un plan tarifaire XOF par défaut avec bill_failed_requests=False."""
    return PricingPlan.objects.create(
        code=f"{prefix}-{uuid.uuid4().hex[:6]}",
        name="Plan Standard",
    )


def _create_invoice(
    company: Company,
    *,
    status: str = InvoiceStatus.DRAFT,
    invoice_number: str | None = None,
    total_amount: Decimal = Decimal("1000.00"),
    amount_paid: Decimal = Decimal("0.00"),
    due_at: datetime | None = None,
    period_start: datetime | None = None,
    period_end: datetime | None = None,
) -> Invoice:
    """Crée une facture de test cohérente avec les contraintes PostgreSQL."""
    start = period_start or datetime(2026, 11, 1, tzinfo=UTC)
    end = period_end or datetime(2026, 12, 1, tzinfo=UTC)
    return Invoice.objects.create(
        company=company,
        status=status,
        invoice_number=invoice_number,
        period_start=start,
        period_end=end,
        currency="XOF",
        tax_rate_percent=Decimal("0.00"),
        subtotal_amount=total_amount,
        tax_amount=Decimal("0.00"),
        total_amount=total_amount,
        amount_paid=amount_paid,
        billable_units=10,
        issued_at=timezone.now() if status != InvoiceStatus.DRAFT else None,
        due_at=due_at,
    )


def test_pricing_plan_rate_and_assignment_defaults_and_checks() -> None:
    """Vérifie les valeurs par défaut (XOF, 0.00, False) et les contraintes CHECK."""
    company = _create_company("checks")
    plan = _create_plan("def")
    assert plan.currency == "XOF"
    assert plan.tax_rate_percent == Decimal("0.00")
    assert plan.bill_failed_requests is False

    now = datetime(2026, 12, 1, tzinfo=UTC)
    with pytest.raises(IntegrityError), transaction.atomic():
        PricingPlan.objects.create(
            code="bad-tax",
            name="Bad",
            tax_rate_percent=Decimal("101.00"),
        )
    with pytest.raises(IntegrityError), transaction.atomic():
        PricingPlan.objects.create(code="bad-cur", name="Bad", currency="xof")
    with pytest.raises(IntegrityError), transaction.atomic():
        PricingPlanRate.objects.create(
            plan=plan,
            operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
            document_type=VerificationDocumentType.NATIONAL_ID,
            unit_price=Decimal("-1.00"),
            effective_from=now,
        )
    with pytest.raises(IntegrityError), transaction.atomic():
        PricingPlanRate.objects.create(
            plan=plan,
            operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
            document_type=VerificationDocumentType.NATIONAL_ID,
            unit_price=Decimal("100.00"),
            tier_min=10,
            tier_max=5,
            effective_from=now,
        )
    with pytest.raises(IntegrityError), transaction.atomic():
        CompanyPricingAssignment.objects.create(
            company=company,
            plan=plan,
            effective_from=now,
            effective_to=now,
        )


def test_invoice_partial_uniqueness_and_is_overdue_property() -> None:
    """Vérifie l'idempotence (company, period) hors voided et le calcul is_overdue."""
    company = _create_company("uniq")
    start = datetime(2026, 10, 1, tzinfo=UTC)
    end = datetime(2026, 11, 1, tzinfo=UTC)
    first = _create_invoice(company, period_start=start, period_end=end)

    with pytest.raises(IntegrityError), transaction.atomic():
        _create_invoice(company, period_start=start, period_end=end)

    # Une fois annulée (voided), la période redevient facturable sans suppression physique.
    first.status = InvoiceStatus.VOIDED
    first.voided_at = timezone.now()
    first.void_reason = "Remplacement de brouillon"
    first.save()

    replacement = _create_invoice(
        company,
        status=InvoiceStatus.ISSUED,
        invoice_number="SIK-2026-000001",
        due_at=timezone.now() - timedelta(days=1),
        period_start=start,
        period_end=end,
    )
    assert replacement.is_overdue is True
    assert replacement.amount_due == Decimal("1000.00")

    replacement.status = InvoiceStatus.PAID
    replacement.amount_paid = Decimal("1000.00")
    replacement.paid_at = timezone.now()
    replacement.save()
    assert replacement.is_overdue is False


def test_orm_immutability_on_invoice_lines_and_payments() -> None:
    """Vérifie les gardes ORM de figement sur Invoice, InvoiceLine et PaymentRecord."""
    company = _create_company("orm-imm")
    invoice = _create_invoice(
        company,
        status=InvoiceStatus.ISSUED,
        invoice_number="SIK-2026-000010",
    )
    line = InvoiceLine.objects.create(
        invoice=invoice,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        description="Vérification CNI",
        units=10,
        unit_price=Decimal("100.00"),
        line_amount=Decimal("1000.00"),
    )
    payment = PaymentRecord.objects.create(
        invoice=invoice,
        company=company,
        amount=Decimal("400.00"),
        currency="XOF",
        method=PaymentMethod.BANK_TRANSFER,
        reference="VIR-ORM-001",
        paid_at=timezone.now(),
    )

    invoice.total_amount = Decimal("999.00")
    with pytest.raises(BillingImmutabilityError):
        invoice.save()
    with pytest.raises(BillingImmutabilityError):
        invoice.delete()
    with pytest.raises(BillingImmutabilityError):
        Invoice.objects.filter(pk=invoice.pk).update(total_amount=Decimal("1.00"))
    with pytest.raises(BillingImmutabilityError):
        Invoice.objects.filter(pk=invoice.pk).delete()

    line.units = 99
    with pytest.raises(BillingImmutabilityError):
        line.save()
    with pytest.raises(BillingImmutabilityError):
        line.delete()
    with pytest.raises(BillingImmutabilityError):
        InvoiceLine.objects.filter(pk=line.pk).delete()

    payment.amount = Decimal("1.00")
    with pytest.raises(BillingImmutabilityError):
        payment.save()
    with pytest.raises(BillingImmutabilityError):
        payment.delete()
    with pytest.raises(BillingImmutabilityError):
        PaymentRecord.objects.filter(pk=payment.pk).update(amount=Decimal("1.00"))


def test_postgres_triggers_block_raw_sql_mutations_and_truncate() -> None:
    """Vérifie en SQL brut que les triggers PostgreSQL bloquent mutations et TRUNCATE."""
    if connection.vendor != "postgresql":
        pytest.skip("Triggers PostgreSQL uniquement.")

    company = _create_company("pg-trig")
    invoice = _create_invoice(
        company,
        status=InvoiceStatus.ISSUED,
        invoice_number="SIK-2026-000020",
    )
    line = InvoiceLine.objects.create(
        invoice=invoice,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        description="Vérification CNI",
        units=10,
        unit_price=Decimal("100.00"),
        line_amount=Decimal("1000.00"),
    )
    payment = PaymentRecord.objects.create(
        invoice=invoice,
        company=company,
        amount=Decimal("250.00"),
        currency="XOF",
        method=PaymentMethod.BANK_TRANSFER,
        reference="VIR-PG-001",
        paid_at=timezone.now(),
    )

    with connection.cursor() as cursor:
        with pytest.raises(DatabaseError, match="Frozen fields"), transaction.atomic():
            cursor.execute(
                "UPDATE billing_invoice SET total_amount = 500 WHERE id = %s",
                [invoice.id],
            )
        with pytest.raises(DatabaseError, match="DELETE is forbidden"), transaction.atomic():
            cursor.execute("DELETE FROM billing_invoice WHERE id = %s", [invoice.id])
        with pytest.raises(DatabaseError, match="billing_invoiceline"), transaction.atomic():
            cursor.execute("UPDATE billing_invoiceline SET units = 99 WHERE id = %s", [line.id])
        with pytest.raises(DatabaseError, match="billing_paymentrecord"), transaction.atomic():
            cursor.execute("DELETE FROM billing_paymentrecord WHERE id = %s", [payment.id])
        with pytest.raises(DatabaseError, match="TRUNCATE is forbidden"), transaction.atomic():
            cursor.execute("SET LOCAL sikaid.allow_audit_truncate = 'off'")
            # Django déclare les FK en DEFERRABLE INITIALLY DEFERRED ; on les valide
            # ici pour que PostgreSQL atteigne le trigger BEFORE TRUNCATE.
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            cursor.execute("TRUNCATE TABLE billing_paymentrecord")


def test_billing_rbac_permissions_and_audit_actions_excluded_from_activity() -> None:
    """Vérifie billing.read sur Owner/Admin seuls, internal.billing.* et exclusion activity."""
    company = _create_company("rbac")
    roles = create_tenant_system_roles(company)
    billing_perm = PlatformPermission.objects.get(code="billing.read", scope=RBACScope.TENANT)

    owner_has = RolePermission.objects.filter(role=roles["owner"], permission=billing_perm).exists()
    admin_has = RolePermission.objects.filter(role=roles["admin"], permission=billing_perm).exists()
    analyst_has = RolePermission.objects.filter(
        role=roles["analyst"],
        permission=billing_perm,
    ).exists()
    viewer_has = RolePermission.objects.filter(
        role=roles["viewer"],
        permission=billing_perm,
    ).exists()
    assert (owner_has, admin_has, analyst_has, viewer_has) == (True, True, False, False)

    super_admin = Role.objects.get(
        company__isnull=True,
        scope=RBACScope.INTERNAL,
        code="internal_super_admin",
    )
    internal_codes = set(
        RolePermission.objects.filter(role=super_admin).values_list("permission__code", flat=True)
    )
    assert "internal.billing.read" in internal_codes
    assert "internal.billing.manage" in internal_codes

    # Aucune action billing.* ne doit fuiter dans /dashboard/activity.
    billing_actions = {
        AuditAction.BILLING_PLAN_CREATED,
        AuditAction.BILLING_PLAN_RATE_ADDED,
        AuditAction.BILLING_COMPANY_PLAN_ASSIGNED,
        AuditAction.BILLING_INVOICE_DRAFT_CREATED,
        AuditAction.BILLING_INVOICE_ISSUED,
        AuditAction.BILLING_INVOICE_VOIDED,
        AuditAction.BILLING_PAYMENT_RECORDED,
    }
    assert billing_actions.isdisjoint(TENANT_VISIBLE_AUDIT_ACTIONS)
