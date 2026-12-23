"""Modèles de facturation B2B : plans historisés, factures figées et règlements append-only."""

import uuid
from decimal import Decimal
from typing import Any

from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Lower, Upper
from django.utils import timezone

from apps.billing.exceptions import BillingImmutabilityError
from apps.usage.models import UsageOperationType
from apps.verifications.models import VerificationDocumentType

DEFAULT_BILLING_CURRENCY = "XOF"
DECIMAL_ZERO = Decimal("0.00")

# Champs strictement figés dès qu'une facture quitte le statut 'draft'.
_INVOICE_FROZEN_FIELDS: tuple[str, ...] = (
    "company_id",
    "invoice_number",
    "period_start",
    "period_end",
    "currency",
    "tax_rate_percent",
    "subtotal_amount",
    "tax_amount",
    "total_amount",
    "plan_snapshot",
    "billable_units",
    "issued_at",
    "due_at",
    "created_by_user_id",
)

_ALLOWED_ISSUED_TRANSITIONS: dict[str, frozenset[str]] = {
    "issued": frozenset({"issued", "partially_paid", "paid", "voided"}),
    "partially_paid": frozenset({"partially_paid", "paid", "voided"}),
    "paid": frozenset(),
    "voided": frozenset(),
}


class InvoiceStatus(models.TextChoices):
    """Cycle de vie strict d'une facture B2B (aucune suppression physique)."""

    DRAFT = "draft", "Draft"
    ISSUED = "issued", "Issued"
    PARTIALLY_PAID = "partially_paid", "Partially paid"
    PAID = "paid", "Paid"
    VOIDED = "voided", "Voided"


class PaymentMethod(models.TextChoices):
    """Modes de règlement manuel enregistrés (aucun PSP automatisé en Phase 9)."""

    BANK_TRANSFER = "bank_transfer", "Bank transfer"
    MOBILE_MONEY_MANUAL = "mobile_money_manual", "Mobile money (manual)"
    CHEQUE = "cheque", "Cheque"
    CASH = "cash", "Cash"
    OTHER = "other", "Other"


class AppendOnlyBillingQuerySet(models.QuerySet[Any]):
    """QuerySet interdisant update(), bulk_update(), update_conflicts et delete()."""

    def update(self, **kwargs: Any) -> int:
        """Refuse toute mise à jour en masse sur une table append-only."""
        raise BillingImmutabilityError(
            "La mise à jour en masse est interdite sur cette table de facturation."
        )

    def bulk_update(self, objs: Any, fields: Any, batch_size: int | None = None) -> int:
        """Refuse bulk_update sur une table append-only."""
        raise BillingImmutabilityError(
            "La mise à jour en lot (bulk_update) est interdite sur cette table de facturation."
        )

    def bulk_create(self, objs: Any, *args: Any, **kwargs: Any) -> list[Any]:
        """Interdit update_conflicts (upsert) afin de préserver l'ajout seul."""
        if kwargs.get("update_conflicts"):
            raise BillingImmutabilityError(
                "bulk_create avec update_conflicts est interdit sur cette table de facturation."
            )
        return super().bulk_create(objs, *args, **kwargs)

    def delete(self) -> tuple[int, dict[str, int]]:
        """Refuse toute suppression en masse sur une table append-only."""
        raise BillingImmutabilityError(
            "La suppression physique est interdite sur cette table de facturation."
        )


class InvoiceQuerySet(models.QuerySet["Invoice"]):
    """QuerySet tenant-aware interdisant toute suppression ou mise à jour en masse."""

    def for_company(self, company_id: uuid.UUID) -> "InvoiceQuerySet":
        """Filtre strictement les factures d'une entreprise donnée."""
        return self.filter(company_id=company_id)

    def update(self, **kwargs: Any) -> int:
        """Impose les transitions individuelles afin d'appliquer les gardes de figement."""
        raise BillingImmutabilityError(
            "La mise à jour en masse des factures est interdite."
        )

    def delete(self) -> tuple[int, dict[str, int]]:
        """Refuse toute suppression physique de facture."""
        raise BillingImmutabilityError(
            "La suppression physique des factures est interdite (utilisez voided)."
        )


class PricingPlan(models.Model):
    """Plan tarifaire B2B (devise XOF par défaut, taxe et facturation des échecs explicites)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code = models.CharField(max_length=64, unique=True)
    name = models.CharField(max_length=128)
    description = models.CharField(max_length=255, blank=True, default="")
    currency = models.CharField(max_length=3, default=DEFAULT_BILLING_CURRENCY)
    tax_rate_percent = models.DecimalField(
        max_digits=5,
        decimal_places=2,
        default=DECIMAL_ZERO,
    )
    # Par défaut, les UsageRecord 'pending_rule' (échecs techniques) ne sont jamais facturés.
    bill_failed_requests = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ("code",)
        constraints = [
            models.CheckConstraint(
                condition=Q(code=Lower("code")) & ~Q(code=""),
                name="ck_plan_code_lower_nonempty",
            ),
            models.CheckConstraint(
                condition=Q(currency=Upper("currency")) & Q(currency__regex=r"^[A-Z]{3}$"),
                name="ck_plan_currency_upper",
            ),
            models.CheckConstraint(
                condition=Q(tax_rate_percent__gte=Decimal("0.00"))
                & Q(tax_rate_percent__lte=Decimal("100.00")),
                name="ck_plan_tax_rate_bounds",
            ),
        ]

    def __str__(self) -> str:
        return f"PricingPlan({self.code}, {self.currency})"


class PricingPlanRate(models.Model):
    """Tarif unitaire historisé par opération, type de document et palier optionnel."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    plan = models.ForeignKey(
        PricingPlan,
        on_delete=models.PROTECT,
        related_name="rates",
    )
    operation_type = models.CharField(max_length=32, choices=UsageOperationType.choices)
    document_type = models.CharField(
        max_length=32,
        choices=VerificationDocumentType.choices,
        default=VerificationDocumentType.NATIONAL_ID,
    )
    unit_price = models.DecimalField(max_digits=14, decimal_places=2)
    tier_min = models.PositiveIntegerField(default=1)
    tier_max = models.PositiveIntegerField(null=True, blank=True)
    # Intervalle UTC semi-ouvert [effective_from, effective_to).
    effective_from = models.DateTimeField()
    effective_to = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ("plan", "operation_type", "document_type", "tier_min", "effective_from")
        indexes = [
            models.Index(
                fields=("plan", "operation_type", "document_type", "effective_from"),
                name="idx_plan_rate_lookup",
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(operation_type__in=UsageOperationType.values),
                name="ck_rate_operation_valid",
            ),
            models.CheckConstraint(
                condition=Q(document_type__in=VerificationDocumentType.values),
                name="ck_rate_doc_type_valid",
            ),
            models.CheckConstraint(
                condition=Q(unit_price__gte=Decimal("0.00")),
                name="ck_rate_unit_price_non_neg",
            ),
            models.CheckConstraint(
                condition=Q(tier_min__gte=1),
                name="ck_rate_tier_min_pos",
            ),
            models.CheckConstraint(
                condition=Q(tier_max__isnull=True) | Q(tier_max__gte=F("tier_min")),
                name="ck_rate_tier_max_ge_min",
            ),
            models.CheckConstraint(
                condition=Q(effective_to__isnull=True) | Q(effective_to__gt=F("effective_from")),
                name="ck_rate_period_valid",
            ),
        ]

    def __str__(self) -> str:
        return f"PricingPlanRate({self.plan_id}, {self.operation_type}, {self.unit_price})"


class CompanyPricingAssignment(models.Model):
    """Rattachement historisé entreprise ↔ plan tarifaire (UTC [effective_from, effective_to))."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="pricing_assignments",
    )
    plan = models.ForeignKey(
        PricingPlan,
        on_delete=models.PROTECT,
        related_name="company_assignments",
    )
    effective_from = models.DateTimeField()
    effective_to = models.DateTimeField(null=True, blank=True)
    assigned_by_user_id = models.UUIDField(null=True, blank=True)
    notes = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ("company", "-effective_from")
        indexes = [
            models.Index(
                fields=("company", "effective_from", "effective_to"),
                name="idx_assign_company_period",
            ),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(effective_to__isnull=True) | Q(effective_to__gt=F("effective_from")),
                name="ck_assign_period_valid",
            ),
        ]

    def __str__(self) -> str:
        return f"CompanyPricingAssignment({self.company_id}, {self.plan_id})"


class InvoiceSequence(models.Model):
    """Compteur séquentiel annuel verrouillé par select_for_update() pour SIK-YYYY-NNNNNN."""

    year = models.PositiveIntegerField(primary_key=True)
    last_number = models.PositiveIntegerField(default=0)
    updated_at = models.DateTimeField(auto_now=True)

    def __str__(self) -> str:
        return f"InvoiceSequence({self.year}: {self.last_number})"


class Invoice(models.Model):
    """Facture B2B figée dès émission, idempotente par période UTC et sans suppression physique."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="invoices",
    )
    # Attribué uniquement à l'émission (NULL en draft) pour éviter les trous de séquence.
    invoice_number = models.CharField(max_length=32, null=True, blank=True, unique=True)
    status = models.CharField(
        max_length=16,
        choices=InvoiceStatus.choices,
        default=InvoiceStatus.DRAFT,
    )
    period_start = models.DateTimeField()
    period_end = models.DateTimeField()
    currency = models.CharField(max_length=3, default=DEFAULT_BILLING_CURRENCY)
    tax_rate_percent = models.DecimalField(
        max_digits=5,
        decimal_places=2,
        default=DECIMAL_ZERO,
    )
    subtotal_amount = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        default=DECIMAL_ZERO,
    )
    tax_amount = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        default=DECIMAL_ZERO,
    )
    total_amount = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        default=DECIMAL_ZERO,
    )
    amount_paid = models.DecimalField(
        max_digits=14,
        decimal_places=2,
        default=DECIMAL_ZERO,
    )
    billable_units = models.PositiveIntegerField(default=0)
    plan_snapshot = models.JSONField(default=dict, blank=True)
    issued_at = models.DateTimeField(null=True, blank=True)
    due_at = models.DateTimeField(null=True, blank=True)
    paid_at = models.DateTimeField(null=True, blank=True)
    voided_at = models.DateTimeField(null=True, blank=True)
    void_reason = models.CharField(max_length=255, blank=True, default="")
    voided_by_user_id = models.UUIDField(null=True, blank=True)
    created_by_user_id = models.UUIDField(null=True, blank=True)
    created_at = models.DateTimeField(default=timezone.now, editable=False)
    updated_at = models.DateTimeField(auto_now=True)

    objects = InvoiceQuerySet.as_manager()

    class Meta:
        ordering = ("-period_start", "-created_at")
        indexes = [
            models.Index(
                fields=("company", "status", "period_start"),
                name="idx_invoice_company_status",
            ),
            models.Index(
                fields=("company", "period_start", "period_end"),
                name="idx_invoice_company_period",
            ),
            models.Index(
                fields=("status", "due_at"),
                name="idx_invoice_status_due",
            ),
        ]
        constraints = [
            # Idempotence stricte : une seule facture non annulée par entreprise et période UTC.
            models.UniqueConstraint(
                fields=("company", "period_start", "period_end"),
                condition=~Q(status=InvoiceStatus.VOIDED),
                name="uq_invoice_company_period_active",
            ),
            models.CheckConstraint(
                condition=Q(status__in=InvoiceStatus.values),
                name="ck_invoice_status_valid",
            ),
            models.CheckConstraint(
                condition=Q(period_end__gt=F("period_start")),
                name="ck_invoice_period_valid",
            ),
            models.CheckConstraint(
                condition=Q(currency=Upper("currency")) & Q(currency__regex=r"^[A-Z]{3}$"),
                name="ck_invoice_currency_upper",
            ),
            models.CheckConstraint(
                condition=Q(subtotal_amount__gte=Decimal("0.00"))
                & Q(tax_amount__gte=Decimal("0.00"))
                & Q(total_amount__gte=Decimal("0.00"))
                & Q(amount_paid__gte=Decimal("0.00"))
                & Q(amount_paid__lte=F("total_amount")),
                name="ck_invoice_amounts_valid",
            ),
            models.CheckConstraint(
                condition=Q(tax_rate_percent__gte=Decimal("0.00"))
                & Q(tax_rate_percent__lte=Decimal("100.00")),
                name="ck_invoice_tax_rate_bounds",
            ),
            models.CheckConstraint(
                condition=(
                    Q(status=InvoiceStatus.DRAFT, invoice_number__isnull=True)
                    | Q(
                        status__in=[
                            InvoiceStatus.ISSUED,
                            InvoiceStatus.PARTIALLY_PAID,
                            InvoiceStatus.PAID,
                        ],
                        invoice_number__isnull=False,
                    )
                    | Q(status=InvoiceStatus.VOIDED)
                ),
                name="ck_invoice_number_status_sync",
            ),
        ]

    @property
    def is_overdue(self) -> bool:
        """Retourne True si une facture émise ou partiellement payée est échue en UTC."""
        if self.status not in (InvoiceStatus.ISSUED, InvoiceStatus.PARTIALLY_PAID):
            return False
        if self.due_at is None:
            return False
        return self.due_at < timezone.now()

    @property
    def amount_due(self) -> Decimal:
        """Retourne le solde restant dû en Decimal."""
        return self.total_amount - self.amount_paid

    def _validate_mutation_against_previous(self, previous: "Invoice") -> None:
        """Bloque toute modification des champs figés après sortie du statut draft."""
        if previous.status == InvoiceStatus.DRAFT:
            return
        if previous.status in (InvoiceStatus.PAID, InvoiceStatus.VOIDED):
            raise BillingImmutabilityError(
                f"Une facture au statut '{previous.status}' est définitivement figée."
            )
        allowed_next = _ALLOWED_ISSUED_TRANSITIONS.get(previous.status, frozenset())
        if self.status not in allowed_next:
            raise BillingImmutabilityError(
                f"Transition de facture interdite : {previous.status} -> {self.status}."
            )
        for field_name in _INVOICE_FROZEN_FIELDS:
            if getattr(self, field_name) != getattr(previous, field_name):
                raise BillingImmutabilityError(
                    f"Le champ '{field_name}' est figé après émission de la facture."
                )

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Applique le figement ORM dès que la facture quitte le statut draft."""
        if not self._state.adding:
            previous = Invoice.objects.filter(pk=self.pk).first()
            if previous is not None:
                self._validate_mutation_against_previous(previous)
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        """Interdit toute suppression physique de facture (annulation via voided)."""
        raise BillingImmutabilityError(
            "La suppression physique d'une facture est interdite."
        )

    def __str__(self) -> str:
        return f"Invoice({self.invoice_number or self.id}, {self.status}, {self.total_amount})"


class InvoiceLine(models.Model):
    """Ligne détaillée immuable (append-only) rattachée à une facture."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    invoice = models.ForeignKey(
        Invoice,
        on_delete=models.PROTECT,
        related_name="lines",
    )
    operation_type = models.CharField(max_length=32, choices=UsageOperationType.choices)
    document_type = models.CharField(
        max_length=32,
        choices=VerificationDocumentType.choices,
        default=VerificationDocumentType.NATIONAL_ID,
    )
    description = models.CharField(max_length=255)
    tier_min = models.PositiveIntegerField(default=1)
    tier_max = models.PositiveIntegerField(null=True, blank=True)
    units = models.PositiveIntegerField()
    unit_price = models.DecimalField(max_digits=14, decimal_places=2)
    line_amount = models.DecimalField(max_digits=14, decimal_places=2)
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    objects = AppendOnlyBillingQuerySet.as_manager()

    class Meta:
        ordering = ("created_at", "operation_type", "tier_min")
        constraints = [
            models.CheckConstraint(
                condition=Q(operation_type__in=UsageOperationType.values),
                name="ck_invline_operation_valid",
            ),
            models.CheckConstraint(
                condition=Q(document_type__in=VerificationDocumentType.values),
                name="ck_invline_doc_type_valid",
            ),
            models.CheckConstraint(
                condition=Q(units__gte=1),
                name="ck_invline_units_pos",
            ),
            models.CheckConstraint(
                condition=Q(unit_price__gte=Decimal("0.00"))
                & Q(line_amount__gte=Decimal("0.00")),
                name="ck_invline_amounts_non_neg",
            ),
            models.CheckConstraint(
                condition=Q(tier_min__gte=1),
                name="ck_invline_tier_min_pos",
            ),
            models.CheckConstraint(
                condition=Q(tier_max__isnull=True) | Q(tier_max__gte=F("tier_min")),
                name="ck_invline_tier_max_ge_min",
            ),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Autorise uniquement l'insertion initiale d'une ligne de facture."""
        if not self._state.adding or kwargs.get("force_update") or kwargs.get("update_fields"):
            raise BillingImmutabilityError(
                "La modification d'une ligne de facture existante est interdite."
            )
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        """Interdit toute suppression d'une ligne de facture."""
        raise BillingImmutabilityError(
            "La suppression d'une ligne de facture est interdite."
        )

    def __str__(self) -> str:
        return f"InvoiceLine({self.invoice_id}, {self.units} x {self.unit_price})"


class PaymentRecord(models.Model):
    """Règlement manuel append-only enregistré sur une facture émise (aucun PSP)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    invoice = models.ForeignKey(
        Invoice,
        on_delete=models.PROTECT,
        related_name="payments",
    )
    company = models.ForeignKey(
        "companies.Company",
        on_delete=models.PROTECT,
        related_name="payment_records",
    )
    amount = models.DecimalField(max_digits=14, decimal_places=2)
    currency = models.CharField(max_length=3, default=DEFAULT_BILLING_CURRENCY)
    method = models.CharField(max_length=32, choices=PaymentMethod.choices)
    reference = models.CharField(max_length=128)
    paid_at = models.DateTimeField()
    recorded_by_user_id = models.UUIDField(null=True, blank=True)
    notes = models.CharField(max_length=255, blank=True, default="")
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    objects = AppendOnlyBillingQuerySet.as_manager()

    class Meta:
        ordering = ("-paid_at", "-created_at")
        indexes = [
            models.Index(
                fields=("company", "paid_at"),
                name="idx_payment_company_paid",
            ),
            models.Index(
                fields=("invoice", "paid_at"),
                name="idx_payment_invoice_paid",
            ),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=("company", "reference"),
                condition=~Q(reference=""),
                name="uq_payment_company_ref",
            ),
            models.CheckConstraint(
                condition=Q(amount__gt=Decimal("0.00")),
                name="ck_payment_amount_pos",
            ),
            models.CheckConstraint(
                condition=Q(method__in=PaymentMethod.values),
                name="ck_payment_method_valid",
            ),
            models.CheckConstraint(
                condition=Q(currency=Upper("currency")) & Q(currency__regex=r"^[A-Z]{3}$"),
                name="ck_payment_currency_upper",
            ),
            models.CheckConstraint(
                condition=~Q(reference=""),
                name="ck_payment_reference_nonempty",
            ),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Autorise uniquement l'insertion initiale d'un règlement."""
        if not self._state.adding or kwargs.get("force_update") or kwargs.get("update_fields"):
            raise BillingImmutabilityError(
                "La modification d'un règlement existant est interdite."
            )
        super().save(*args, **kwargs)

    def delete(self, *args: Any, **kwargs: Any) -> tuple[int, dict[str, int]]:
        """Interdit toute suppression d'un règlement."""
        raise BillingImmutabilityError(
            "La suppression d'un règlement est interdite."
        )

    def __str__(self) -> str:
        return f"PaymentRecord({self.invoice_id}, {self.amount} {self.currency})"
