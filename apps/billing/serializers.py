"""Sérialiseurs DRF de facturation (montants en Decimal sérialisés en chaîne, zéro float)."""

from rest_framework import serializers

from apps.billing.models import (
    DEFAULT_BILLING_CURRENCY,
    InvoiceStatus,
    PaymentMethod,
)
from apps.usage.models import UsageOperationType
from apps.verifications.models import VerificationDocumentType


class BillingErrorResponseSerializer(serializers.Serializer):
    """Réponse d'erreur uniforme {code, detail}."""

    code = serializers.CharField()
    detail = serializers.CharField()


class PricingPlanRateResponseSerializer(serializers.Serializer):
    """Représentation d'un palier tarifaire historisé."""

    id = serializers.UUIDField()
    plan_id = serializers.UUIDField()
    operation_type = serializers.ChoiceField(choices=UsageOperationType.choices)
    document_type = serializers.ChoiceField(choices=VerificationDocumentType.choices)
    unit_price = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    tier_min = serializers.IntegerField()
    tier_max = serializers.IntegerField(allow_null=True)
    effective_from = serializers.DateTimeField()
    effective_to = serializers.DateTimeField(allow_null=True)
    created_at = serializers.DateTimeField()


class PricingPlanResponseSerializer(serializers.Serializer):
    """Représentation d'un plan tarifaire B2B."""

    id = serializers.UUIDField()
    code = serializers.CharField()
    name = serializers.CharField()
    description = serializers.CharField()
    currency = serializers.CharField()
    tax_rate_percent = serializers.DecimalField(
        max_digits=5,
        decimal_places=2,
        coerce_to_string=True,
    )
    bill_failed_requests = serializers.BooleanField()
    is_active = serializers.BooleanField()
    created_at = serializers.DateTimeField()
    updated_at = serializers.DateTimeField()


class CompanyPlanAssignmentResponseSerializer(serializers.Serializer):
    """Rattachement historisé entreprise ↔ plan tarifaire."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    plan_id = serializers.UUIDField()
    plan_code = serializers.CharField()
    plan_name = serializers.CharField()
    currency = serializers.CharField()
    effective_from = serializers.DateTimeField()
    effective_to = serializers.DateTimeField(allow_null=True)
    notes = serializers.CharField()
    created_at = serializers.DateTimeField()


class ClientBillingPlanResponseSerializer(serializers.Serializer):
    """Plan tarifaire actif et grille en vigueur côté client."""

    company_id = serializers.UUIDField()
    assignment = CompanyPlanAssignmentResponseSerializer(allow_null=True)
    plan = PricingPlanResponseSerializer(allow_null=True)
    rates = PricingPlanRateResponseSerializer(many=True)


class StatementLineResponseSerializer(serializers.Serializer):
    """Ligne de relevé périodique calculée en Decimal strict."""

    operation_type = serializers.ChoiceField(choices=UsageOperationType.choices)
    document_type = serializers.ChoiceField(choices=VerificationDocumentType.choices)
    description = serializers.CharField()
    tier_min = serializers.IntegerField()
    tier_max = serializers.IntegerField(allow_null=True)
    units = serializers.IntegerField()
    unit_price = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    line_amount = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)


class BillingStatementResponseSerializer(serializers.Serializer):
    """Relevé périodique UTC sans écriture en base ni PII."""

    company_id = serializers.UUIDField()
    period_start = serializers.DateTimeField()
    period_end = serializers.DateTimeField()
    currency = serializers.CharField()
    tax_rate_percent = serializers.DecimalField(
        max_digits=5,
        decimal_places=2,
        coerce_to_string=True,
    )
    billable_units = serializers.IntegerField()
    excluded_units = serializers.IntegerField()
    subtotal_amount = serializers.DecimalField(
        max_digits=14,
        decimal_places=2,
        coerce_to_string=True,
    )
    tax_amount = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    total_amount = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    plan_snapshot = serializers.DictField()
    lines = StatementLineResponseSerializer(many=True)


class InvoiceLineResponseSerializer(serializers.Serializer):
    """Ligne détaillée immuable rattachée à une facture."""

    id = serializers.UUIDField()
    operation_type = serializers.ChoiceField(choices=UsageOperationType.choices)
    document_type = serializers.ChoiceField(choices=VerificationDocumentType.choices)
    description = serializers.CharField()
    tier_min = serializers.IntegerField()
    tier_max = serializers.IntegerField(allow_null=True)
    units = serializers.IntegerField()
    unit_price = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    line_amount = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)


class PaymentRecordResponseSerializer(serializers.Serializer):
    """Règlement manuel append-only enregistré sur une facture."""

    id = serializers.UUIDField()
    invoice_id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    amount = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    currency = serializers.CharField()
    method = serializers.ChoiceField(choices=PaymentMethod.choices)
    reference = serializers.CharField()
    paid_at = serializers.DateTimeField()
    notes = serializers.CharField()
    created_at = serializers.DateTimeField()


class InvoiceSummaryResponseSerializer(serializers.Serializer):
    """Résumé de facture exposé en liste paginée."""

    id = serializers.UUIDField()
    company_id = serializers.UUIDField()
    invoice_number = serializers.CharField(allow_null=True)
    status = serializers.ChoiceField(choices=InvoiceStatus.choices)
    period_start = serializers.DateTimeField()
    period_end = serializers.DateTimeField()
    currency = serializers.CharField()
    tax_rate_percent = serializers.DecimalField(
        max_digits=5,
        decimal_places=2,
        coerce_to_string=True,
    )
    subtotal_amount = serializers.DecimalField(
        max_digits=14,
        decimal_places=2,
        coerce_to_string=True,
    )
    tax_amount = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    total_amount = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    amount_paid = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    amount_due = serializers.DecimalField(max_digits=14, decimal_places=2, coerce_to_string=True)
    is_overdue = serializers.BooleanField()
    billable_units = serializers.IntegerField()
    issued_at = serializers.DateTimeField(allow_null=True)
    due_at = serializers.DateTimeField(allow_null=True)
    paid_at = serializers.DateTimeField(allow_null=True)
    voided_at = serializers.DateTimeField(allow_null=True)
    void_reason = serializers.CharField()
    created_at = serializers.DateTimeField()


class InvoiceDetailResponseSerializer(InvoiceSummaryResponseSerializer):
    """Détail complet d'une facture avec cliché plan, lignes et règlements."""

    plan_snapshot = serializers.DictField()
    lines = InvoiceLineResponseSerializer(many=True)
    payments = PaymentRecordResponseSerializer(many=True)


class InvoiceListResponseSerializer(serializers.Serializer):
    """Réponse paginée d'une liste de factures."""

    count = serializers.IntegerField()
    next = serializers.CharField(allow_null=True)
    previous = serializers.CharField(allow_null=True)
    results = InvoiceSummaryResponseSerializer(many=True)


class InternalCreatePlanSerializer(serializers.Serializer):
    """Entrée interne de création d'un plan tarifaire."""

    code = serializers.CharField(max_length=64)
    name = serializers.CharField(max_length=128)
    description = serializers.CharField(
        max_length=255,
        required=False,
        allow_blank=True,
        default="",
    )
    currency = serializers.CharField(max_length=3, required=False, default=DEFAULT_BILLING_CURRENCY)
    tax_rate_percent = serializers.DecimalField(
        max_digits=5,
        decimal_places=2,
        required=False,
        default="0.00",
    )
    bill_failed_requests = serializers.BooleanField(required=False, default=False)


class InternalAddPlanRateSerializer(serializers.Serializer):
    """Entrée interne d'ajout d'un tarif historisé par palier."""

    operation_type = serializers.ChoiceField(choices=UsageOperationType.choices)
    document_type = serializers.ChoiceField(
        choices=VerificationDocumentType.choices,
        required=False,
        default=VerificationDocumentType.NATIONAL_ID,
    )
    unit_price = serializers.DecimalField(max_digits=14, decimal_places=2)
    tier_min = serializers.IntegerField(min_value=1, required=False, default=1)
    tier_max = serializers.IntegerField(min_value=1, required=False, allow_null=True, default=None)
    effective_from = serializers.DateTimeField()
    effective_to = serializers.DateTimeField(required=False, allow_null=True, default=None)


class InternalAssignCompanyPlanSerializer(serializers.Serializer):
    """Entrée interne de rattachement d'un plan tarifaire à une entreprise."""

    plan_id = serializers.UUIDField()
    effective_from = serializers.DateTimeField()
    effective_to = serializers.DateTimeField(required=False, allow_null=True, default=None)
    notes = serializers.CharField(max_length=255, required=False, allow_blank=True, default="")


class InternalCreateInvoiceDraftSerializer(serializers.Serializer):
    """Entrée interne de génération d'un brouillon de facture idempotent."""

    company_id = serializers.UUIDField()
    period_start = serializers.DateTimeField()
    period_end = serializers.DateTimeField()


class InternalIssueInvoiceSerializer(serializers.Serializer):
    """Entrée interne d'émission d'une facture brouillon."""

    due_days = serializers.IntegerField(min_value=0, max_value=365, required=False, default=30)
    issued_at = serializers.DateTimeField(required=False, allow_null=True, default=None)


class InternalVoidInvoiceSerializer(serializers.Serializer):
    """Entrée interne d'annulation d'une facture sans suppression physique."""

    reason = serializers.CharField(max_length=255)


class InternalRecordPaymentSerializer(serializers.Serializer):
    """Entrée interne d'enregistrement d'un règlement manuel append-only."""

    amount = serializers.DecimalField(max_digits=14, decimal_places=2)
    currency = serializers.CharField(max_length=3)
    method = serializers.ChoiceField(choices=PaymentMethod.choices)
    reference = serializers.CharField(max_length=128)
    paid_at = serializers.DateTimeField(required=False, allow_null=True, default=None)
    notes = serializers.CharField(max_length=255, required=False, allow_blank=True, default="")


class InternalRecordPaymentResponseSerializer(serializers.Serializer):
    """Réponse après enregistrement d'un règlement manuel."""

    payment = PaymentRecordResponseSerializer()
    invoice = InvoiceSummaryResponseSerializer()
