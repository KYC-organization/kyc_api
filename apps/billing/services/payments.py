"""Service d'enregistrement des règlements manuels append-only avec garde anti-trop-perçu."""

import logging
from datetime import datetime
from decimal import Decimal
from typing import Any

from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction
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
from apps.billing.services.common import (
    ensure_utc,
    normalize_currency,
    quantize_money,
    record_billing_audit,
    to_decimal,
)

logger = logging.getLogger(__name__)


def _validate_payment_inputs(
    *,
    amount: Decimal | int | str,
    currency: str,
    method: str,
    reference: str,
    paid_at: datetime | None,
) -> tuple[Decimal, str, str, datetime]:
    """Valide les paramètres d'un règlement manuel (Decimal strict, mode et référence)."""
    parsed_amount = quantize_money(to_decimal(amount, label="amount"))
    if parsed_amount <= Decimal("0.00"):
        raise BillingValidationError("Le montant du règlement doit être strictement positif.")
    normalized_currency = normalize_currency(currency)
    if method not in PaymentMethod.values:
        raise BillingValidationError(f"Mode de règlement invalide : {method!r}.")
    cleaned_reference = (reference or "").strip()
    if not cleaned_reference:
        raise BillingValidationError("La référence de règlement est obligatoire.")
    effective_paid_at = (
        ensure_utc(paid_at, label="paid_at") if paid_at is not None else timezone.now()
    )
    return parsed_amount, normalized_currency, cleaned_reference[:128], effective_paid_at


def record_manual_payment(
    *,
    invoice: Invoice,
    amount: Decimal | int | str,
    currency: str,
    method: str,
    reference: str,
    paid_at: datetime | None = None,
    actor_user: Any = None,
    notes: str = "",
    request_id: str = "",
) -> tuple[PaymentRecord, Invoice]:
    """Enregistre un règlement manuel append-only et met à jour le solde de la facture."""
    parsed_amount, normalized_currency, cleaned_reference, effective_paid_at = (
        _validate_payment_inputs(
            amount=amount,
            currency=currency,
            method=method,
            reference=reference,
            paid_at=paid_at,
        )
    )

    try:
        with transaction.atomic():
            locked_invoice = Invoice.objects.select_for_update().select_related("company").get(
                pk=invoice.pk
            )
            if locked_invoice.status not in (
                InvoiceStatus.ISSUED,
                InvoiceStatus.PARTIALLY_PAID,
            ):
                raise BillingConflictError(
                    f"Impossible d'enregistrer un règlement sur une facture "
                    f"'{locked_invoice.status}'.",
                    code="INVOICE_NOT_PAYABLE",
                )
            if normalized_currency != locked_invoice.currency:
                raise BillingValidationError(
                    f"Devise incompatible : attendu {locked_invoice.currency}, "
                    f"reçu {normalized_currency}.",
                    code="CURRENCY_MISMATCH",
                )

            new_amount_paid = quantize_money(locked_invoice.amount_paid + parsed_amount)
            if new_amount_paid > locked_invoice.total_amount:
                raise BillingOverpaymentError(
                    "Le total des règlements dépasserait le montant TTC de la facture."
                )

            duplicate_ref = PaymentRecord.objects.filter(
                company_id=locked_invoice.company_id,
                reference=cleaned_reference,
            ).exists()
            if duplicate_ref:
                raise BillingConflictError(
                    "Cette référence de règlement existe déjà pour cette entreprise.",
                    code="DUPLICATE_PAYMENT_REFERENCE",
                )

            payment = PaymentRecord.objects.create(
                invoice=locked_invoice,
                company=locked_invoice.company,
                amount=parsed_amount,
                currency=normalized_currency,
                method=method,
                reference=cleaned_reference,
                paid_at=effective_paid_at,
                recorded_by_user_id=getattr(actor_user, "id", None),
                notes=(notes or "").strip()[:255],
            )
            locked_invoice.amount_paid = new_amount_paid
            if new_amount_paid == locked_invoice.total_amount:
                locked_invoice.status = InvoiceStatus.PAID
                locked_invoice.paid_at = effective_paid_at
            else:
                locked_invoice.status = InvoiceStatus.PARTIALLY_PAID
            locked_invoice.save()

            record_billing_audit(
                action=AuditAction.BILLING_PAYMENT_RECORDED,
                actor_user=actor_user,
                company=locked_invoice.company,
                target_type="payment_record",
                target=payment,
                metadata={
                    "invoice_id": locked_invoice.id,
                    "invoice_number": locked_invoice.invoice_number,
                    "payment_id": payment.id,
                    "amount": str(payment.amount),
                    "currency": payment.currency,
                    "method": payment.method,
                    "amount_paid": str(locked_invoice.amount_paid),
                    "invoice_status": locked_invoice.status,
                },
                request_id=request_id,
            )
    except IntegrityError as exc:
        raise BillingConflictError(
            "Cette référence de règlement existe déjà pour cette entreprise.",
            code="DUPLICATE_PAYMENT_REFERENCE",
        ) from exc

    logger.info(
        "Règlement manuel enregistré : invoice_id=%s payment_id=%s status=%s",
        locked_invoice.id,
        payment.id,
        locked_invoice.status,
    )
    return payment, locked_invoice
