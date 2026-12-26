"""Services de facturation : brouillon idempotent, émission séquentielle et annulation."""

import logging
from datetime import datetime, timedelta
from typing import Any

from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction
from apps.billing.exceptions import (
    BillingConflictError,
    BillingValidationError,
)
from apps.billing.models import (
    DECIMAL_ZERO,
    Invoice,
    InvoiceLine,
    InvoiceSequence,
    InvoiceStatus,
)
from apps.billing.services.common import (
    ensure_utc,
    record_billing_audit,
    validate_period_bounds,
)
from apps.billing.services.statements import build_billing_statement
from apps.companies.models import Company

logger = logging.getLogger(__name__)
DEFAULT_DUE_DAYS = 30
MAX_DUE_DAYS = 365


def _allocate_invoice_number(year: int) -> str:
    """Alloue atomiquement le prochain numéro séquentiel SIK-YYYY-NNNNNN."""
    InvoiceSequence.objects.get_or_create(year=year, defaults={"last_number": 0})
    sequence = InvoiceSequence.objects.select_for_update().get(year=year)
    sequence.last_number += 1
    sequence.save(update_fields=["last_number", "updated_at"])
    return f"SIK-{year:04d}-{sequence.last_number:06d}"


def create_invoice_draft(
    *,
    company: Company,
    period_start: datetime,
    period_end: datetime,
    actor_user: Any = None,
    request_id: str = "",
) -> Invoice:
    """Génère un brouillon de facture idempotent sur [period_start, period_end) UTC."""
    start_utc, end_utc = validate_period_bounds(period_start, period_end)

    try:
        with transaction.atomic():
            # Verrou entreprise pour sérialiser deux demandes concurrentes sur la même période.
            locked_company = Company.objects.select_for_update().get(pk=company.pk)
            duplicate_exists = (
                Invoice.objects.for_company(locked_company.id)
                .filter(period_start=start_utc, period_end=end_utc)
                .exclude(status=InvoiceStatus.VOIDED)
                .exists()
            )
            if duplicate_exists:
                raise BillingConflictError(
                    "Une facture active existe déjà pour cette entreprise et cette période.",
                    code="INVOICE_PERIOD_EXISTS",
                )

            statement = build_billing_statement(
                locked_company,
                period_start=start_utc,
                period_end=end_utc,
            )
            invoice = Invoice.objects.create(
                company=locked_company,
                invoice_number=None,
                status=InvoiceStatus.DRAFT,
                period_start=statement.period_start,
                period_end=statement.period_end,
                currency=statement.currency,
                tax_rate_percent=statement.tax_rate_percent,
                subtotal_amount=statement.subtotal_amount,
                tax_amount=statement.tax_amount,
                total_amount=statement.total_amount,
                amount_paid=DECIMAL_ZERO,
                billable_units=statement.billable_units,
                plan_snapshot=statement.plan_snapshot,
                created_by_user_id=getattr(actor_user, "id", None),
            )
            for line in statement.lines:
                InvoiceLine.objects.create(
                    invoice=invoice,
                    operation_type=line.operation_type,
                    document_type=line.document_type,
                    description=line.description[:255],
                    tier_min=line.tier_min,
                    tier_max=line.tier_max,
                    units=line.units,
                    unit_price=line.unit_price,
                    line_amount=line.line_amount,
                )
            record_billing_audit(
                action=AuditAction.BILLING_INVOICE_DRAFT_CREATED,
                actor_user=actor_user,
                company=locked_company,
                target_type="invoice",
                target=invoice,
                metadata={
                    "invoice_id": invoice.id,
                    "period_start": invoice.period_start,
                    "period_end": invoice.period_end,
                    "currency": invoice.currency,
                    "total_amount": str(invoice.total_amount),
                    "billable_units": invoice.billable_units,
                },
                request_id=request_id,
            )
    except IntegrityError as exc:
        raise BillingConflictError(
            "Une facture active existe déjà pour cette entreprise et cette période.",
            code="INVOICE_PERIOD_EXISTS",
        ) from exc

    logger.info("Brouillon de facture créé : invoice_id=%s company_id=%s", invoice.id, company.id)
    return invoice


def issue_invoice(
    *,
    invoice: Invoice,
    actor_user: Any = None,
    due_days: int = DEFAULT_DUE_DAYS,
    issued_at: datetime | None = None,
    request_id: str = "",
) -> Invoice:
    """Émet une facture brouillon en lui attribuant définitivement un numéro SIK-YYYY-NNNNNN."""
    if isinstance(due_days, bool) or due_days < 0 or due_days > MAX_DUE_DAYS:
        raise BillingValidationError(
            f"due_days doit être un entier compris entre 0 et {MAX_DUE_DAYS}."
        )
    effective_issued_at = (
        ensure_utc(issued_at, label="issued_at") if issued_at is not None else timezone.now()
    )

    with transaction.atomic():
        locked_invoice = Invoice.objects.select_for_update().select_related("company").get(
            pk=invoice.pk
        )
        if locked_invoice.status != InvoiceStatus.DRAFT:
            raise BillingConflictError(
                f"Seule une facture brouillon peut être émise (statut actuel : "
                f"{locked_invoice.status}).",
                code="INVALID_INVOICE_TRANSITION",
            )
        invoice_number = _allocate_invoice_number(effective_issued_at.year)
        locked_invoice.invoice_number = invoice_number
        locked_invoice.status = InvoiceStatus.ISSUED
        locked_invoice.issued_at = effective_issued_at
        locked_invoice.due_at = effective_issued_at + timedelta(days=due_days)
        locked_invoice.save()

        record_billing_audit(
            action=AuditAction.BILLING_INVOICE_ISSUED,
            actor_user=actor_user,
            company=locked_invoice.company,
            target_type="invoice",
            target=locked_invoice,
            metadata={
                "invoice_id": locked_invoice.id,
                "invoice_number": locked_invoice.invoice_number,
                "currency": locked_invoice.currency,
                "total_amount": str(locked_invoice.total_amount),
                "issued_at": locked_invoice.issued_at,
                "due_at": locked_invoice.due_at,
            },
            request_id=request_id,
        )

    logger.info(
        "Facture émise : invoice_id=%s number=%s",
        locked_invoice.id,
        locked_invoice.invoice_number,
    )
    return locked_invoice


def void_invoice(
    *,
    invoice: Invoice,
    reason: str,
    actor_user: Any = None,
    request_id: str = "",
) -> Invoice:
    """Annule une facture sans suppression physique (refusé si paid ou déjà voided)."""
    cleaned_reason = (reason or "").strip()
    if not cleaned_reason:
        raise BillingValidationError("Le motif d'annulation est obligatoire.")

    with transaction.atomic():
        locked_invoice = Invoice.objects.select_for_update().select_related("company").get(
            pk=invoice.pk
        )
        if locked_invoice.status in (InvoiceStatus.PAID, InvoiceStatus.VOIDED):
            raise BillingConflictError(
                f"Impossible d'annuler une facture au statut '{locked_invoice.status}'.",
                code="INVALID_INVOICE_TRANSITION",
            )
        locked_invoice.status = InvoiceStatus.VOIDED
        locked_invoice.voided_at = timezone.now()
        locked_invoice.void_reason = cleaned_reason[:255]
        locked_invoice.voided_by_user_id = getattr(actor_user, "id", None)
        locked_invoice.save()

        record_billing_audit(
            action=AuditAction.BILLING_INVOICE_VOIDED,
            actor_user=actor_user,
            company=locked_invoice.company,
            target_type="invoice",
            target=locked_invoice,
            metadata={
                "invoice_id": locked_invoice.id,
                "invoice_number": locked_invoice.invoice_number,
                "voided_at": locked_invoice.voided_at,
                "reason": locked_invoice.void_reason,
            },
            request_id=request_id,
        )

    logger.info("Facture annulée : invoice_id=%s", locked_invoice.id)
    return locked_invoice
