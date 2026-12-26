"""Socle HTTP, pagination, sérialisation modèle et en-têtes sécurité des vues billing."""

from datetime import UTC, datetime
from typing import Any

from django.utils.dateparse import parse_datetime
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.pagination import PageNumberPagination
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.billing.exceptions import BillingError, BillingValidationError
from apps.billing.models import (
    CompanyPricingAssignment,
    Invoice,
    InvoiceLine,
    PaymentRecord,
    PricingPlan,
    PricingPlanRate,
)
from apps.billing.services.statements import BillingStatement
from apps.companies.exceptions import CompanyError
from apps.companies.internal_permissions import HasInternalPermission
from apps.companies.models import Company
from apps.companies.permissions import READ_COMPANY_STATUSES, HasTenantPermission
from apps.users.permissions import RequireMFAIfMandatory


class BillingPagination(PageNumberPagination):
    """Pagination standard bornée des listes de factures (25 par défaut, max 100)."""

    page_size = 25
    page_size_query_param = "page_size"
    max_page_size = 100


def apply_billing_security_headers(response: Any) -> Any:
    """Applique no-store, no-cache et nosniff sur toutes les réponses de facturation."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    response["X-Content-Type-Options"] = "nosniff"
    return response


def extract_request_id(request: Request) -> str:
    """Extrait l'identifiant de corrélation HTTP pour l'audit."""
    return request.META.get("HTTP_X_REQUEST_ID", "")


def parse_optional_utc_datetime(raw_value: str | None, *, label: str) -> datetime | None:
    """Parse un horodatage ISO-8601 UTC optionnel en refusant les dates naïves."""
    if raw_value is None or raw_value.strip() == "":
        return None
    parsed = parse_datetime(raw_value.strip())
    if parsed is None or parsed.tzinfo is None:
        raise BillingValidationError(
            f"Le paramètre '{label}' doit être un horodatage ISO-8601 avec fuseau horaire (UTC)."
        )
    return parsed.astimezone(UTC)


def validate_serializer_data(serializer_cls: type[Any], data: Any) -> dict[str, Any]:
    """Valide un payload DRF et lève BillingValidationError en cas d'erreur."""
    serializer = serializer_cls(data=data)
    if not serializer.is_valid():
        raise BillingValidationError(
            "Données de facturation invalides.",
            code="INVALID_BILLING_PAYLOAD",
        )
    return dict(serializer.validated_data)


def serialize_plan(plan: PricingPlan) -> dict[str, Any]:
    """Convertit un PricingPlan en dict JSON sûr."""
    return {
        "id": str(plan.id),
        "code": plan.code,
        "name": plan.name,
        "description": plan.description,
        "currency": plan.currency,
        "tax_rate_percent": str(plan.tax_rate_percent),
        "bill_failed_requests": plan.bill_failed_requests,
        "is_active": plan.is_active,
        "created_at": plan.created_at.isoformat(),
        "updated_at": plan.updated_at.isoformat(),
    }


def serialize_rate(rate: PricingPlanRate) -> dict[str, Any]:
    """Convertit un PricingPlanRate en dict JSON sûr."""
    return {
        "id": str(rate.id),
        "plan_id": str(rate.plan_id),
        "operation_type": rate.operation_type,
        "document_type": rate.document_type,
        "unit_price": str(rate.unit_price),
        "tier_min": rate.tier_min,
        "tier_max": rate.tier_max,
        "effective_from": rate.effective_from.isoformat(),
        "effective_to": rate.effective_to.isoformat() if rate.effective_to else None,
        "created_at": rate.created_at.isoformat(),
    }


def serialize_assignment(assignment: CompanyPricingAssignment) -> dict[str, Any]:
    """Convertit un CompanyPricingAssignment en dict JSON sûr."""
    return {
        "id": str(assignment.id),
        "company_id": str(assignment.company_id),
        "plan_id": str(assignment.plan_id),
        "plan_code": assignment.plan.code,
        "plan_name": assignment.plan.name,
        "currency": assignment.plan.currency,
        "effective_from": assignment.effective_from.isoformat(),
        "effective_to": assignment.effective_to.isoformat() if assignment.effective_to else None,
        "notes": assignment.notes,
        "created_at": assignment.created_at.isoformat(),
    }


def serialize_statement(statement: BillingStatement) -> dict[str, Any]:
    """Convertit un BillingStatement en dict JSON sûr (montants chaîne Decimal)."""
    return {
        "company_id": statement.company_id,
        "period_start": statement.period_start.isoformat(),
        "period_end": statement.period_end.isoformat(),
        "currency": statement.currency,
        "tax_rate_percent": str(statement.tax_rate_percent),
        "billable_units": statement.billable_units,
        "excluded_units": statement.excluded_units,
        "subtotal_amount": str(statement.subtotal_amount),
        "tax_amount": str(statement.tax_amount),
        "total_amount": str(statement.total_amount),
        "plan_snapshot": statement.plan_snapshot,
        "lines": [
            {
                "operation_type": line.operation_type,
                "document_type": line.document_type,
                "description": line.description,
                "tier_min": line.tier_min,
                "tier_max": line.tier_max,
                "units": line.units,
                "unit_price": str(line.unit_price),
                "line_amount": str(line.line_amount),
            }
            for line in statement.lines
        ],
    }


def serialize_invoice_line(line: InvoiceLine) -> dict[str, Any]:
    """Convertit une InvoiceLine en dict JSON sûr."""
    return {
        "id": str(line.id),
        "operation_type": line.operation_type,
        "document_type": line.document_type,
        "description": line.description,
        "tier_min": line.tier_min,
        "tier_max": line.tier_max,
        "units": line.units,
        "unit_price": str(line.unit_price),
        "line_amount": str(line.line_amount),
    }


def serialize_payment(payment: PaymentRecord) -> dict[str, Any]:
    """Convertit un PaymentRecord en dict JSON sûr."""
    return {
        "id": str(payment.id),
        "invoice_id": str(payment.invoice_id),
        "company_id": str(payment.company_id),
        "amount": str(payment.amount),
        "currency": payment.currency,
        "method": payment.method,
        "reference": payment.reference,
        "paid_at": payment.paid_at.isoformat(),
        "notes": payment.notes,
        "created_at": payment.created_at.isoformat(),
    }


def serialize_invoice_summary(invoice: Invoice) -> dict[str, Any]:
    """Convertit une facture en résumé JSON avec amount_due et is_overdue calculés."""
    return {
        "id": str(invoice.id),
        "company_id": str(invoice.company_id),
        "invoice_number": invoice.invoice_number,
        "status": invoice.status,
        "period_start": invoice.period_start.isoformat(),
        "period_end": invoice.period_end.isoformat(),
        "currency": invoice.currency,
        "tax_rate_percent": str(invoice.tax_rate_percent),
        "subtotal_amount": str(invoice.subtotal_amount),
        "tax_amount": str(invoice.tax_amount),
        "total_amount": str(invoice.total_amount),
        "amount_paid": str(invoice.amount_paid),
        "amount_due": str(invoice.amount_due),
        "is_overdue": invoice.is_overdue,
        "billable_units": invoice.billable_units,
        "issued_at": invoice.issued_at.isoformat() if invoice.issued_at else None,
        "due_at": invoice.due_at.isoformat() if invoice.due_at else None,
        "paid_at": invoice.paid_at.isoformat() if invoice.paid_at else None,
        "voided_at": invoice.voided_at.isoformat() if invoice.voided_at else None,
        "void_reason": invoice.void_reason,
        "created_at": invoice.created_at.isoformat(),
    }


def serialize_invoice_detail(invoice: Invoice) -> dict[str, Any]:
    """Convertit une facture complète avec cliché plan, lignes et règlements."""
    data = serialize_invoice_summary(invoice)
    data["plan_snapshot"] = invoice.plan_snapshot
    data["lines"] = [serialize_invoice_line(line) for line in invoice.lines.all()]
    data["payments"] = [serialize_payment(pay) for pay in invoice.payments.all()]
    return data


def paginate_invoices(view: APIView, request: Request, queryset: Any) -> Response:
    """Pagine et sérialise une liste de factures via BillingPagination."""
    paginator = BillingPagination()
    page = paginator.paginate_queryset(queryset, request, view=view)
    data = [serialize_invoice_summary(inv) for inv in page]
    return paginator.get_paginated_response(data)


class _BaseBillingAPIView(APIView):
    """Socle commun : en-têtes no-store/nosniff et traduction uniforme des erreurs."""

    def finalize_response(
        self,
        request: Request,
        response: Response,
        *args: Any,
        **kwargs: Any,
    ) -> Response:
        """Applique les en-têtes de sécurité anti-cache et anti-sniffing."""
        finalized = super().finalize_response(request, response, *args, **kwargs)
        return apply_billing_security_headers(finalized)

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit les erreurs métier connues en {code, detail}."""
        if isinstance(exc, CompanyError):
            return Response(exc.to_payload(), status=exc.status_code)
        if isinstance(exc, BillingError):
            return Response(exc.to_payload(), status=exc.http_status)
        return super().handle_exception(exc)


class BaseBillingClientAPIView(_BaseBillingAPIView):
    """Socle client lecture seule : session + MFA + HasTenantPermission(billing.read)."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasTenantPermission]
    allowed_company_statuses = READ_COMPANY_STATUSES
    required_tenant_permission = "billing.read"

    def get_tenant_company(self, request: Request) -> Company:
        """Retourne l'entreprise validée par HasTenantPermission."""
        return request.tenant_company  # type: ignore[attr-defined, no-any-return]


class BaseBillingInternalAPIView(_BaseBillingAPIView):
    """Socle interne : session + MFA + HasInternalPermission (CSRF actif sur mutations)."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasInternalPermission]


def build_created_response(payload: dict[str, Any]) -> Response:
    """Retourne une réponse HTTP 201 Created."""
    return Response(payload, status=status.HTTP_201_CREATED)
