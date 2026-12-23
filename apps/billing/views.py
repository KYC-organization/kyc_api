"""Vues API client lecture seule de facturation (Owner/Admin + MFA, drafts masqués)."""

import uuid

from django.db.models import Q
from django.utils import timezone
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response

from apps.billing.exceptions import BillingNotFoundError
from apps.billing.models import Invoice, InvoiceStatus, PricingPlanRate
from apps.billing.openapi import (
    CLIENT_VISIBLE_INVOICE_STATUSES,
    build_invoice_list_parameters,
    build_statement_parameters,
)
from apps.billing.serializers import (
    BillingErrorResponseSerializer,
    BillingStatementResponseSerializer,
    ClientBillingPlanResponseSerializer,
    InvoiceDetailResponseSerializer,
    InvoiceListResponseSerializer,
)
from apps.billing.services import (
    build_billing_statement,
    get_active_company_assignment,
)
from apps.billing.views_helpers import (
    BaseBillingClientAPIView,
    paginate_invoices,
    parse_optional_utc_datetime,
    serialize_assignment,
    serialize_invoice_detail,
    serialize_plan,
    serialize_rate,
    serialize_statement,
)


class CompanyBillingPlanView(BaseBillingClientAPIView):
    """GET /api/v1/companies/{company_id}/billing/plan — plan actif et tarifs en vigueur."""

    @extend_schema(
        operation_id="v1_companies_billing_plan_retrieve",
        tags=["Billing (Client)"],
        summary="Consulter le plan tarifaire actif de l'entreprise",
        responses={
            200: ClientBillingPlanResponseSerializer,
            403: BillingErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne le plan actif et ses tarifs en vigueur à l'instant UTC courant."""
        company = self.get_tenant_company(request)
        now = timezone.now()
        assignment = get_active_company_assignment(company, now)
        if assignment is None:
            return Response(
                {
                    "company_id": str(company.id),
                    "assignment": None,
                    "plan": None,
                    "rates": [],
                },
                status=status.HTTP_200_OK,
            )
        rates = (
            PricingPlanRate.objects.filter(plan_id=assignment.plan_id, effective_from__lte=now)
            .filter(Q(effective_to__isnull=True) | Q(effective_to__gt=now))
            .order_by("operation_type", "document_type", "tier_min")
        )
        return Response(
            {
                "company_id": str(company.id),
                "assignment": serialize_assignment(assignment),
                "plan": serialize_plan(assignment.plan),
                "rates": [serialize_rate(rate) for rate in rates],
            },
            status=status.HTTP_200_OK,
        )


class CompanyBillingStatementView(BaseBillingClientAPIView):
    """GET /api/v1/companies/{company_id}/billing/statement — relevé UTC estimatif."""

    @extend_schema(
        operation_id="v1_companies_billing_statement_retrieve",
        tags=["Billing (Client)"],
        summary="Consulter le relevé périodique UTC de consommation facturable",
        parameters=build_statement_parameters(),
        responses={
            200: BillingStatementResponseSerializer,
            400: BillingErrorResponseSerializer,
            403: BillingErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Calcule le relevé UTC sans PII (exclut toujours sandbox et trafic simulé)."""
        company = self.get_tenant_company(request)
        period_start = parse_optional_utc_datetime(
            request.query_params.get("from"),
            label="from",
        )
        period_end = parse_optional_utc_datetime(
            request.query_params.get("to"),
            label="to",
        )
        statement = build_billing_statement(
            company,
            period_start=period_start,
            period_end=period_end,
        )
        return Response(serialize_statement(statement), status=status.HTTP_200_OK)


class CompanyBillingInvoiceListView(BaseBillingClientAPIView):
    """GET /api/v1/companies/{company_id}/billing/invoices — drafts strictement masqués."""

    @extend_schema(
        operation_id="v1_companies_billing_invoices_list",
        tags=["Billing (Client)"],
        summary="Lister les factures visibles de l'entreprise (hors brouillons)",
        parameters=build_invoice_list_parameters(internal=False),
        responses={
            200: InvoiceListResponseSerializer,
            400: BillingErrorResponseSerializer,
            403: BillingErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste les factures non-draft de l'entreprise, paginées et filtrables en UTC."""
        company = self.get_tenant_company(request)
        queryset = (
            Invoice.objects.for_company(company.id)
            .exclude(status=InvoiceStatus.DRAFT)
            .order_by("-period_start", "-created_at")
        )
        status_param = (request.query_params.get("status") or "").strip()
        if status_param:
            if status_param in CLIENT_VISIBLE_INVOICE_STATUSES:
                queryset = queryset.filter(status=status_param)
            else:
                # Ne jamais exposer les brouillons même sur filtre explicite ?status=draft.
                queryset = queryset.none()
        period_start = parse_optional_utc_datetime(
            request.query_params.get("from"),
            label="from",
        )
        period_end = parse_optional_utc_datetime(
            request.query_params.get("to"),
            label="to",
        )
        if period_start is not None:
            queryset = queryset.filter(period_start__gte=period_start)
        if period_end is not None:
            queryset = queryset.filter(period_end__lte=period_end)
        return paginate_invoices(self, request, queryset)


class CompanyBillingInvoiceDetailView(BaseBillingClientAPIView):
    """GET /api/v1/companies/{company_id}/billing/invoices/{invoice_id} — 404 si draft/autre."""

    @extend_schema(
        operation_id="v1_companies_billing_invoices_retrieve",
        tags=["Billing (Client)"],
        summary="Consulter le détail d'une facture visible (hors brouillons)",
        responses={
            200: InvoiceDetailResponseSerializer,
            403: BillingErrorResponseSerializer,
            404: BillingErrorResponseSerializer,
        },
    )
    def get(
        self,
        request: Request,
        company_id: uuid.UUID,
        invoice_id: uuid.UUID,
    ) -> Response:
        """Retourne 404 si la facture est absente, étrangère ou encore en brouillon."""
        company = self.get_tenant_company(request)
        invoice = (
            Invoice.objects.for_company(company.id)
            .exclude(status=InvoiceStatus.DRAFT)
            .prefetch_related("lines", "payments")
            .filter(pk=invoice_id)
            .first()
        )
        if invoice is None:
            raise BillingNotFoundError(
                "Facture introuvable.",
                code="INVOICE_NOT_FOUND",
            )
        return Response(serialize_invoice_detail(invoice), status=status.HTTP_200_OK)
