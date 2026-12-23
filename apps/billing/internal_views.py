"""Vues API internes de facturation (/api/v1/internal/billing/..., sans slash final)."""

import uuid

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response

from apps.billing.exceptions import BillingNotFoundError, BillingValidationError
from apps.billing.models import (
    CompanyPricingAssignment,
    Invoice,
    InvoiceStatus,
    PricingPlan,
    PricingPlanRate,
)
from apps.billing.openapi import build_invoice_list_parameters
from apps.billing.serializers import (
    BillingErrorResponseSerializer,
    CompanyPlanAssignmentResponseSerializer,
    InternalAddPlanRateSerializer,
    InternalAssignCompanyPlanSerializer,
    InternalCreateInvoiceDraftSerializer,
    InternalCreatePlanSerializer,
    InternalIssueInvoiceSerializer,
    InternalRecordPaymentResponseSerializer,
    InternalRecordPaymentSerializer,
    InternalVoidInvoiceSerializer,
    InvoiceDetailResponseSerializer,
    InvoiceListResponseSerializer,
    PricingPlanRateResponseSerializer,
    PricingPlanResponseSerializer,
)
from apps.billing.services import (
    add_plan_rate,
    assign_company_plan,
    create_invoice_draft,
    create_pricing_plan,
    issue_invoice,
    record_manual_payment,
    void_invoice,
)
from apps.billing.views_helpers import (
    BaseBillingInternalAPIView,
    build_created_response,
    extract_request_id,
    paginate_invoices,
    parse_optional_utc_datetime,
    serialize_assignment,
    serialize_invoice_detail,
    serialize_invoice_summary,
    serialize_payment,
    serialize_plan,
    serialize_rate,
    validate_serializer_data,
)
from apps.companies.models import Company


def _get_plan_or_404(plan_id: uuid.UUID) -> PricingPlan:
    """Retourne un PricingPlan par UUID ou lève 404."""
    plan = PricingPlan.objects.filter(pk=plan_id).first()
    if plan is None:
        raise BillingNotFoundError("Plan tarifaire introuvable.", code="PRICING_PLAN_NOT_FOUND")
    return plan


def _get_company_or_404(company_id: uuid.UUID) -> Company:
    """Retourne une Company par UUID ou lève 404."""
    company = Company.objects.filter(pk=company_id).first()
    if company is None:
        raise BillingNotFoundError("Entreprise introuvable.", code="COMPANY_NOT_FOUND")
    return company


def _get_invoice_or_404(invoice_id: uuid.UUID) -> Invoice:
    """Retourne une Invoice par UUID (incluant drafts en interne) ou lève 404."""
    invoice = Invoice.objects.prefetch_related("lines", "payments").filter(pk=invoice_id).first()
    if invoice is None:
        raise BillingNotFoundError("Facture introuvable.", code="INVOICE_NOT_FOUND")
    return invoice


class InternalBillingPlanListCreateView(BaseBillingInternalAPIView):
    """GET/POST /api/v1/internal/billing/plans."""

    internal_permission_by_method = {
        "GET": "internal.billing.read",
        "POST": "internal.billing.manage",
    }

    @extend_schema(
        operation_id="v1_internal_billing_plans_list",
        tags=["Billing (Internal)"],
        summary="Lister tous les plans tarifaires",
        responses={200: PricingPlanResponseSerializer(many=True)},
    )
    def get(self, request: Request) -> Response:
        """Retourne l'ensemble des plans tarifaires."""
        plans = PricingPlan.objects.all().order_by("code")
        return Response([serialize_plan(plan) for plan in plans], status=status.HTTP_200_OK)

    @extend_schema(
        operation_id="v1_internal_billing_plans_create",
        tags=["Billing (Internal)"],
        summary="Créer un plan tarifaire",
        request=InternalCreatePlanSerializer,
        responses={
            201: PricingPlanResponseSerializer,
            400: BillingErrorResponseSerializer,
            409: BillingErrorResponseSerializer,
        },
    )
    def post(self, request: Request) -> Response:
        """Crée un plan tarifaire B2B et journalise l'audit billing.plan_created."""
        data = validate_serializer_data(InternalCreatePlanSerializer, request.data)
        plan = create_pricing_plan(
            code=data["code"],
            name=data["name"],
            description=data["description"],
            currency=data["currency"],
            tax_rate_percent=data["tax_rate_percent"],
            bill_failed_requests=data["bill_failed_requests"],
            actor_user=request.user,
            request_id=extract_request_id(request),
        )
        return build_created_response(serialize_plan(plan))


class InternalBillingPlanRateListCreateView(BaseBillingInternalAPIView):
    """GET/POST /api/v1/internal/billing/plans/{plan_id}/rates."""

    internal_permission_by_method = {
        "GET": "internal.billing.read",
        "POST": "internal.billing.manage",
    }

    @extend_schema(
        operation_id="v1_internal_billing_plan_rates_list",
        tags=["Billing (Internal)"],
        summary="Lister les tarifs historisés d'un plan",
        responses={
            200: PricingPlanRateResponseSerializer(many=True),
            404: BillingErrorResponseSerializer,
        },
    )
    def get(self, request: Request, plan_id: uuid.UUID) -> Response:
        """Retourne tous les paliers tarifaires du plan."""
        plan = _get_plan_or_404(plan_id)
        rates = PricingPlanRate.objects.filter(plan=plan).order_by(
            "operation_type",
            "document_type",
            "tier_min",
            "effective_from",
        )
        return Response([serialize_rate(rate) for rate in rates], status=status.HTTP_200_OK)

    @extend_schema(
        operation_id="v1_internal_billing_plan_rates_create",
        tags=["Billing (Internal)"],
        summary="Ajouter un tarif historisé par palier à un plan",
        request=InternalAddPlanRateSerializer,
        responses={
            201: PricingPlanRateResponseSerializer,
            400: BillingErrorResponseSerializer,
            404: BillingErrorResponseSerializer,
            409: BillingErrorResponseSerializer,
        },
    )
    def post(self, request: Request, plan_id: uuid.UUID) -> Response:
        """Ajoute un palier tarifaire sans chevauchement transactionnel."""
        plan = _get_plan_or_404(plan_id)
        data = validate_serializer_data(InternalAddPlanRateSerializer, request.data)
        rate = add_plan_rate(
            plan=plan,
            operation_type=data["operation_type"],
            document_type=data["document_type"],
            unit_price=data["unit_price"],
            tier_min=data["tier_min"],
            tier_max=data["tier_max"],
            effective_from=data["effective_from"],
            effective_to=data["effective_to"],
            actor_user=request.user,
            request_id=extract_request_id(request),
        )
        return build_created_response(serialize_rate(rate))


class InternalBillingCompanyAssignmentListCreateView(BaseBillingInternalAPIView):
    """GET/POST /api/v1/internal/billing/companies/{company_id}/assignments."""

    internal_permission_by_method = {
        "GET": "internal.billing.read",
        "POST": "internal.billing.manage",
    }

    @extend_schema(
        operation_id="v1_internal_billing_company_assignments_list",
        tags=["Billing (Internal)"],
        summary="Lister l'historique des plans assignés à une entreprise",
        responses={
            200: CompanyPlanAssignmentResponseSerializer(many=True),
            404: BillingErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste les rattachements tarifaires d'une entreprise."""
        company = _get_company_or_404(company_id)
        assignments = (
            CompanyPricingAssignment.objects.select_related("plan")
            .filter(company=company)
            .order_by("-effective_from")
        )
        return Response(
            [serialize_assignment(a) for a in assignments],
            status=status.HTTP_200_OK,
        )

    @extend_schema(
        operation_id="v1_internal_billing_company_assignments_create",
        tags=["Billing (Internal)"],
        summary="Assigner un plan tarifaire à une entreprise",
        request=InternalAssignCompanyPlanSerializer,
        responses={
            201: CompanyPlanAssignmentResponseSerializer,
            400: BillingErrorResponseSerializer,
            404: BillingErrorResponseSerializer,
            409: BillingErrorResponseSerializer,
        },
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Assigne un plan actif sans chevauchement de période."""
        company = _get_company_or_404(company_id)
        data = validate_serializer_data(InternalAssignCompanyPlanSerializer, request.data)
        plan = _get_plan_or_404(data["plan_id"])
        assignment = assign_company_plan(
            company=company,
            plan=plan,
            effective_from=data["effective_from"],
            effective_to=data["effective_to"],
            notes=data["notes"],
            actor_user=request.user,
            request_id=extract_request_id(request),
        )
        return build_created_response(serialize_assignment(assignment))


class InternalBillingInvoiceListView(BaseBillingInternalAPIView):
    """GET /api/v1/internal/billing/invoices — inclut les brouillons en interne."""

    required_internal_permission = "internal.billing.read"

    @extend_schema(
        operation_id="v1_internal_billing_invoices_list",
        tags=["Billing (Internal)"],
        summary="Lister les factures (tous statuts, brouillons inclus)",
        parameters=build_invoice_list_parameters(internal=True),
        responses={
            200: InvoiceListResponseSerializer,
            400: BillingErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Liste toutes les factures avec filtres optionnels company_id, status et période UTC."""
        queryset = Invoice.objects.all().order_by("-period_start", "-created_at")
        raw_company_id = (request.query_params.get("company_id") or "").strip()
        if raw_company_id:
            try:
                parsed_company_id = uuid.UUID(raw_company_id)
            except ValueError as exc:
                raise BillingValidationError("company_id doit être un UUID valide.") from exc
            queryset = queryset.filter(company_id=parsed_company_id)
        status_param = (request.query_params.get("status") or "").strip()
        if status_param:
            if status_param not in InvoiceStatus.values:
                raise BillingValidationError(f"Statut de facture invalide : {status_param!r}.")
            queryset = queryset.filter(status=status_param)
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


class InternalBillingInvoiceDraftCreateView(BaseBillingInternalAPIView):
    """POST /api/v1/internal/billing/invoices/draft."""

    required_internal_permission = "internal.billing.manage"

    @extend_schema(
        operation_id="v1_internal_billing_invoice_draft_create",
        tags=["Billing (Internal)"],
        summary="Créer un brouillon de facture idempotent sur une période UTC",
        request=InternalCreateInvoiceDraftSerializer,
        responses={
            201: InvoiceDetailResponseSerializer,
            400: BillingErrorResponseSerializer,
            404: BillingErrorResponseSerializer,
            409: BillingErrorResponseSerializer,
        },
    )
    def post(self, request: Request) -> Response:
        """Génère un brouillon figé sur les lignes calculées en Decimal."""
        data = validate_serializer_data(InternalCreateInvoiceDraftSerializer, request.data)
        company = _get_company_or_404(data["company_id"])
        invoice = create_invoice_draft(
            company=company,
            period_start=data["period_start"],
            period_end=data["period_end"],
            actor_user=request.user,
            request_id=extract_request_id(request),
        )
        return build_created_response(serialize_invoice_detail(invoice))


class InternalBillingInvoiceDetailView(BaseBillingInternalAPIView):
    """GET /api/v1/internal/billing/invoices/{invoice_id}."""

    required_internal_permission = "internal.billing.read"

    @extend_schema(
        operation_id="v1_internal_billing_invoices_retrieve",
        tags=["Billing (Internal)"],
        summary="Consulter le détail complet d'une facture (brouillons inclus)",
        responses={
            200: InvoiceDetailResponseSerializer,
            404: BillingErrorResponseSerializer,
        },
    )
    def get(self, request: Request, invoice_id: uuid.UUID) -> Response:
        """Retourne une facture avec lignes, règlements et solde."""
        invoice = _get_invoice_or_404(invoice_id)
        return Response(serialize_invoice_detail(invoice), status=status.HTTP_200_OK)


class InternalBillingInvoiceIssueView(BaseBillingInternalAPIView):
    """POST /api/v1/internal/billing/invoices/{invoice_id}/issue."""

    required_internal_permission = "internal.billing.manage"

    @extend_schema(
        operation_id="v1_internal_billing_invoice_issue",
        tags=["Billing (Internal)"],
        summary="Émettre une facture brouillon et attribuer son numéro SIK-YYYY-NNNNNN",
        request=InternalIssueInvoiceSerializer,
        responses={
            200: InvoiceDetailResponseSerializer,
            400: BillingErrorResponseSerializer,
            404: BillingErrorResponseSerializer,
            409: BillingErrorResponseSerializer,
        },
    )
    def post(self, request: Request, invoice_id: uuid.UUID) -> Response:
        """Passe une facture draft -> issued et la fige définitivement."""
        invoice = _get_invoice_or_404(invoice_id)
        data = validate_serializer_data(InternalIssueInvoiceSerializer, request.data)
        issued = issue_invoice(
            invoice=invoice,
            due_days=data["due_days"],
            issued_at=data["issued_at"],
            actor_user=request.user,
            request_id=extract_request_id(request),
        )
        return Response(serialize_invoice_detail(issued), status=status.HTTP_200_OK)


class InternalBillingInvoiceVoidView(BaseBillingInternalAPIView):
    """POST /api/v1/internal/billing/invoices/{invoice_id}/void."""

    required_internal_permission = "internal.billing.manage"

    @extend_schema(
        operation_id="v1_internal_billing_invoice_void",
        tags=["Billing (Internal)"],
        summary="Annuler une facture sans suppression physique",
        request=InternalVoidInvoiceSerializer,
        responses={
            200: InvoiceDetailResponseSerializer,
            400: BillingErrorResponseSerializer,
            404: BillingErrorResponseSerializer,
            409: BillingErrorResponseSerializer,
        },
    )
    def post(self, request: Request, invoice_id: uuid.UUID) -> Response:
        """Passe une facture non soldée vers voided avec motif obligatoire."""
        invoice = _get_invoice_or_404(invoice_id)
        data = validate_serializer_data(InternalVoidInvoiceSerializer, request.data)
        voided = void_invoice(
            invoice=invoice,
            reason=data["reason"],
            actor_user=request.user,
            request_id=extract_request_id(request),
        )
        return Response(serialize_invoice_detail(voided), status=status.HTTP_200_OK)


class InternalBillingPaymentCreateView(BaseBillingInternalAPIView):
    """POST /api/v1/internal/billing/invoices/{invoice_id}/payments."""

    required_internal_permission = "internal.billing.manage"

    @extend_schema(
        operation_id="v1_internal_billing_payment_create",
        tags=["Billing (Internal)"],
        summary="Enregistrer un règlement manuel append-only sur une facture",
        request=InternalRecordPaymentSerializer,
        responses={
            201: InternalRecordPaymentResponseSerializer,
            400: BillingErrorResponseSerializer,
            404: BillingErrorResponseSerializer,
            409: BillingErrorResponseSerializer,
        },
    )
    def post(self, request: Request, invoice_id: uuid.UUID) -> Response:
        """Enregistre un règlement manuel et met à jour le solde de la facture."""
        invoice = _get_invoice_or_404(invoice_id)
        data = validate_serializer_data(InternalRecordPaymentSerializer, request.data)
        payment, updated_invoice = record_manual_payment(
            invoice=invoice,
            amount=data["amount"],
            currency=data["currency"],
            method=data["method"],
            reference=data["reference"],
            paid_at=data["paid_at"],
            notes=data["notes"],
            actor_user=request.user,
            request_id=extract_request_id(request),
        )
        return build_created_response(
            {
                "payment": serialize_payment(payment),
                "invoice": serialize_invoice_summary(updated_invoice),
            }
        )
