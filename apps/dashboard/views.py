"""Vues API lecture seule du Dashboard client (session + MFA + RBAC strict)."""

import uuid

from django.http import HttpResponse
from drf_spectacular.utils import OpenApiResponse, OpenApiTypes, extend_schema
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response

from apps.dashboard.openapi import (
    build_activity_list_parameters,
    build_export_usage_parameters,
    build_export_verifications_parameters,
    build_summary_parameters,
    build_verifications_list_parameters,
)
from apps.dashboard.serializers import (
    DashboardActivityItemSerializer,
    DashboardActivityListResponseSerializer,
    DashboardErrorResponseSerializer,
    DashboardSummaryResponseSerializer,
    DashboardVerificationDetailSerializer,
    DashboardVerificationListResponseSerializer,
)
from apps.dashboard.services.activity import (
    list_dashboard_activity,
    parse_dashboard_activity_filters,
)
from apps.dashboard.services.exports import (
    DashboardExportResult,
    export_usage_report,
    export_verifications_report,
)
from apps.dashboard.services.summary import build_dashboard_summary
from apps.dashboard.services.verifications import (
    get_dashboard_verification,
    list_dashboard_verifications,
    parse_dashboard_verification_filters,
)
from apps.dashboard.views_helpers import (
    BaseDashboardAPIView,
    extract_audit_request_meta,
    extract_query_mapping,
    paginate_dashboard_queryset,
)


def _build_export_http_response(result: DashboardExportResult) -> HttpResponse:
    """Construit la réponse HTTP de téléchargement avec Content-Disposition sûr."""
    response = HttpResponse(result.payload, content_type=result.content_type)
    response["Content-Disposition"] = f'attachment; filename="{result.filename}"'
    return response


class CompanyDashboardSummaryView(BaseDashboardAPIView):
    """GET /api/v1/companies/{company_id}/dashboard/summary — synthèse UTC sans PII."""

    required_tenant_permission = "dashboard.read"

    @extend_schema(
        operation_id="v1_companies_dashboard_summary_retrieve",
        tags=["Dashboard"],
        summary="Consulter la vue d'ensemble opérationnelle du Dashboard client",
        parameters=build_summary_parameters(),
        responses={
            200: DashboardSummaryResponseSerializer,
            400: DashboardErrorResponseSerializer,
            403: DashboardErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne les KPI, tendances UTC, consommation et compteurs de ressources."""
        company = self.get_tenant_company(request)
        summary = build_dashboard_summary(
            company=company,
            query=extract_query_mapping(request),
        )
        return Response(summary, status=status.HTTP_200_OK)


class CompanyDashboardVerificationListView(BaseDashboardAPIView):
    """GET /api/v1/companies/{company_id}/dashboard/verifications — historique filtrable."""

    required_tenant_permission = "verifications.read"

    @extend_schema(
        operation_id="v1_companies_dashboard_verifications_list",
        tags=["Dashboard"],
        summary="Lister l'historique filtrable des vérifications de l'entreprise",
        parameters=build_verifications_list_parameters(),
        responses={
            200: DashboardVerificationListResponseSerializer,
            400: DashboardErrorResponseSerializer,
            403: DashboardErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste et pagine les dossiers de l'entreprise sans aucune PII ni image."""
        company = self.get_tenant_company(request)
        filters = parse_dashboard_verification_filters(extract_query_mapping(request))
        queryset = list_dashboard_verifications(company=company, filters=filters)
        return paginate_dashboard_queryset(
            self,
            request,
            queryset,
            DashboardVerificationDetailSerializer,
        )


class CompanyDashboardVerificationDetailView(BaseDashboardAPIView):
    """GET /api/v1/companies/{company_id}/dashboard/verifications/{verification_id}."""

    required_tenant_permission = "verifications.read"

    @extend_schema(
        operation_id="v1_companies_dashboard_verifications_retrieve",
        tags=["Dashboard"],
        summary="Consulter le détail non sensible d'un dossier de vérification",
        responses={
            200: DashboardVerificationDetailSerializer,
            403: DashboardErrorResponseSerializer,
            404: DashboardErrorResponseSerializer,
        },
    )
    def get(
        self,
        request: Request,
        company_id: uuid.UUID,
        verification_id: uuid.UUID,
    ) -> Response:
        """Retourne un dossier appartenant strictement au tenant ou 404 sinon."""
        company = self.get_tenant_company(request)
        verification = get_dashboard_verification(
            company=company,
            verification_id=verification_id,
        )
        serializer = DashboardVerificationDetailSerializer(verification)
        return Response(serializer.data, status=status.HTTP_200_OK)


class CompanyDashboardActivityListView(BaseDashboardAPIView):
    """GET /api/v1/companies/{company_id}/dashboard/activity — activité récente tenant."""

    required_tenant_permission = "audit_logs.read"

    @extend_schema(
        operation_id="v1_companies_dashboard_activity_list",
        tags=["Dashboard"],
        summary="Consulter l'activité récente de l'entreprise (hors actions internes)",
        parameters=build_activity_list_parameters(),
        responses={
            200: DashboardActivityListResponseSerializer,
            400: DashboardErrorResponseSerializer,
            403: DashboardErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste les événements AuditLog tenant autorisés sans IP ni user_agent."""
        company = self.get_tenant_company(request)
        filters = parse_dashboard_activity_filters(extract_query_mapping(request))
        queryset = list_dashboard_activity(company=company, filters=filters)
        return paginate_dashboard_queryset(
            self,
            request,
            queryset,
            DashboardActivityItemSerializer,
        )


class CompanyDashboardExportVerificationsView(BaseDashboardAPIView):
    """GET /api/v1/companies/{company_id}/dashboard/exports/verifications."""

    required_tenant_permission = "reports.export"

    @extend_schema(
        operation_id="v1_companies_dashboard_exports_verifications_retrieve",
        tags=["Dashboard"],
        summary="Exporter les vérifications filtrées en CSV ou JSON (max 5 000 lignes)",
        parameters=build_export_verifications_parameters(),
        responses={
            (200, "text/csv"): OpenApiResponse(
                response=OpenApiTypes.BINARY,
                description="Export CSV UTF-8 protégé contre la CSV injection.",
            ),
            (200, "application/json"): OpenApiResponse(
                response=OpenApiTypes.OBJECT,
                description="Export JSON structuré UTC sans PII ni prix.",
            ),
            400: DashboardErrorResponseSerializer,
            403: DashboardErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> HttpResponse:
        """Exporte les vérifications (Owner/Admin uniquement) et journalise l'export."""
        company = self.get_tenant_company(request)
        audit_meta = extract_audit_request_meta(request)
        result = export_verifications_report(
            company=company,
            actor_user=request.user,  # type: ignore[arg-type]
            query=extract_query_mapping(request),
            request_id=audit_meta["request_id"],
        )
        return _build_export_http_response(result)


class CompanyDashboardExportUsageView(BaseDashboardAPIView):
    """GET /api/v1/companies/{company_id}/dashboard/exports/usage."""

    required_tenant_permission = "reports.export"

    @extend_schema(
        operation_id="v1_companies_dashboard_exports_usage_retrieve",
        tags=["Dashboard"],
        summary="Exporter la consommation UsageRecord en CSV ou JSON (max 5 000 lignes)",
        parameters=build_export_usage_parameters(),
        responses={
            (200, "text/csv"): OpenApiResponse(
                response=OpenApiTypes.BINARY,
                description="Export CSV UTF-8 protégé contre la CSV injection.",
            ),
            (200, "application/json"): OpenApiResponse(
                response=OpenApiTypes.OBJECT,
                description="Export JSON structuré UTC sans PII ni prix.",
            ),
            400: DashboardErrorResponseSerializer,
            403: DashboardErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> HttpResponse:
        """Exporte les UsageRecord (Owner/Admin uniquement) et journalise l'export."""
        company = self.get_tenant_company(request)
        audit_meta = extract_audit_request_meta(request)
        result = export_usage_report(
            company=company,
            actor_user=request.user,  # type: ignore[arg-type]
            query=extract_query_mapping(request),
            request_id=audit_meta["request_id"],
        )
        return _build_export_http_response(result)
