"""Vues Dashboard tenant (lecture seule) pour la consommation UsageRecord."""

import uuid
from typing import Any

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.companies.exceptions import CompanyError
from apps.companies.models import Company
from apps.companies.permissions import READ_COMPANY_STATUSES, HasTenantPermission
from apps.usage.exceptions import UsageError
from apps.usage.serializers import (
    UsageErrorResponseSerializer,
    UsageRecordListResponseSerializer,
    UsageSummaryResponseSerializer,
)
from apps.usage.services.aggregations import build_usage_summary
from apps.usage.services.queries import (
    list_usage_records,
    parse_usage_filters,
    parse_usage_summary_filters,
)
from apps.usage.views_helpers import (
    apply_no_store_headers,
    build_usage_records_parameters,
    build_usage_summary_parameters,
    extract_query_mapping,
    paginate_usage_records,
)
from apps.users.permissions import RequireMFAIfMandatory


class _BaseDashboardUsageView(APIView):
    """Socle commun Dashboard consommation : session, MFA, RBAC usage.read et no-store."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasTenantPermission]
    required_tenant_permission = "usage.read"
    allowed_company_statuses = READ_COMPANY_STATUSES

    def finalize_response(
        self,
        request: Request,
        response: Response,
        *args: Any,
        **kwargs: Any,
    ) -> Response:
        """Applique Cache-Control: no-store sur toutes les réponses Dashboard consommation."""
        return apply_no_store_headers(
            super().finalize_response(request, response, *args, **kwargs)
        )

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit CompanyError et UsageError en réponses JSON {code, detail}."""
        if isinstance(exc, CompanyError):
            return Response(exc.to_payload(), status=exc.status_code)
        if isinstance(exc, UsageError):
            return Response(exc.to_payload(), status=exc.http_status)
        return super().handle_exception(exc)

    def _get_company(self, request: Request) -> Company:
        """Retourne l'entreprise validée par HasTenantPermission."""
        return request.tenant_company  # type: ignore[attr-defined, no-any-return]


class CompanyUsageSummaryView(_BaseDashboardUsageView):
    """GET /api/v1/companies/{company_id}/usage/summary — agrégats UTC sans PII."""

    @extend_schema(
        operation_id="v1_companies_usage_summary_retrieve",
        tags=["Usage (Dashboard)"],
        summary="Consulter le résumé agrégé de consommation en UTC",
        parameters=build_usage_summary_parameters(include_environment=True),
        responses={
            200: UsageSummaryResponseSerializer,
            400: UsageErrorResponseSerializer,
            403: UsageErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne totaux, ventilations et série temporelle UTC pour l'entreprise."""
        company = self._get_company(request)
        filters = parse_usage_summary_filters(extract_query_mapping(request))
        summary = build_usage_summary(company_id=company.id, filters=filters)
        return Response(summary, status=status.HTTP_200_OK)


class CompanyUsageRecordListView(_BaseDashboardUsageView):
    """GET /api/v1/companies/{company_id}/usage/records — liste paginée sans PII."""

    @extend_schema(
        operation_id="v1_companies_usage_records_list",
        tags=["Usage (Dashboard)"],
        summary="Lister les enregistrements immuables de consommation de l'entreprise",
        parameters=build_usage_records_parameters(include_environment=True),
        responses={
            200: UsageRecordListResponseSerializer,
            400: UsageErrorResponseSerializer,
            403: UsageErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste et pagine les UsageRecord de l'entreprise avec filtres UTC validés."""
        company = self._get_company(request)
        filters = parse_usage_filters(extract_query_mapping(request))
        queryset = list_usage_records(company_id=company.id, filters=filters)
        return paginate_usage_records(self, request, queryset)
