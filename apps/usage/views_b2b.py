"""Vues API B2B lecture seule par clé API (scope usage:read, cloisonné env)."""

from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response

from apps.api_keys.models import APIKey
from apps.api_keys.permissions import HasAPIKeyScope, IsAPIKeyAuthenticated
from apps.api_keys.views import BaseB2BAPIView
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
    build_usage_records_parameters,
    build_usage_summary_parameters,
    extract_query_mapping,
    paginate_usage_records,
)


class _BaseB2BUsageView(BaseB2BAPIView):
    """Socle commun B2B consommation : Api-Key, scope usage:read et traduction d'erreurs."""

    permission_classes = [IsAPIKeyAuthenticated, HasAPIKeyScope("usage:read")]

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit UsageError en réponse JSON uniforme {code, detail}."""
        if isinstance(exc, UsageError):
            return Response(exc.to_payload(), status=exc.http_status)
        return super().handle_exception(exc)

    def _get_api_key(self, request: Request) -> APIKey:
        """Retourne la clé API authentifiée (source unique de company et environment)."""
        return request.api_key  # type: ignore[attr-defined, no-any-return]


class B2BUsageSummaryView(_BaseB2BUsageView):
    """GET /api/v1/usage/summary — résumé agrégé UTC pour (company, environment)."""

    @extend_schema(
        operation_id="v1_usage_summary_retrieve",
        tags=["Usage (B2B)"],
        summary="Consulter le résumé agrégé de consommation de l'environnement de la clé API",
        parameters=build_usage_summary_parameters(include_environment=False),
        responses={
            200: UsageSummaryResponseSerializer,
            400: UsageErrorResponseSerializer,
            401: UsageErrorResponseSerializer,
            403: UsageErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Retourne le résumé UTC cloisonné sur (company_id, environment) de la clé API."""
        api_key = self._get_api_key(request)
        filters = parse_usage_summary_filters(
            extract_query_mapping(request),
            fixed_environment=api_key.environment,
        )
        summary = build_usage_summary(company_id=api_key.company_id, filters=filters)
        return Response(summary, status=status.HTTP_200_OK)


class B2BUsageRecordListView(_BaseB2BUsageView):
    """GET /api/v1/usage/records — historique paginé UTC pour (company, environment)."""

    @extend_schema(
        operation_id="v1_usage_records_list",
        tags=["Usage (B2B)"],
        summary="Lister les enregistrements de consommation de l'environnement de la clé API",
        parameters=build_usage_records_parameters(include_environment=False),
        responses={
            200: UsageRecordListResponseSerializer,
            400: UsageErrorResponseSerializer,
            401: UsageErrorResponseSerializer,
            403: UsageErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Liste et pagine les UsageRecord de (company_id, environment) de la clé API."""
        api_key = self._get_api_key(request)
        filters = parse_usage_filters(
            extract_query_mapping(request),
            fixed_environment=api_key.environment,
        )
        queryset = list_usage_records(company_id=api_key.company_id, filters=filters)
        return paginate_usage_records(self, request, queryset)
