"""Vues API B2B lecture seule par clé API (scope webhooks:read, cloisonné env)."""

import uuid

from drf_spectacular.utils import OpenApiParameter, OpenApiTypes, extend_schema
from rest_framework import status
from rest_framework.request import Request
from rest_framework.response import Response

from apps.api_keys.models import APIKey
from apps.api_keys.permissions import HasAPIKeyScope, IsAPIKeyAuthenticated
from apps.api_keys.views import BaseB2BAPIView
from apps.webhooks.exceptions import WebhookError
from apps.webhooks.models import WebhookDeliveryStatus, WebhookEventType
from apps.webhooks.pagination import WebhookPagination
from apps.webhooks.serializers import (
    WebhookDeliveryDetailSerializer,
    WebhookDeliveryListResponseSerializer,
    WebhookDeliverySummarySerializer,
    WebhookEndpointListResponseSerializer,
    WebhookEndpointSerializer,
    WebhookErrorResponseSerializer,
)
from apps.webhooks.services.queries import (
    filter_company_deliveries,
    get_company_delivery,
    list_company_endpoints,
)
from apps.webhooks.views_helpers import parse_delivery_filters


class _BaseB2BWebhookView(BaseB2BAPIView):
    """Socle commun B2B webhooks : Api-Key, scope webhooks:read et traduction d'erreurs."""

    permission_classes = [IsAPIKeyAuthenticated, HasAPIKeyScope("webhooks:read")]

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit WebhookError en réponse JSON uniforme {code, detail}."""
        if isinstance(exc, WebhookError):
            return Response(exc.to_payload(), status=exc.http_status)
        return super().handle_exception(exc)

    def _get_api_key(self, request: Request) -> APIKey:
        """Retourne la clé API authentifiée (source unique de company et environment)."""
        return request.api_key  # type: ignore[attr-defined, no-any-return]


class B2BWebhookEndpointListView(_BaseB2BWebhookView):
    """GET /api/v1/webhooks — liste lecture seule des endpoints de (company, environment)."""

    @extend_schema(
        operation_id="v1_webhooks_list",
        tags=["Webhooks (B2B)"],
        summary="Lister les endpoints webhook de l'environnement de la clé API",
        parameters=[
            OpenApiParameter(name="page", type=OpenApiTypes.INT, required=False),
            OpenApiParameter(name="page_size", type=OpenApiTypes.INT, required=False),
        ],
        responses={
            200: WebhookEndpointListResponseSerializer,
            401: WebhookErrorResponseSerializer,
            403: WebhookErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Liste les endpoints non supprimés de l'entreprise dans l'environnement de la clé."""
        api_key = self._get_api_key(request)
        qs = list_company_endpoints(
            company_id=api_key.company_id,
            environment=api_key.environment,
            include_deleted=False,
        )
        paginator = WebhookPagination()
        page = paginator.paginate_queryset(qs, request, view=self)
        serializer = WebhookEndpointSerializer(page, many=True)
        return paginator.get_paginated_response(serializer.data)


class B2BWebhookDeliveryListView(_BaseB2BWebhookView):
    """GET /api/v1/webhooks/deliveries — historique lecture seule filtré sur (company, env)."""

    @extend_schema(
        operation_id="v1_webhooks_deliveries_list",
        tags=["Webhooks (B2B)"],
        summary="Lister l'historique des livraisons webhook de l'environnement de la clé API",
        parameters=[
            OpenApiParameter(name="endpoint_id", type=OpenApiTypes.UUID, required=False),
            OpenApiParameter(
                name="status",
                type=OpenApiTypes.STR,
                enum=list(WebhookDeliveryStatus.values),
                required=False,
            ),
            OpenApiParameter(
                name="event_type",
                type=OpenApiTypes.STR,
                enum=list(WebhookEventType.values),
                required=False,
            ),
            OpenApiParameter(name="verification_id", type=OpenApiTypes.UUID, required=False),
            OpenApiParameter(name="page", type=OpenApiTypes.INT, required=False),
            OpenApiParameter(name="page_size", type=OpenApiTypes.INT, required=False),
        ],
        responses={
            200: WebhookDeliveryListResponseSerializer,
            400: WebhookErrorResponseSerializer,
            401: WebhookErrorResponseSerializer,
            403: WebhookErrorResponseSerializer,
        },
    )
    def get(self, request: Request) -> Response:
        """Liste l'historique paginé strictement cloisonné au couple (company, environment)."""
        api_key = self._get_api_key(request)
        filters = parse_delivery_filters(request, allow_environment_param=False)
        qs = filter_company_deliveries(
            company_id=api_key.company_id,
            environment=api_key.environment,
            **filters,
        )
        paginator = WebhookPagination()
        page = paginator.paginate_queryset(qs, request, view=self)
        serializer = WebhookDeliverySummarySerializer(page, many=True)
        return paginator.get_paginated_response(serializer.data)


class B2BWebhookDeliveryDetailView(_BaseB2BWebhookView):
    """GET /api/v1/webhooks/deliveries/{delivery_id} — détail d'une livraison (company, env)."""

    @extend_schema(
        tags=["Webhooks (B2B)"],
        summary="Consulter le détail d'une livraison webhook (clé API)",
        responses={
            200: WebhookDeliveryDetailSerializer,
            401: WebhookErrorResponseSerializer,
            403: WebhookErrorResponseSerializer,
            404: WebhookErrorResponseSerializer,
        },
    )
    def get(self, request: Request, delivery_id: uuid.UUID) -> Response:
        """Retourne le détail d'une livraison dans le couple (company, environment) ou 404."""
        api_key = self._get_api_key(request)
        delivery = get_company_delivery(
            company_id=api_key.company_id,
            environment=api_key.environment,
            delivery_id=delivery_id,
        )
        return Response(
            WebhookDeliveryDetailSerializer(delivery).data,
            status=status.HTTP_200_OK,
        )
