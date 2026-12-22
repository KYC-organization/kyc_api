"""Vues Dashboard tenant pour la gestion des webhooks et de leur historique."""

import uuid
from typing import Any

from drf_spectacular.utils import OpenApiParameter, OpenApiTypes, extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.api_keys.models import APIKeyEnvironment
from apps.companies.exceptions import CompanyError
from apps.companies.models import Company
from apps.companies.permissions import (
    OPERATIONAL_COMPANY_STATUSES,
    READ_COMPANY_STATUSES,
    HasTenantPermission,
    build_tenant_post_lock_guard,
)
from apps.users.permissions import RequireMFAIfMandatory
from apps.webhooks.exceptions import WebhookError
from apps.webhooks.models import WebhookDeliveryStatus, WebhookEventType
from apps.webhooks.pagination import WebhookPagination
from apps.webhooks.serializers import (
    WebhookDeliveryDetailSerializer,
    WebhookDeliveryListResponseSerializer,
    WebhookDeliverySummarySerializer,
    WebhookEndpointCreatedSerializer,
    WebhookEndpointCreateSerializer,
    WebhookEndpointListResponseSerializer,
    WebhookEndpointSerializer,
    WebhookEndpointUpdateSerializer,
    WebhookErrorResponseSerializer,
    WebhookSecretRotatedSerializer,
)
from apps.webhooks.services.endpoints import (
    create_webhook_endpoint,
    rotate_webhook_secret,
    soft_delete_webhook_endpoint,
    update_webhook_endpoint,
)
from apps.webhooks.services.queries import (
    filter_company_deliveries,
    get_company_delivery,
    get_company_endpoint,
    list_company_endpoints,
)
from apps.webhooks.views_helpers import (
    extract_request_meta,
    parse_delivery_filters,
    parse_optional_choice,
)


class _BaseDashboardWebhookView(APIView):
    """Socle commun des vues Dashboard webhooks : session, CSRF, MFA, RBAC et no-store."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasTenantPermission]

    def finalize_response(
        self,
        request: Request,
        response: Response,
        *args: Any,
        **kwargs: Any,
    ) -> Response:
        """Applique Cache-Control: no-store à toutes les réponses Dashboard webhooks."""
        finalized = super().finalize_response(request, response, *args, **kwargs)
        finalized["Cache-Control"] = "no-store"
        finalized["Pragma"] = "no-cache"
        return finalized

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit CompanyError et WebhookError en réponses JSON {code, detail}."""
        if isinstance(exc, CompanyError):
            return Response(exc.to_payload(), status=exc.status_code)
        if isinstance(exc, WebhookError):
            return Response(exc.to_payload(), status=exc.http_status)
        return super().handle_exception(exc)

    def _get_company(self, request: Request) -> Company:
        """Retourne l'entreprise validée par HasTenantPermission."""
        return request.tenant_company  # type: ignore[attr-defined, no-any-return]


class CompanyWebhookListCreateView(_BaseDashboardWebhookView):
    """GET/POST /api/v1/companies/{company_id}/webhooks — liste ou crée un endpoint."""

    tenant_permission_by_method = {
        "GET": "webhooks.read",
        "POST": "webhooks.manage",
    }
    allowed_company_statuses_by_method = {
        "GET": READ_COMPANY_STATUSES,
        "POST": OPERATIONAL_COMPANY_STATUSES,
    }

    @extend_schema(
        operation_id="v1_companies_webhooks_list",
        tags=["Webhooks (Dashboard)"],
        summary="Lister les endpoints webhook d'une entreprise",
        parameters=[
            OpenApiParameter(
                name="environment",
                type=OpenApiTypes.STR,
                enum=list(APIKeyEnvironment.values),
                required=False,
            ),
            OpenApiParameter(name="include_deleted", type=OpenApiTypes.BOOL, required=False),
            OpenApiParameter(name="page", type=OpenApiTypes.INT, required=False),
            OpenApiParameter(name="page_size", type=OpenApiTypes.INT, required=False),
        ],
        responses={
            200: WebhookEndpointListResponseSerializer,
            400: WebhookErrorResponseSerializer,
            403: WebhookErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne la liste paginée des endpoints de l'entreprise (sans secret)."""
        company = self._get_company(request)
        environment = parse_optional_choice(
            request.query_params.get("environment"),
            allowed=list(APIKeyEnvironment.values),
            field_name="environment",
        )
        include_deleted = request.query_params.get("include_deleted", "").lower() == "true"
        qs = list_company_endpoints(
            company_id=company.id,
            environment=environment,
            include_deleted=include_deleted,
        )
        paginator = WebhookPagination()
        page = paginator.paginate_queryset(qs, request, view=self)
        serializer = WebhookEndpointSerializer(page, many=True)
        return paginator.get_paginated_response(serializer.data)

    @extend_schema(
        tags=["Webhooks (Dashboard)"],
        summary="Créer un endpoint webhook (secret retourné une seule fois)",
        request=WebhookEndpointCreateSerializer,
        responses={
            201: WebhookEndpointCreatedSerializer,
            400: WebhookErrorResponseSerializer,
            403: WebhookErrorResponseSerializer,
            409: WebhookErrorResponseSerializer,
        },
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Crée un endpoint validé anti-SSRF et retourne signing_secret une seule fois."""
        serializer = WebhookEndpointCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        guard = build_tenant_post_lock_guard(
            request,
            required_permission="webhooks.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )
        result = create_webhook_endpoint(
            company=self._get_company(request),
            actor=request.user,
            environment=data["environment"],
            url=data["url"],
            events=data["events"],
            description=data.get("description", ""),
            post_lock_guard=guard,
            request_meta=extract_request_meta(request),
        )
        payload = WebhookEndpointSerializer(result.endpoint).data
        payload["signing_secret"] = result.raw_secret
        return Response(payload, status=status.HTTP_201_CREATED)


class CompanyWebhookDetailView(_BaseDashboardWebhookView):
    """GET/PATCH/DELETE /api/v1/companies/{company_id}/webhooks/{webhook_id}."""

    tenant_permission_by_method = {
        "GET": "webhooks.read",
        "PATCH": "webhooks.manage",
        "DELETE": "webhooks.manage",
    }
    allowed_company_statuses_by_method = {
        "GET": READ_COMPANY_STATUSES,
        "PATCH": OPERATIONAL_COMPANY_STATUSES,
        "DELETE": OPERATIONAL_COMPANY_STATUSES,
    }

    @extend_schema(
        tags=["Webhooks (Dashboard)"],
        summary="Consulter un endpoint webhook",
        responses={
            200: WebhookEndpointSerializer,
            403: WebhookErrorResponseSerializer,
            404: WebhookErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID, webhook_id: uuid.UUID) -> Response:
        """Retourne les métadonnées sûres d'un endpoint appartenant à l'entreprise."""
        endpoint = get_company_endpoint(
            company_id=self._get_company(request).id,
            endpoint_id=webhook_id,
        )
        return Response(WebhookEndpointSerializer(endpoint).data, status=status.HTTP_200_OK)

    @extend_schema(
        tags=["Webhooks (Dashboard)"],
        summary="Modifier un endpoint webhook (URL revalidée anti-SSRF)",
        request=WebhookEndpointUpdateSerializer,
        responses={
            200: WebhookEndpointSerializer,
            400: WebhookErrorResponseSerializer,
            403: WebhookErrorResponseSerializer,
            404: WebhookErrorResponseSerializer,
        },
    )
    def patch(self, request: Request, company_id: uuid.UUID, webhook_id: uuid.UUID) -> Response:
        """Met à jour l'URL, la description, les événements ou l'état actif de l'endpoint."""
        serializer = WebhookEndpointUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        guard = build_tenant_post_lock_guard(
            request,
            required_permission="webhooks.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )
        endpoint = update_webhook_endpoint(
            company=self._get_company(request),
            actor=request.user,
            endpoint_id=webhook_id,
            url=data.get("url"),
            description=data.get("description"),
            events=data.get("events"),
            is_active=data.get("is_active"),
            post_lock_guard=guard,
            request_meta=extract_request_meta(request),
        )
        return Response(WebhookEndpointSerializer(endpoint).data, status=status.HTTP_200_OK)

    @extend_schema(
        tags=["Webhooks (Dashboard)"],
        summary="Supprimer logiquement un endpoint webhook (historique conservé)",
        responses={
            200: WebhookEndpointSerializer,
            403: WebhookErrorResponseSerializer,
            404: WebhookErrorResponseSerializer,
        },
    )
    def delete(self, request: Request, company_id: uuid.UUID, webhook_id: uuid.UUID) -> Response:
        """Effectue un soft-delete de l'endpoint en préservant l'historique des livraisons."""
        guard = build_tenant_post_lock_guard(
            request,
            required_permission="webhooks.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )
        endpoint = soft_delete_webhook_endpoint(
            company=self._get_company(request),
            actor=request.user,
            endpoint_id=webhook_id,
            post_lock_guard=guard,
            request_meta=extract_request_meta(request),
        )
        return Response(WebhookEndpointSerializer(endpoint).data, status=status.HTTP_200_OK)


class CompanyWebhookRotateSecretView(_BaseDashboardWebhookView):
    """POST /api/v1/companies/{company_id}/webhooks/{webhook_id}/rotate-secret."""

    required_tenant_permission = "webhooks.manage"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES

    @extend_schema(
        tags=["Webhooks (Dashboard)"],
        summary="Rotation immédiate du secret HMAC (retourné une seule fois)",
        request=None,
        responses={
            200: WebhookSecretRotatedSerializer,
            403: WebhookErrorResponseSerializer,
            404: WebhookErrorResponseSerializer,
        },
    )
    def post(self, request: Request, company_id: uuid.UUID, webhook_id: uuid.UUID) -> Response:
        """Remplace immédiatement le secret HMAC et renvoie le nouveau secret une seule fois."""
        guard = build_tenant_post_lock_guard(
            request,
            required_permission="webhooks.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )
        result = rotate_webhook_secret(
            company=self._get_company(request),
            actor=request.user,
            endpoint_id=webhook_id,
            post_lock_guard=guard,
            request_meta=extract_request_meta(request),
        )
        data = {
            "id": result.endpoint.id,
            "secret_prefix": result.endpoint.secret_prefix,
            "signing_secret": result.raw_secret,
            "rotated_at": result.rotated_at,
        }
        return Response(
            WebhookSecretRotatedSerializer(data).data,
            status=status.HTTP_200_OK,
        )


class CompanyWebhookDeliveryListView(_BaseDashboardWebhookView):
    """GET /api/v1/companies/{company_id}/webhooks/deliveries — historique paginé."""

    required_tenant_permission = "webhooks.read"
    allowed_company_statuses = READ_COMPANY_STATUSES

    @extend_schema(
        operation_id="v1_companies_webhooks_deliveries_list",
        tags=["Webhooks (Dashboard)"],
        summary="Lister l'historique des livraisons webhook d'une entreprise",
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
            OpenApiParameter(
                name="environment",
                type=OpenApiTypes.STR,
                enum=list(APIKeyEnvironment.values),
                required=False,
            ),
            OpenApiParameter(name="verification_id", type=OpenApiTypes.UUID, required=False),
            OpenApiParameter(name="page", type=OpenApiTypes.INT, required=False),
            OpenApiParameter(name="page_size", type=OpenApiTypes.INT, required=False),
        ],
        responses={
            200: WebhookDeliveryListResponseSerializer,
            400: WebhookErrorResponseSerializer,
            403: WebhookErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne l'historique paginé des livraisons (y compris d'endpoints supprimés)."""
        filters = parse_delivery_filters(request, allow_environment_param=True)
        qs = filter_company_deliveries(
            company_id=self._get_company(request).id,
            **filters,
        )
        paginator = WebhookPagination()
        page = paginator.paginate_queryset(qs, request, view=self)
        serializer = WebhookDeliverySummarySerializer(page, many=True)
        return paginator.get_paginated_response(serializer.data)


class CompanyWebhookDeliveryDetailView(_BaseDashboardWebhookView):
    """GET /api/v1/companies/{company_id}/webhooks/deliveries/{delivery_id}."""

    required_tenant_permission = "webhooks.read"
    allowed_company_statuses = READ_COMPANY_STATUSES

    @extend_schema(
        tags=["Webhooks (Dashboard)"],
        summary="Consulter le détail d'une livraison webhook",
        responses={
            200: WebhookDeliveryDetailSerializer,
            403: WebhookErrorResponseSerializer,
            404: WebhookErrorResponseSerializer,
        },
    )
    def get(self, request: Request, company_id: uuid.UUID, delivery_id: uuid.UUID) -> Response:
        """Retourne le détail sans PII ni corps de réponse client d'une livraison."""
        delivery = get_company_delivery(
            company_id=self._get_company(request).id,
            delivery_id=delivery_id,
        )
        return Response(
            WebhookDeliveryDetailSerializer(delivery).data,
            status=status.HTTP_200_OK,
        )
