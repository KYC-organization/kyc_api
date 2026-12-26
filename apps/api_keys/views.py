"""Endpoints HTTP tenant de clés API B2B avec garde post-verrou RBAC/MFA/session."""

import uuid
from typing import Any

from drf_spectacular.utils import OpenApiResponse, extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.api_keys.authentication import ApiKeyAuthentication
from apps.api_keys.exceptions import APIKeyNotFoundError, APIKeyServiceError
from apps.api_keys.models import APIKey
from apps.api_keys.permissions import HasAPIKeyScope, IsAPIKeyAuthenticated
from apps.api_keys.serializers import (
    APIKeyCreatedResponseSerializer,
    APIKeyCreateSerializer,
    APIKeyErrorResponseSerializer,
    APIKeyMeSerializer,
    APIKeyRotateSerializer,
    APIKeySummarySerializer,
)
from apps.api_keys.services.lifecycle import (
    AuditRequestContext,
    create_api_key,
    revoke_api_key,
    rotate_api_key,
)
from apps.companies.exceptions import CompanyError
from apps.companies.models import Company
from apps.companies.permissions import (
    OPERATIONAL_COMPANY_STATUSES,
    READ_COMPANY_STATUSES,
    HasTenantPermission,
    build_tenant_post_lock_guard,
)
from apps.users.permissions import RequireMFAIfMandatory


def _apply_no_store_headers(response: Response) -> Response:
    """Ajoute des en-têtes no-store stricts aux réponses de gestion des clés API."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


def _build_audit_context(request: Request) -> AuditRequestContext:
    """Construit un AuditRequestContext depuis les en-têtes HTTP sûrs de la requête."""
    return AuditRequestContext(
        ip_address=request.META.get("REMOTE_ADDR"),
        user_agent=request.META.get("HTTP_USER_AGENT", ""),
        request_id=request.META.get("HTTP_X_REQUEST_ID", ""),
    )


def _serialize_api_key(api_key: APIKey, *, raw_key: str | None = None) -> dict[str, Any]:
    """Sérialise les métadonnées sûres d'une APIKey (et raw_key unique si fourni)."""
    scopes = sorted(
        assignment.scope.code
        for assignment in api_key.scope_assignments.select_related("scope").all()
    )
    payload: dict[str, Any] = {
        "id": str(api_key.id),
        "company_id": str(api_key.company_id),
        "name": api_key.name,
        "environment": api_key.environment,
        "prefix": api_key.prefix,
        "status": api_key.status,
        "default_ttl_days": api_key.default_ttl_days,
        "expires_at": api_key.expires_at,
        "revoked_at": api_key.revoked_at,
        "rotated_from_id": str(api_key.rotated_from_id) if api_key.rotated_from_id else None,
        "scopes": scopes,
        "created_at": api_key.created_at,
    }
    if raw_key is not None:
        payload["raw_key"] = raw_key
    return payload


class _BaseTenantAPIKeyView(APIView):
    """Authentification, permissions RBAC/MFA tenant et gestion d'erreurs des vues clés API."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasTenantPermission]

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit CompanyError et APIKeyServiceError en réponses JSON structurées no-store."""
        if isinstance(exc, CompanyError):
            return _apply_no_store_headers(Response(exc.to_payload(), status=exc.status_code))
        if isinstance(exc, APIKeyServiceError):
            return _apply_no_store_headers(
                Response({"code": exc.code, "detail": exc.message}, status=exc.status_code)
            )
        return super().handle_exception(exc)

    def _get_company(self, request: Request) -> Company:
        """Retourne la Company résolue et autorisée par HasTenantPermission."""
        return request.tenant_company  # type: ignore[attr-defined, no-any-return]


class CompanyAPIKeyListCreateView(_BaseTenantAPIKeyView):
    """Liste les clés API (api_keys.read) ou crée une nouvelle clé (api_keys.manage)."""

    tenant_permission_by_method = {
        "GET": "api_keys.read",
        "POST": "api_keys.manage",
    }
    allowed_company_statuses_by_method = {
        "GET": READ_COMPANY_STATUSES,
        "POST": OPERATIONAL_COMPANY_STATUSES,
    }

    @extend_schema(responses={200: APIKeySummarySerializer(many=True)})
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne les métadonnées sûres de toutes les clés API de l'entreprise."""
        company = self._get_company(request)
        keys = (
            APIKey.objects.filter(company=company)
            .prefetch_related("scope_assignments__scope")
            .order_by("-created_at")
        )
        return _apply_no_store_headers(
            Response([_serialize_api_key(key) for key in keys], status=status.HTTP_200_OK)
        )

    @extend_schema(
        request=APIKeyCreateSerializer,
        responses={
            201: APIKeyCreatedResponseSerializer,
            400: APIKeyErrorResponseSerializer,
            403: APIKeyErrorResponseSerializer,
            409: OpenApiResponse(
                response=APIKeyErrorResponseSerializer,
                description=(
                    "Plafond de clés API actives principales atteint pour l'environnement "
                    "(`API_KEY_LIMIT_EXCEEDED`)."
                ),
            ),
        },
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Crée une nouvelle clé API sous un garde post-verrou RBAC/MFA/session réel."""
        serializer = APIKeyCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        guard = build_tenant_post_lock_guard(
            request,
            required_permission="api_keys.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )
        result = create_api_key(
            company=self._get_company(request),
            actor=request.user,
            name=data["name"],
            environment=data["environment"],
            scope_codes=data["scopes"],
            ttl_days=data["ttl_days"],
            expires_at=data["expires_at"],
            post_lock_guard=guard,
            audit_context=_build_audit_context(request),
        )
        return _apply_no_store_headers(
            Response(
                _serialize_api_key(result.api_key, raw_key=result.raw_key),
                status=status.HTTP_201_CREATED,
            )
        )


class CompanyAPIKeyRotateView(_BaseTenantAPIKeyView):
    """Effectue la rotation d'une clé API active sous un garde post-verrou RBAC/MFA/session."""

    required_tenant_permission = "api_keys.manage"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES

    @extend_schema(
        request=APIKeyRotateSerializer,
        responses={
            201: APIKeyCreatedResponseSerializer,
            400: APIKeyErrorResponseSerializer,
            403: APIKeyErrorResponseSerializer,
            404: APIKeyErrorResponseSerializer,
            409: OpenApiResponse(
                response=APIKeyErrorResponseSerializer,
                description=(
                    "Clé déjà inactive (`API_KEY_ALREADY_INACTIVE`), déjà remplacée "
                    "en période de grâce (`API_KEY_ALREADY_ROTATED`), ou plafond de clés "
                    "actives en période de grâce atteint (`API_KEY_GRACE_LIMIT_EXCEEDED`)."
                ),
            ),
        },
    )
    def post(self, request: Request, company_id: uuid.UUID, api_key_id: uuid.UUID) -> Response:
        """Effectue la rotation de la clé API active et retourne le nouveau raw_key une fois."""
        serializer = APIKeyRotateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data

        company = self._get_company(request)
        target_key = APIKey.objects.filter(pk=api_key_id, company=company).first()
        if target_key is None:
            raise APIKeyNotFoundError("API key not found in this company.")

        guard = build_tenant_post_lock_guard(
            request,
            required_permission="api_keys.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
        )
        result = rotate_api_key(
            company=company,
            actor=request.user,
            api_key=target_key,
            grace_period_hours=data["grace_period_hours"],
            new_ttl_days=data["new_ttl_days"],
            new_expires_at=data["new_expires_at"],
            post_lock_guard=guard,
            audit_context=_build_audit_context(request),
        )
        return _apply_no_store_headers(
            Response(
                _serialize_api_key(result.new_key, raw_key=result.raw_key),
                status=status.HTTP_201_CREATED,
            )
        )


class CompanyAPIKeyRevokeView(_BaseTenantAPIKeyView):
    """Révoque une clé API active (révocation d'urgence par Owner autorisée en suspended)."""

    required_tenant_permission = "api_keys.manage"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES
    allow_suspended_owner_only = True

    @extend_schema(request=None, responses={200: APIKeySummarySerializer})
    def post(self, request: Request, company_id: uuid.UUID, api_key_id: uuid.UUID) -> Response:
        """Révoque la clé API active spécifiée sous un garde post-verrou réel."""
        company = self._get_company(request)
        target_key = APIKey.objects.filter(pk=api_key_id, company=company).first()
        if target_key is None:
            raise APIKeyNotFoundError("API key not found in this company.")

        guard = build_tenant_post_lock_guard(
            request,
            required_permission="api_keys.manage",
            allowed_statuses=OPERATIONAL_COMPANY_STATUSES,
            allow_suspended_owner_only=True,
        )
        revoked = revoke_api_key(
            company=company,
            actor=request.user,
            api_key=target_key,
            post_lock_guard=guard,
            audit_context=_build_audit_context(request),
        )
        return _apply_no_store_headers(
            Response(_serialize_api_key(revoked), status=status.HTTP_200_OK)
        )


class BaseB2BAPIView(APIView):
    """Vue de base pour la surface API B2B machine-à-machine par clé API (§4, §8).

    Modèle réutilisable pour les endpoints B2B de la phase 3 :
    - ApiKeyAuthentication uniquement (zéro session, cookie, CSRF ni MFA).
    - request.api_key et request.api_key.environment dérivés côté serveur.
    - Cache-Control: no-store sur toutes les réponses.
    """

    authentication_classes = [ApiKeyAuthentication]
    permission_classes = [IsAPIKeyAuthenticated]

    def finalize_response(
        self,
        request: Request,
        response: Response,
        *args: Any,
        **kwargs: Any,
    ) -> Response:
        """Applique des en-têtes no-store stricts à chaque réponse API B2B (y compris 401/403)."""
        finalized = super().finalize_response(request, response, *args, **kwargs)
        finalized["Cache-Control"] = "no-store"
        finalized["Pragma"] = "no-cache"
        return finalized


class APIKeyMeView(BaseB2BAPIView):
    """GET /api/v1/api-keys/me — inspecte la clé API B2B authentifiée (scope api_key:whoami)."""

    permission_classes = [IsAPIKeyAuthenticated, HasAPIKeyScope("api_key:whoami")]

    @extend_schema(responses={200: APIKeyMeSerializer})
    def get(self, request: Request) -> Response:
        """Retourne les métadonnées sûres et scopes actifs (jamais raw_key ni key_hash)."""
        api_key: APIKey = request.api_key  # type: ignore[attr-defined]
        active_scopes = sorted(
            api_key.scope_assignments.filter(scope__is_active=True).values_list(
                "scope__code",
                flat=True,
            )
        )
        return Response(
            {
                "id": str(api_key.id),
                "prefix": api_key.prefix,
                "environment": api_key.environment,
                "company_id": str(api_key.company_id),
                "scopes": active_scopes,
                "expires_at": api_key.expires_at,
            },
            status=status.HTTP_200_OK,
        )

