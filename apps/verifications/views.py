"""Endpoints HTTP B2B de dépôt et de consultation des vérifications (Phase 3B)."""

import ipaddress
import math
import uuid
from typing import Any

from django.core.exceptions import RequestDataTooBig, TooManyFieldsSent
from drf_spectacular.utils import OpenApiParameter, OpenApiTypes, extend_schema
from rest_framework import status
from rest_framework.exceptions import (
    APIException,
    AuthenticationFailed,
    NotAuthenticated,
    NotFound,
    ParseError,
    PermissionDenied,
    Throttled,
    UnsupportedMediaType,
)
from rest_framework.request import Request
from rest_framework.response import Response

from apps.api_keys.models import APIKey
from apps.api_keys.permissions import HasAPIKeyScope, IsAPIKeyAuthenticated
from apps.api_keys.views import BaseB2BAPIView
from apps.verifications.exceptions import (
    VerificationError,
    VerificationValidationError,
)
from apps.verifications.models import VerificationDocumentType, VerificationStatus
from apps.verifications.pagination import VerificationPagination
from apps.verifications.serializers import (
    ErrorResponseSerializer,
    VerificationCreateRequestSerializer,
    VerificationDetailSerializer,
    VerificationListResponseSerializer,
)
from apps.verifications.services.verifications import (
    filter_verifications_for_tenant,
    get_verification_for_tenant,
    record_submission_rejection_audit,
    submit_verification_with_documents,
)
from apps.verifications.throttles import (
    VerificationCreateAPIKeyThrottle,
    VerificationReadAPIKeyThrottle,
)
from apps.verifications.upload_handlers import (
    BoundedMultiPartParser,
    prepare_chunked_request_if_needed,
)

_ALLOWED_CREATE_FIELDS: frozenset[str] = frozenset(
    {
        "mode",
        "document_type",
        "country",
        "external_reference",
        "declared_data",
        "front",
        "back",
    }
)
_FILE_FIELD_NAMES: frozenset[str] = frozenset({"front", "back"})


def _extract_client_ip(request: Request) -> str | None:
    """Extrait et valide REMOTE_ADDR pour le journal d'audit."""
    raw_ip = request.META.get("REMOTE_ADDR")
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        return None
    candidate = raw_ip.strip()
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return candidate


def _extract_request_meta(request: Request) -> dict[str, Any]:
    """Construit les métadonnées sûres de la requête sans en-têtes sensibles."""
    return {
        "ip_address": _extract_client_ip(request),
        "user_agent": request.META.get("HTTP_USER_AGENT", ""),
        "request_id": request.META.get("HTTP_X_REQUEST_ID", ""),
    }


def _extract_structured_detail(
    exc: APIException,
    *,
    fallback_code: str,
    fallback_detail: str,
) -> dict[str, str]:
    """Normalise une exception DRF en dictionnaire uniforme {code, detail}."""
    detail = exc.detail
    if isinstance(detail, dict) and "code" in detail and "detail" in detail:
        return {"code": str(detail["code"]), "detail": str(detail["detail"])}
    return {"code": fallback_code, "detail": fallback_detail}


def _extract_scalar_field(request: Request, name: str, *, default: str = "") -> str:
    """Lit un champ texte scalaire multipart et rejette les valeurs multiples."""
    values = request.POST.getlist(name)
    if not values:
        return default
    if len(values) > 1:
        raise VerificationValidationError(
            "Un champ scalaire ne peut pas être fourni plusieurs fois.",
            code="INVALID_VERIFICATION_INPUT",
        )
    return values[0]


def _extract_create_payload(request: Request) -> dict[str, Any]:
    """Valide la structure multipart : champs connus uniquement, 1 front et 1 back requis."""
    submitted_keys = set(request.data.keys()) | set(request.FILES.keys())
    unknown_keys = submitted_keys - _ALLOWED_CREATE_FIELDS
    if unknown_keys:
        raise VerificationValidationError(
            "Des champs non autorisés ont été fournis dans la requête.",
            code="UNKNOWN_FIELDS",
        )

    # Rejette toute tentative de soumettre front/back en texte simple plutôt qu'en fichier.
    for file_field in _FILE_FIELD_NAMES:
        if file_field in request.POST and file_field not in request.FILES:
            raise VerificationValidationError(
                "Les champs documentaires doivent être fournis sous forme de fichiers.",
                code="INVALID_DOCUMENT_FIELD",
            )

    # Rejette toute tentative de soumettre declared_data en fichier au lieu de texte JSON.
    if "declared_data" in request.FILES:
        raise VerificationValidationError(
            "Le champ declared_data doit être transmis sous forme de texte JSON.",
            code="INVALID_DECLARED_DATA",
        )

    front_files = request.FILES.getlist("front")
    back_files = request.FILES.getlist("back")
    if len(front_files) > 1 or len(back_files) > 1:
        raise VerificationValidationError(
            "Un seul fichier est autorisé par face (un recto et un verso).",
            code="TOO_MANY_FILES",
        )
    if len(front_files) == 0 or len(back_files) == 0:
        missing_side = "front" if len(front_files) == 0 else "back"
        exc = VerificationValidationError(
            "Les documents recto (front) et verso (back) sont tous les deux obligatoires.",
            code="MISSING_DOCUMENT",
        )
        exc.failed_side = missing_side  # type: ignore[attr-defined]
        raise exc

    declared_data_raw = (
        _extract_scalar_field(request, "declared_data")
        if "declared_data" in request.POST
        else None
    )

    return {
        "mode": _extract_scalar_field(request, "mode"),
        "document_type": _extract_scalar_field(
            request,
            "document_type",
            default=VerificationDocumentType.NATIONAL_ID,
        ),
        "country": _extract_scalar_field(request, "country", default="TG"),
        "external_reference": _extract_scalar_field(request, "external_reference", default=""),
        "declared_data_raw": declared_data_raw,
        "front_file": front_files[0],
        "back_file": back_files[0],
    }


def _translate_client_drf_exception(exc: Exception) -> Response | None:
    """Traduit les erreurs DRF de parsing, permissions et pagination en JSON uniforme."""
    if isinstance(exc, PermissionDenied):
        payload = _extract_structured_detail(
            exc,
            fallback_code="PERMISSION_DENIED",
            fallback_detail="Accès refusé pour cette clé API.",
        )
        return Response(payload, status=status.HTTP_403_FORBIDDEN)
    if isinstance(exc, UnsupportedMediaType):
        return Response(
            {
                "code": "UNSUPPORTED_MEDIA_TYPE",
                "detail": "Le type de contenu doit être multipart/form-data.",
            },
            status=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
        )
    if isinstance(exc, ParseError):
        return Response(
            {
                "code": "INVALID_MULTIPART_PAYLOAD",
                "detail": "Le corps multipart de la requête est invalide.",
            },
            status=status.HTTP_400_BAD_REQUEST,
        )
    if isinstance(exc, NotFound):
        return Response(
            {"code": "INVALID_PAGE", "detail": "Page demandée introuvable."},
            status=status.HTTP_404_NOT_FOUND,
        )
    return None


class _BaseVerificationAPIView(BaseB2BAPIView):
    """Socle commun des vues B2B de vérifications (auth Api-Key et erreurs uniformes)."""

    def _build_throttled_response(self, exc: Throttled) -> Response:
        """Retourne une réponse 429 uniforme avec l'en-tête Retry-After si disponible."""
        response = Response(
            {
                "code": "RATE_LIMIT_EXCEEDED",
                "detail": "Limite de débit atteinte pour cette clé API. Réessayez plus tard.",
            },
            status=status.HTTP_429_TOO_MANY_REQUESTS,
        )
        if exc.wait is not None:
            response["Retry-After"] = str(max(1, math.ceil(exc.wait)))
        return response

    def _build_auth_error_response(self, exc: APIException) -> Response:
        """Retourne une réponse 401 uniforme avec le défi WWW-Authenticate Api-Key."""
        payload = _extract_structured_detail(
            exc,
            fallback_code="AUTHENTICATION_REQUIRED",
            fallback_detail="Authentification par clé API requise.",
        )
        response = Response(payload, status=status.HTTP_401_UNAUTHORIZED)
        auth_header = self.get_authenticate_header(self.request)
        if auth_header:
            response["WWW-Authenticate"] = auth_header
        return response

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit les erreurs métier et HTTP en réponses JSON uniformes sans données sensibles."""
        if isinstance(exc, VerificationError):
            return Response({"code": exc.code, "detail": exc.message}, status=exc.http_status)
        if isinstance(exc, (RequestDataTooBig, TooManyFieldsSent)):
            return Response(
                {
                    "code": "PAYLOAD_TOO_LARGE",
                    "detail": "La taille de la requête dépasse la limite autorisée.",
                },
                status=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            )
        if isinstance(exc, Throttled):
            return self._build_throttled_response(exc)
        if isinstance(exc, (AuthenticationFailed, NotAuthenticated)):
            return self._build_auth_error_response(exc)
        translated = _translate_client_drf_exception(exc)
        if translated is not None:
            return translated
        return super().handle_exception(exc)


class VerificationListCreateView(_BaseVerificationAPIView):
    """POST /api/v1/verifications et GET /api/v1/verifications cloisonnés par clé API."""

    permission_classes = [IsAPIKeyAuthenticated, HasAPIKeyScope]
    api_key_scope_by_method = {
        "POST": "verifications:create",
        "GET": "verifications:read",
    }
    parser_classes = [BoundedMultiPartParser]

    def get_throttles(self) -> list[Any]:
        """Sélectionne la limite de débit par clé API selon la méthode HTTP."""
        method = (self.request.method or "GET").upper()
        if method == "POST":
            return [VerificationCreateAPIKeyThrottle()]
        return [VerificationReadAPIKeyThrottle()]

    @extend_schema(
        operation_id="v1_verifications_create",
        summary="Soumettre une demande de vérification documentaire",
        description=(
            "Crée un dossier de vérification au statut `pending` dans le périmètre "
            "`(company, environment)` de la clé API authentifiée, stocke obligatoirement "
            "les deux faces (`front` et `back`) dans le stockage privé après validation complète, "
            "puis met en file le traitement asynchrone Celery après validation de la transaction. "
            "En `mode=verification`, le champ `declared_data` (JSON) est obligatoire dès le POST "
            "avec les 4 champs requis (`last_name`, `first_names`, `date_of_birth`, "
            "`document_number`), chiffré au repos par clé Fernet versionnée et effacé dès l'état "
            "final. `document_number` est comparé strictement au numéro imprimé au recto "
            "(`front_document_number`), tandis que `mrz_document_number` sert uniquement aux "
            "contrôles internes de cohérence MRZ. En `mode=extraction`, `declared_data` est "
            "refusé (`400 DECLARED_DATA_NOT_ALLOWED`). Aucun champ biométrique (`selfie`, "
            "`face`, `photo`) n'est accepté."
        ),
        request={"multipart/form-data": VerificationCreateRequestSerializer},
        responses={
            201: VerificationDetailSerializer,
            400: ErrorResponseSerializer,
            401: ErrorResponseSerializer,
            403: ErrorResponseSerializer,
            413: ErrorResponseSerializer,
            415: ErrorResponseSerializer,
            429: ErrorResponseSerializer,
        },
        tags=["Verifications"],
    )
    def post(self, request: Request) -> Response:
        """Valide la requête multipart, stocke front+back et crée la vérification en pending."""
        api_key: APIKey = request.api_key  # type: ignore[attr-defined]
        request_meta = _extract_request_meta(request)
        try:
            prepare_chunked_request_if_needed(request)
            payload = _extract_create_payload(request)
        except VerificationValidationError as exc:
            record_submission_rejection_audit(
                company=api_key.company,
                environment=api_key.environment,
                api_key_id=api_key.id,
                document_side=getattr(exc, "failed_side", "metadata"),
                reason_code=exc.code,
                request_meta=request_meta,
            )
            raise
        verification = submit_verification_with_documents(
            company=api_key.company,
            environment=api_key.environment,
            api_key_id=api_key.id,
            mode=payload["mode"],
            front_file=payload["front_file"],
            back_file=payload["back_file"],
            document_type=payload["document_type"],
            country=payload["country"],
            external_reference=payload["external_reference"],
            declared_data_raw=payload["declared_data_raw"],
            request_meta=request_meta,
        )
        serializer = VerificationDetailSerializer(verification)
        return Response(serializer.data, status=status.HTTP_201_CREATED)

    @extend_schema(
        operation_id="v1_verifications_list",
        summary="Lister les vérifications du tenant et de l'environnement de la clé API",
        parameters=[
            OpenApiParameter(
                name="status",
                type=OpenApiTypes.STR,
                enum=list(VerificationStatus.values),
                required=False,
                description="Filtre optionnel par statut technique.",
            ),
            OpenApiParameter(
                name="external_reference",
                type=OpenApiTypes.STR,
                required=False,
                description="Filtre exact par référence externe (128 caractères imprimables max).",
            ),
            OpenApiParameter(
                name="page",
                type=OpenApiTypes.INT,
                required=False,
                description="Numéro de page (base 1).",
            ),
            OpenApiParameter(
                name="page_size",
                type=OpenApiTypes.INT,
                required=False,
                description="Nombre d'éléments par page (défaut 20, max 100).",
            ),
        ],
        responses={
            200: VerificationListResponseSerializer,
            400: ErrorResponseSerializer,
            401: ErrorResponseSerializer,
            403: ErrorResponseSerializer,
            429: ErrorResponseSerializer,
        },
        tags=["Verifications"],
    )
    def get(self, request: Request) -> Response:
        """Retourne la liste paginée des vérifications du (company, environment) courant."""
        api_key: APIKey = request.api_key  # type: ignore[attr-defined]
        queryset = filter_verifications_for_tenant(
            company=api_key.company,
            environment=api_key.environment,
            status_filter=request.query_params.get("status"),
            external_reference=request.query_params.get("external_reference"),
        )
        paginator = VerificationPagination()
        page = paginator.paginate_queryset(queryset, request, view=self)
        serializer = VerificationDetailSerializer(page, many=True)
        return paginator.get_paginated_response(serializer.data)


class VerificationDetailView(_BaseVerificationAPIView):
    """GET /api/v1/verifications/{id} cloisonné strictement par (company, environment)."""

    permission_classes = [IsAPIKeyAuthenticated, HasAPIKeyScope]
    required_api_key_scope = "verifications:read"
    throttle_classes = [VerificationReadAPIKeyThrottle]

    @extend_schema(
        operation_id="v1_verifications_retrieve",
        summary="Consulter le détail d'une vérification",
        description=(
            "Retourne les métadonnées sûres et les verdicts non sensibles (`comparison_result`, "
            "`field_verdicts`, `is_simulated`) d'une vérification appartenant au périmètre "
            "`(company, environment)` de la clé API. Aucune valeur extraite ni donnée déclarée "
            "n'est exposée. Un verdict `match` indique une concordance textuelle uniquement, "
            "jamais l'authenticité du document ni l'identité du porteur. Tout identifiant "
            "inexistant ou hors périmètre retourne un 404 uniforme."
        ),
        responses={
            200: VerificationDetailSerializer,
            401: ErrorResponseSerializer,
            403: ErrorResponseSerializer,
            404: ErrorResponseSerializer,
            429: ErrorResponseSerializer,
        },
        tags=["Verifications"],
    )
    def get(self, request: Request, verification_id: uuid.UUID) -> Response:
        """Retourne le détail d'une vérification sans jamais exposer les chemins privés."""
        api_key: APIKey = request.api_key  # type: ignore[attr-defined]
        verification = get_verification_for_tenant(
            company=api_key.company,
            environment=api_key.environment,
            verification_id=verification_id,
        )
        serializer = VerificationDetailSerializer(verification)
        return Response(serializer.data, status=status.HTTP_200_OK)
