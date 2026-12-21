"""Middleware de timeout absolu/inactivité de session et décorateur @skip_idle_touch (§3.2)."""

from collections.abc import Callable
from typing import Any

from django.contrib.auth import logout
from django.http import HttpRequest, HttpResponseBase, JsonResponse
from django.utils import timezone

from apps.users.services.sessions import (
    SESSION_IDLE_TIMEOUT_SECONDS,
    SESSION_IDLE_TOUCH_INTERVAL_SECONDS,
)

# Liste blanche stricte (deny-by-default) des codes HTTP autorisés à rafraîchir last_activity_at.
IDLE_TOUCH_ALLOWED_STATUS_CODES: frozenset[int] = frozenset(
    {
        # Réponses de succès métier
        200,
        201,
        202,
        204,
        # Redirections légitimes
        301,
        302,
        303,
        304,
        307,
        308,
        # Erreurs fonctionnelles hors sécurité pour un utilisateur authentifié et autorisé
        400,
        404,
        405,
        409,
        422,
    }
)

EXEMPT_PUBLIC_PATHS: frozenset[str] = frozenset(
    {
        "/api/v1/health",
        "/api/v1/auth/csrf",
        "/api/v1/auth/login",
        "/api/v1/auth/register",
        "/api/v1/auth/verify-email",
        "/api/v1/auth/password-reset/request",
        "/api/v1/auth/password-reset/confirm",
    }
)
LOGOUT_PATH = "/api/v1/auth/logout"


def skip_idle_touch[F: Callable[..., Any]](view_func: F) -> F:
    """Marque une vue ou classe DRF pour ignorer la mise à jour d'inactivité de session."""
    view_func.skip_idle_touch = True  # type: ignore[attr-defined]
    return view_func


def _is_strict_int(value: object) -> bool:
    """Retourne True uniquement pour les entiers stricts (hors bool)."""
    return isinstance(value, int) and not isinstance(value, bool)


def _is_exempt_request(request: HttpRequest) -> bool:
    """Retourne True pour les routes publiques techniques et POST logout exemptés de timeout."""
    normalized_path = request.path.rstrip("/") or "/"
    if normalized_path in EXEMPT_PUBLIC_PATHS:
        return True
    return normalized_path == LOGOUT_PATH and request.method == "POST"


def _is_api_key_request(request: HttpRequest) -> bool:
    """Retourne True lorsque la requête a été authentifiée par clé API B2B."""
    if getattr(request, "_is_api_key_auth", False):
        return True
    auth_header = request.META.get("HTTP_AUTHORIZATION", "")
    return isinstance(auth_header, str) and auth_header.startswith("Api-Key ")


def _build_session_timeout_response(code: str, detail: str) -> JsonResponse:
    """Construit une réponse JSON 401 de timeout avec Cache-Control: no-store."""
    response = JsonResponse({"code": code, "detail": detail}, status=401)
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


class SessionTimeoutMiddleware:
    """Applique plafond absolu 8h, timeout inactivité 30m et rafraîchissement filtré (§3.2)."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponseBase]) -> None:
        self.get_response = get_response

    def process_view(
        self,
        request: HttpRequest,
        view_func: Any,
        view_args: tuple[Any, ...],
        view_kwargs: dict[str, Any],
    ) -> None:
        """Capture skip_idle_touch depuis un décorateur de vue fonction ou une view_class DRF."""
        view_class = getattr(view_func, "view_class", None)
        if getattr(view_func, "skip_idle_touch", False) or getattr(
            view_class, "skip_idle_touch", False
        ):
            request._skip_idle_touch = True  # type: ignore[attr-defined]
        return None

    def _check_session_timeouts(self, request: HttpRequest) -> JsonResponse | None:
        """Valide les timeouts absolu et d'inactivité à l'entrée ; déconnecte si expiré."""
        now_ts = int(timezone.now().timestamp())
        abs_exp = request.session.get("session_absolute_expires_at")
        last_act = request.session.get("last_activity_at")

        if not _is_strict_int(abs_exp) or now_ts >= abs_exp:
            logout(request)
            return _build_session_timeout_response(
                "SESSION_EXPIRED",
                "Votre session a expiré.",
            )

        if not _is_strict_int(last_act) or (now_ts - last_act) > SESSION_IDLE_TIMEOUT_SECONDS:
            logout(request)
            return _build_session_timeout_response(
                "SESSION_IDLE_TIMEOUT",
                "Votre session a expiré pour inactivité.",
            )
        return None

    def _maybe_touch_last_activity(
        self,
        request: HttpRequest,
        response: HttpResponseBase,
    ) -> None:
        """Rafraîchit last_activity_at en sortie si les 5 conditions du §3.2 sont réunies."""
        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return
        if request.session.session_key is None:
            return
        if (
            "session_absolute_expires_at" not in request.session
            or "last_activity_at" not in request.session
        ):
            return
        if _is_api_key_request(request) or getattr(request, "_skip_idle_touch", False):
            return
        if response.status_code not in IDLE_TOUCH_ALLOWED_STATUS_CODES:
            return

        abs_exp = request.session["session_absolute_expires_at"]
        last_act = request.session["last_activity_at"]
        if not _is_strict_int(abs_exp) or not _is_strict_int(last_act):
            return

        now_ts = int(timezone.now().timestamp())
        if now_ts >= abs_exp or (now_ts - last_act) < SESSION_IDLE_TOUCH_INTERVAL_SECONDS:
            return

        remaining_seconds = abs_exp - now_ts
        request.session["last_activity_at"] = now_ts
        request.session.set_expiry(max(1, remaining_seconds))

    def __call__(self, request: HttpRequest) -> HttpResponseBase:
        if _is_api_key_request(request):
            request._skip_idle_touch = True  # type: ignore[attr-defined]
            return self.get_response(request)

        user = getattr(request, "user", None)
        if not user or not user.is_authenticated:
            return self.get_response(request)

        if _is_exempt_request(request):
            request._skip_idle_touch = True  # type: ignore[attr-defined]
            return self.get_response(request)

        expired_response = self._check_session_timeouts(request)
        if expired_response is not None:
            return expired_response

        response = self.get_response(request)
        self._maybe_touch_last_activity(request, response)
        return response
