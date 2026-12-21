"""Classe d'authentification DRF pour le cookie HttpOnly sikaid_preauth (§3.4.C, §3.5, §3.8)."""

from typing import Any

from django.conf import settings
from django.utils import timezone
from rest_framework import exceptions, status
from rest_framework.authentication import BaseAuthentication, CSRFCheck
from rest_framework.request import Request

from apps.users.models import User
from apps.users.services.preauth import (
    PreAuthChallengeData,
    PreAuthStorageUnavailableError,
    read_preauth_challenge,
)


class PreAuthServiceUnavailableAPIException(exceptions.APIException):
    """Erreur 503 fail-closed levée si Redis est illisible durant la pré-authentification."""

    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    default_code = "SERVICE_UNAVAILABLE"
    default_detail = "Service d'authentification temporairement indisponible."


class PreAuthRejectedAPIException(exceptions.AuthenticationFailed):
    """Exception 401 structurée signalant que sikaid_preauth doit être effacé."""

    def __init__(self, *, code: str, detail: str) -> None:
        self.error_code = code
        self.error_detail = detail
        super().__init__(detail=detail, code=code)


def _dummy_get_response(request: Any) -> None:
    """Callback sans effet transmis au wrapper middleware CSRFCheck de DRF."""
    return None


class PreAuthCookieAuthentication(BaseAuthentication):
    """Authentifie les endpoints MFA isolés via le cookie HttpOnly sikaid_preauth + CSRF."""

    def enforce_csrf(self, request: Request) -> None:
        """Applique la validation CSRF Django aux requêtes pré-auth par cookie (§3.8)."""
        check = CSRFCheck(_dummy_get_response)
        check.process_request(request._request)
        reason = check.process_view(request._request, None, (), {})
        if reason:
            raise exceptions.PermissionDenied(f"CSRF Failed: {reason}")

    def authenticate(self, request: Request) -> tuple[User, PreAuthChallengeData] | None:
        """Valide le CSRF et résout sikaid_preauth dans Redis (503 fail-closed si erreur)."""
        raw_token = request.COOKIES.get(settings.PREAUTH_COOKIE_NAME)
        if not raw_token:
            return None

        self.enforce_csrf(request)

        try:
            challenge = read_preauth_challenge(raw_token)
        except PreAuthStorageUnavailableError as exc:
            raise PreAuthServiceUnavailableAPIException() from exc

        if challenge is None:
            raise PreAuthRejectedAPIException(
                code="PREAUTH_EXPIRED",
                detail="Le challenge pré-authentification a expiré. Veuillez vous reconnecter.",
            )

        now_ts = int(timezone.now().timestamp())
        if now_ts >= challenge.expires_at:
            raise PreAuthRejectedAPIException(
                code="PREAUTH_EXPIRED",
                detail="Le challenge pré-authentification a expiré. Veuillez vous reconnecter.",
            )

        user = User.objects.filter(pk=challenge.user_id).first()
        if user is None or not user.is_active or str(user.session_nonce) != challenge.session_nonce:
            raise PreAuthRejectedAPIException(
                code="PREAUTH_INVALID",
                detail="Challenge pré-authentification invalide.",
            )

        return (user, challenge)

    def authenticate_header(self, request: Request) -> str:
        """Retourne le schéma d'auth pour que DRF réponde 401 au lieu de 403 si anonyme."""
        return "PreAuth"
