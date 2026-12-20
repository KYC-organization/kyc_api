"""DRF authentication class for scoped HttpOnly sikaid_preauth cookies (§3.4.C, §3.5, §3.8)."""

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
    """Fail-closed 503 raised when Redis cannot be read during pre-auth authentication."""

    status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    default_code = "SERVICE_UNAVAILABLE"
    default_detail = "Service d'authentification temporairement indisponible."


class PreAuthRejectedAPIException(exceptions.AuthenticationFailed):
    """Structured 401 exception signaling that sikaid_preauth must be cleared."""

    def __init__(self, *, code: str, detail: str) -> None:
        self.error_code = code
        self.error_detail = detail
        super().__init__(detail=detail, code=code)


def _dummy_get_response(request: Any) -> None:
    """No-op callback passed to DRF's CSRFCheck middleware wrapper."""
    return None


class PreAuthCookieAuthentication(BaseAuthentication):
    """Authenticate isolated MFA endpoints using the HttpOnly sikaid_preauth cookie + CSRF."""

    def enforce_csrf(self, request: Request) -> None:
        """Enforce Django CSRF validation on cookie-authenticated pre-auth requests (§3.8)."""
        check = CSRFCheck(_dummy_get_response)
        check.process_request(request._request)
        reason = check.process_view(request._request, None, (), {})
        if reason:
            raise exceptions.PermissionDenied(f"CSRF Failed: {reason}")

    def authenticate(self, request: Request) -> tuple[User, PreAuthChallengeData] | None:
        """Validate CSRF and resolve sikaid_preauth against Redis (fail-closed 503 on error)."""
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
        """Return authentication scheme so DRF responds 401 instead of 403 when unauthenticated."""
        return "PreAuth"
