"""CSRF, Login (§6), and authenticated Logout endpoints."""

from django.conf import settings
from django.contrib.auth import logout
from django.middleware.csrf import get_token
from django.utils.decorators import method_decorator
from django.views.decorators.csrf import csrf_protect, ensure_csrf_cookie
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import AllowAny
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.users.serializers import (
    CsrfTokenResponseSerializer,
    LoginRequestSerializer,
    LoginResponseSerializer,
)
from apps.users.services.auth import LoginDecision, evaluate_login_credentials
from apps.users.services.preauth import (
    PreAuthStorageUnavailableError,
    attach_preauth_cookie,
    create_preauth_challenge,
)
from apps.users.services.sessions import open_authenticated_session
from apps.users.throttles import LoginEmailRateThrottle, LoginIPRateThrottle


def _apply_no_store_headers(response: Response) -> Response:
    """Apply strict no-store caching headers on security-sensitive auth responses."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


def _get_audit_request_meta(request: Request) -> dict[str, str | None]:
    """Extract safe request metadata for AuditLog entries."""
    return {
        "ip_address": request.META.get("REMOTE_ADDR"),
        "user_agent": request.META.get("HTTP_USER_AGENT", ""),
        "request_id": request.META.get("HTTP_X_REQUEST_ID", ""),
    }


def _record_login_failure_audit(request: Request, decision: LoginDecision) -> None:
    """Record a failed login AuditLog using SHA-256 email hash only (never raw email)."""
    meta = _get_audit_request_meta(request)
    if decision.user is not None:
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.USER,
            actor_user=decision.user,
            outcome=AuditOutcome.FAILURE,
            metadata={
                "email_sha256": decision.email_sha256,
                "reason": "invalid_credentials",
            },
            **meta,
        )
        return

    record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.SYSTEM,
        outcome=AuditOutcome.FAILURE,
        metadata={
            "email_sha256": decision.email_sha256,
            "reason": "invalid_credentials",
        },
        **meta,
    )


def _handle_preauth_login_step(request: Request, decision: LoginDecision) -> Response:
    """Issue Redis pre-auth challenge and HttpOnly cookie for MFA verify/enrollment."""
    assert decision.user is not None
    assert decision.preauth_purpose is not None
    try:
        challenge = create_preauth_challenge(
            user=decision.user,
            purpose=decision.preauth_purpose,
        )
    except PreAuthStorageUnavailableError:
        return _apply_no_store_headers(
            Response(
                {
                    "code": "SERVICE_UNAVAILABLE",
                    "detail": "Service d'authentification temporairement indisponible.",
                },
                status=status.HTTP_503_SERVICE_UNAVAILABLE,
            )
        )

    record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.USER,
        actor_user=decision.user,
        outcome=AuditOutcome.SUCCESS,
        metadata={"next_step": decision.next_step},
        **_get_audit_request_meta(request),
    )
    response = Response({"next_step": decision.next_step}, status=status.HTTP_200_OK)
    attach_preauth_cookie(response, challenge)
    return _apply_no_store_headers(response)


@method_decorator(ensure_csrf_cookie, name="dispatch")
class CsrfTokenView(APIView):
    """Issue the csrftoken cookie and return its value in JSON for SPA clients (§3.8)."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]

    @extend_schema(responses=CsrfTokenResponseSerializer)
    def get(self, request: Request) -> Response:
        """Return a fresh or existing CSRF token and set the host-only csrftoken cookie."""
        token = get_token(request)
        return _apply_no_store_headers(Response({"csrfToken": token}, status=status.HTTP_200_OK))


@method_decorator(csrf_protect, name="dispatch")
class LoginView(APIView):
    """Authenticate credentials and execute the 4 login branches of §6."""

    authentication_classes: list[type] = []
    permission_classes = [AllowAny]
    throttle_classes = [LoginIPRateThrottle, LoginEmailRateThrottle]

    @extend_schema(
        request=LoginRequestSerializer,
        responses=LoginResponseSerializer,
    )
    def post(self, request: Request) -> Response:
        """Verify email/password and either open a session or start an MFA pre-auth challenge."""
        serializer = LoginRequestSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        decision = evaluate_login_credentials(
            email=serializer.validated_data["email"],
            password=serializer.validated_data["password"],
        )
        if not decision.authenticated or decision.user is None:
            _record_login_failure_audit(request, decision)
            return _apply_no_store_headers(
                Response(
                    {
                        "code": "INVALID_CREDENTIALS",
                        "detail": "Identifiants invalides.",
                    },
                    status=status.HTTP_401_UNAUTHORIZED,
                )
            )

        if decision.preauth_purpose is not None:
            return _handle_preauth_login_step(request, decision)

        open_authenticated_session(request, decision.user, mfa_verified=False)
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.USER,
            actor_user=decision.user,
            outcome=AuditOutcome.SUCCESS,
            metadata={"next_step": "authenticated"},
            **_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response({"next_step": "authenticated"}, status=status.HTTP_200_OK)
        )


@method_decorator(csrf_protect, name="dispatch")
class LogoutView(APIView):
    """Idempotent CSRF-protected logout for authenticated Django sessions (§3.2, §3.8)."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [AllowAny]

    @extend_schema(request=None, responses={204: None})
    def post(self, request: Request) -> Response:
        """Flush any active or stale session and return 204 No Content without resurrecting it."""
        if request.user and request.user.is_authenticated:
            actor_user = request.user
            logout(request._request)
            record_audit_event(
                action=AuditAction.AUTH_LOGOUT,
                actor_type=AuditActorType.USER,
                actor_user=actor_user,
                outcome=AuditOutcome.SUCCESS,
                **_get_audit_request_meta(request),
            )
        elif request._request.session.session_key:
            request._request.session.flush()

        response = Response(status=status.HTTP_204_NO_CONTENT)
        response.delete_cookie(
            settings.SESSION_COOKIE_NAME,
            path=settings.SESSION_COOKIE_PATH,
            domain=settings.SESSION_COOKIE_DOMAIN,
            samesite=settings.SESSION_COOKIE_SAMESITE,
        )
        return _apply_no_store_headers(response)
