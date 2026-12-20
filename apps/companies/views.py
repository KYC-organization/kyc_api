"""Onboarding HTTP endpoint executing Phase A (atomic PG) and Phase B (post-commit MFA)."""

from django.conf import settings
from django.contrib.auth import HASH_SESSION_KEY, logout
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.companies.exceptions import CompanyError
from apps.companies.serializers import (
    OnboardingApplicationCreateSerializer,
    OnboardingApplicationResponseSerializer,
)
from apps.companies.services.onboarding import (
    OnboardingApplicationInput,
    create_company_onboarding,
    resolve_onboarding_post_commit,
)
from apps.users.services.preauth import attach_preauth_cookie


def _apply_no_store_headers(response: Response) -> Response:
    """Apply strict no-store headers on onboarding responses."""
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


class OnboardingApplicationCreateView(APIView):
    """Submit a company onboarding application and trigger mandatory MFA if needed (§7.1)."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated]

    def handle_exception(self, exc: Exception) -> Response:
        """Translate CompanyError domain exceptions into structured JSON responses."""
        if isinstance(exc, CompanyError):
            return _apply_no_store_headers(Response(exc.to_payload(), status=exc.status_code))
        return super().handle_exception(exc)

    @extend_schema(
        request=OnboardingApplicationCreateSerializer,
        responses={201: OnboardingApplicationResponseSerializer},
    )
    def post(self, request: Request) -> Response:
        """Create Company, 4 system roles, Owner Membership, Application, and handle MFA."""
        serializer = OnboardingApplicationCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        raw_request = request._request
        session_hash = raw_request.session.get(HASH_SESSION_KEY)
        payload = OnboardingApplicationInput(**serializer.validated_data)

        phase_a = create_company_onboarding(
            user_id=request.user.id,
            session_hash=session_hash if isinstance(session_hash, str) else None,
            session_mfa_verified_at=raw_request.session.get("mfa_verified_at"),
            payload=payload,
            request_meta=_get_audit_request_meta(request),
        )
        phase_b = resolve_onboarding_post_commit(phase_a)

        response = Response(
            {
                "company_id": str(phase_a.company.id),
                "application_id": str(phase_a.application.id),
                "status": phase_a.company.status,
                "next_step": phase_b.next_step,
                "mfa_challenge_started": phase_b.mfa_challenge_started,
            },
            status=status.HTTP_201_CREATED,
        )

        if phase_b.must_logout_session:
            logout(raw_request)
            response.delete_cookie(
                settings.SESSION_COOKIE_NAME,
                path=settings.SESSION_COOKIE_PATH,
                domain=settings.SESSION_COOKIE_DOMAIN,
                samesite=settings.SESSION_COOKIE_SAMESITE,
            )

        if phase_b.preauth_challenge is not None:
            attach_preauth_cookie(response, phase_b.preauth_challenge)

        return _apply_no_store_headers(response)
