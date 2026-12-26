"""Endpoints HTTP /api/v1/internal/... pour le cycle de vie interne et la revue (§4, §5.3, §7)."""

import uuid
from typing import Any

from django.contrib.auth import HASH_SESSION_KEY
from drf_spectacular.utils import extend_schema
from rest_framework import status
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.companies.exceptions import CompanyError, InternalResourceNotFoundError
from apps.companies.internal_permissions import HasInternalPermission
from apps.companies.internal_serializers import (
    InternalApplicationRejectSerializer,
    InternalApplicationReviewResponseSerializer,
    InternalAssignmentSummarySerializer,
    InternalCompanyReactivateSerializer,
    InternalCompanySummarySerializer,
    InternalReasonSerializer,
    InternalStaffAssignSerializer,
    InternalStaffChangeRoleSerializer,
)
from apps.companies.models import (
    Company,
    CompanyApplication,
    InternalRoleAssignment,
    RBACScope,
)
from apps.companies.serializers import CompanyCloseResponseSerializer
from apps.companies.services.governance import close_company
from apps.companies.services.internal_companies import (
    approve_onboarding_application,
    approve_production_application,
    reactivate_company,
    reject_onboarding_application,
    reject_production_application,
    suspend_company,
)
from apps.companies.services.internal_staff import (
    assign_internal_role,
    change_internal_role,
    reactivate_internal_role,
    revoke_internal_role,
    suspend_internal_role,
)
from apps.users.permissions import RequireMFAIfMandatory


def _apply_no_store_headers(response: Response) -> Response:
    """Applique des en-têtes stricts no-store sur les réponses d'administration interne."""
    response["Cache-Control"] = "no-store"
    response["Pragma"] = "no-cache"
    return response


def _get_audit_request_meta(request: Request) -> dict[str, str | None]:
    """Extrait les métadonnées sûres de la requête pour les entrées AuditLog."""
    return {
        "ip_address": request.META.get("REMOTE_ADDR"),
        "user_agent": request.META.get("HTTP_USER_AGENT", ""),
        "request_id": request.META.get("HTTP_X_REQUEST_ID", ""),
    }


def _get_session_auth_context(request: Request) -> tuple[str | None, object]:
    """Extrait (session_hash, session_mfa_verified_at) de la session Django sous-jacente."""
    raw_session = request._request.session
    raw_hash = raw_session.get(HASH_SESSION_KEY)
    return (raw_hash if isinstance(raw_hash, str) else None), raw_session.get("mfa_verified_at")


def _serialize_assignment(assignment: InternalRoleAssignment) -> dict[str, Any]:
    """Sérialise un InternalRoleAssignment avec ses champs utilisateur et rôle."""
    return {
        "id": str(assignment.id),
        "user_id": str(assignment.user_id),
        "email": assignment.user.email,
        "is_internal_staff": assignment.user.is_internal_staff,
        "role_id": str(assignment.role_id),
        "role_code": assignment.role.code,
        "role_name": assignment.role.name,
        "status": assignment.status,
        "created_at": assignment.created_at.isoformat(),
        "suspended_at": assignment.suspended_at.isoformat() if assignment.suspended_at else None,
        "revoked_at": assignment.revoked_at.isoformat() if assignment.revoked_at else None,
    }


def _serialize_company(company: Company) -> dict[str, Any]:
    """Sérialise un résumé de Company pour les réponses d'administration interne."""
    return {
        "id": str(company.id),
        "name": company.name,
        "slug": company.slug,
        "country_code": company.country_code,
        "status": company.status,
        "closed_at": company.closed_at.isoformat() if company.closed_at else None,
        "created_at": company.created_at.isoformat(),
    }


def _serialize_application(application: CompanyApplication) -> dict[str, Any]:
    """Sérialise un résumé de CompanyApplication pour les réponses de revue interne."""
    return {
        "id": str(application.id),
        "company_id": str(application.company_id),
        "application_type": application.application_type,
        "status": application.status,
        "legal_name": application.legal_name,
        "contact_email": application.contact_email,
        "rejection_reason": application.rejection_reason,
        "submitted_at": application.submitted_at.isoformat() if application.submitted_at else None,
        "reviewed_at": application.reviewed_at.isoformat() if application.reviewed_at else None,
    }


class _InternalAPIView(APIView):
    """Vue de base /api/v1/internal/... exigeant strictement session + MFA + RBAC interne."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasInternalPermission]

    def handle_exception(self, exc: Exception) -> Response:
        """Convertit les exceptions métier CompanyError en réponses JSON normalisées."""
        if isinstance(exc, CompanyError):
            return _apply_no_store_headers(Response(exc.to_payload(), status=exc.status_code))
        return super().handle_exception(exc)


class InternalStaffListView(_InternalAPIView):
    """GET /api/v1/internal/staff — liste les affectations de rôles internes."""

    required_internal_permission = "internal.staff.manage"

    @extend_schema(responses={200: InternalAssignmentSummarySerializer(many=True)})
    def get(self, request: Request) -> Response:
        """Retourne les affectations internes triées de la plus récente à la plus ancienne."""
        assignments = InternalRoleAssignment.objects.select_related("user", "role").order_by(
            "-created_at"
        )
        return _apply_no_store_headers(
            Response({"results": [_serialize_assignment(item) for item in assignments]})
        )


class InternalStaffAssignView(_InternalAPIView):
    """POST /api/v1/internal/staff/assign — attribue un rôle interne à un utilisateur vérifié."""

    required_internal_permission = "internal.staff.manage"

    @extend_schema(
        request=InternalStaffAssignSerializer,
        responses={201: InternalAssignmentSummarySerializer},
    )
    def post(self, request: Request) -> Response:
        """Valide le payload et appelle assign_internal_role."""
        serializer = InternalStaffAssignSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        assignment = assign_internal_role(
            actor_id=request.user.id,
            target_user_id=serializer.validated_data["user_id"],
            role_code=serializer.validated_data.get("role_code"),
            role_id=serializer.validated_data.get("role_id"),
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        assignment = InternalRoleAssignment.objects.select_related("user", "role").get(
            pk=assignment.id
        )
        return _apply_no_store_headers(
            Response(_serialize_assignment(assignment), status=status.HTTP_201_CREATED)
        )


class InternalStaffChangeRoleView(_InternalAPIView):
    """POST /api/v1/internal/staff/<user_id>/change-role — change le rôle d'un membre actif."""

    required_internal_permission = "internal.staff.manage"

    @extend_schema(
        request=InternalStaffChangeRoleSerializer,
        responses={200: InternalAssignmentSummarySerializer},
    )
    def post(self, request: Request, user_id: uuid.UUID) -> Response:
        """Valide le payload et appelle change_internal_role."""
        serializer = InternalStaffChangeRoleSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        assignment = change_internal_role(
            actor_id=request.user.id,
            target_user_id=user_id,
            new_role_code=serializer.validated_data.get("role_code"),
            new_role_id=serializer.validated_data.get("role_id"),
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        assignment = InternalRoleAssignment.objects.select_related("user", "role").get(
            pk=assignment.id
        )
        return _apply_no_store_headers(Response(_serialize_assignment(assignment)))


class InternalStaffSuspendView(_InternalAPIView):
    """POST /api/v1/internal/staff/<user_id>/suspend — suspend une affectation interne active."""

    required_internal_permission = "internal.staff.manage"

    @extend_schema(
        request=InternalReasonSerializer,
        responses={200: InternalAssignmentSummarySerializer},
    )
    def post(self, request: Request, user_id: uuid.UUID) -> Response:
        """Valide le motif et appelle suspend_internal_role."""
        serializer = InternalReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        assignment = suspend_internal_role(
            actor_id=request.user.id,
            target_user_id=user_id,
            reason=serializer.validated_data["reason"],
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        assignment = InternalRoleAssignment.objects.select_related("user", "role").get(
            pk=assignment.id
        )
        return _apply_no_store_headers(Response(_serialize_assignment(assignment)))


class InternalStaffReactivateView(_InternalAPIView):
    """POST /api/v1/internal/staff/<user_id>/reactivate — réactive une affectation suspendue."""

    required_internal_permission = "internal.staff.manage"

    @extend_schema(request=None, responses={200: InternalAssignmentSummarySerializer})
    def post(self, request: Request, user_id: uuid.UUID) -> Response:
        """Appelle reactivate_internal_role pour un membre interne suspendu."""
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        assignment = reactivate_internal_role(
            actor_id=request.user.id,
            target_user_id=user_id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        assignment = InternalRoleAssignment.objects.select_related("user", "role").get(
            pk=assignment.id
        )
        return _apply_no_store_headers(Response(_serialize_assignment(assignment)))


class InternalStaffRevokeView(_InternalAPIView):
    """POST /api/v1/internal/staff/<user_id>/revoke — révoque définitivement une affectation."""

    required_internal_permission = "internal.staff.manage"

    @extend_schema(
        request=InternalReasonSerializer,
        responses={200: InternalAssignmentSummarySerializer},
    )
    def post(self, request: Request, user_id: uuid.UUID) -> Response:
        """Valide le motif et appelle revoke_internal_role."""
        serializer = InternalReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        assignment = revoke_internal_role(
            actor_id=request.user.id,
            target_user_id=user_id,
            reason=serializer.validated_data["reason"],
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        assignment = InternalRoleAssignment.objects.select_related("user", "role").get(
            pk=assignment.id
        )
        return _apply_no_store_headers(Response(_serialize_assignment(assignment)))


class InternalCompanyListView(_InternalAPIView):
    """GET /api/v1/internal/companies — liste toutes les entreprises (y compris fermées)."""

    required_internal_permission = "internal.companies.read"

    @extend_schema(responses={200: InternalCompanySummarySerializer(many=True)})
    def get(self, request: Request) -> Response:
        """Retourne les entreprises triées de la plus récente à la plus ancienne."""
        companies = Company.objects.order_by("-created_at")
        return _apply_no_store_headers(
            Response({"results": [_serialize_company(company) for company in companies]})
        )


class InternalCompanyDetailView(_InternalAPIView):
    """GET /api/v1/internal/companies/<company_id> — lit le détail et les dossiers."""

    required_internal_permission = "internal.companies.read"

    @extend_schema(responses={200: InternalCompanySummarySerializer})
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne le profil de l'entreprise avec ses dossiers d'onboarding et production."""
        company = Company.objects.filter(pk=company_id).first()
        if company is None:
            raise InternalResourceNotFoundError("Entreprise introuvable.")
        applications = company.applications.order_by("-created_at")
        payload = {
            **_serialize_company(company),
            "applications": [_serialize_application(app) for app in applications],
        }
        return _apply_no_store_headers(Response(payload))


class InternalApplicationApproveOnboardingView(_InternalAPIView):
    """POST /api/v1/internal/applications/<application_id>/approve-onboarding."""

    required_internal_permission = "internal.companies.validate_onboarding"

    @extend_schema(request=None, responses={200: InternalApplicationReviewResponseSerializer})
    def post(self, request: Request, application_id: uuid.UUID) -> Response:
        """Approuve un dossier d'onboarding et fait passer l'entreprise en sandbox."""
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)
        result = approve_onboarding_application(
            application_id=application_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "application": _serialize_application(result.application),
                    "company": _serialize_company(result.company),
                }
            )
        )


class InternalApplicationRejectOnboardingView(_InternalAPIView):
    """POST /api/v1/internal/applications/<application_id>/reject-onboarding."""

    required_internal_permission = "internal.companies.validate_onboarding"

    @extend_schema(
        request=InternalApplicationRejectSerializer,
        responses={200: InternalApplicationReviewResponseSerializer},
    )
    def post(self, request: Request, application_id: uuid.UUID) -> Response:
        """Refuse un dossier d'onboarding avec un motif obligatoire."""
        serializer = InternalApplicationRejectSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        result = reject_onboarding_application(
            application_id=application_id,
            actor_id=request.user.id,
            rejection_reason=serializer.validated_data["rejection_reason"],
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "application": _serialize_application(result.application),
                    "company": _serialize_company(result.company),
                }
            )
        )


class InternalApplicationApproveProductionView(_InternalAPIView):
    """POST /api/v1/internal/applications/<application_id>/approve-production."""

    required_internal_permission = "internal.companies.approve_production"

    @extend_schema(request=None, responses={200: InternalApplicationReviewResponseSerializer})
    def post(self, request: Request, application_id: uuid.UUID) -> Response:
        """Approuve un dossier de passage en production et passe l'entreprise en active."""
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)
        result = approve_production_application(
            application_id=application_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "application": _serialize_application(result.application),
                    "company": _serialize_company(result.company),
                }
            )
        )


class InternalApplicationRejectProductionView(_InternalAPIView):
    """POST /api/v1/internal/applications/<application_id>/reject-production."""

    required_internal_permission = "internal.companies.approve_production"

    @extend_schema(
        request=InternalApplicationRejectSerializer,
        responses={200: InternalApplicationReviewResponseSerializer},
    )
    def post(self, request: Request, application_id: uuid.UUID) -> Response:
        """Refuse un dossier de passage en production avec un motif obligatoire."""
        serializer = InternalApplicationRejectSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        result = reject_production_application(
            application_id=application_id,
            actor_id=request.user.id,
            rejection_reason=serializer.validated_data["rejection_reason"],
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "application": _serialize_application(result.application),
                    "company": _serialize_company(result.company),
                }
            )
        )


class InternalCompanySuspendView(_InternalAPIView):
    """POST /api/v1/internal/companies/<company_id>/suspend — suspend une entreprise."""

    required_internal_permission = "internal.companies.manage_status"

    @extend_schema(
        request=InternalReasonSerializer,
        responses={200: InternalCompanySummarySerializer},
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Valide le motif et suspend l'entreprise ciblée."""
        serializer = InternalReasonSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        company = suspend_company(
            company_id=company_id,
            actor_id=request.user.id,
            reason=serializer.validated_data["reason"],
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(Response(_serialize_company(company)))


class InternalCompanyReactivateView(_InternalAPIView):
    """POST /api/v1/internal/companies/<company_id>/reactivate — réactive une entreprise."""

    required_internal_permission = "internal.companies.manage_status"

    @extend_schema(
        request=InternalCompanyReactivateSerializer,
        responses={200: InternalCompanySummarySerializer},
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Valide target_status et réactive l'entreprise suspendue."""
        serializer = InternalCompanyReactivateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        company = reactivate_company(
            company_id=company_id,
            actor_id=request.user.id,
            target_status=serializer.validated_data["target_status"],
            reason=serializer.validated_data["reason"],
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(Response(_serialize_company(company)))


class InternalCompanyCloseView(_InternalAPIView):
    """POST /api/v1/internal/companies/<company_id>/close — fermeture internal_super_admin."""

    required_internal_permission = "internal.companies.manage_status"

    @extend_schema(request=None, responses={200: CompanyCloseResponseSerializer})
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Réutilise close_company avec actor_scope=internal pour fermer une entreprise."""
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        result = close_company(
            company_id=company_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
            actor_scope=RBACScope.INTERNAL,
        )
        return _apply_no_store_headers(
            Response(
                {
                    "company_id": str(result.company.id),
                    "status": result.company.status,
                    "closed_at": (
                        result.company.closed_at.isoformat() if result.company.closed_at else None
                    ),
                    "removed_memberships_count": result.removed_memberships_count,
                    "revoked_invitations_count": result.revoked_invitations_count,
                    "revoked_api_keys_count": result.revoked_api_keys_count,
                }
            )
        )
