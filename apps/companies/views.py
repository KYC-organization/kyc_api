"""Endpoints HTTP pour onboarding, invitations, équipe, rôles, transfert et fermeture."""

import uuid
from typing import Any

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
from apps.companies.models import Company, Invitation, Membership, Role
from apps.companies.permissions import (
    CLOSEABLE_COMPANY_STATUSES,
    OPERATIONAL_COMPANY_STATUSES,
    OWNER_PROFILE_READ_STATUSES,
    READ_COMPANY_STATUSES,
    HasTenantPermission,
    get_role_permission_codes,
)
from apps.companies.serializers import (
    CompanyCloseResponseSerializer,
    CompanyProfileSerializer,
    CustomRoleCreateSerializer,
    CustomRoleUpdateSerializer,
    InvitationAcceptResponseSerializer,
    InvitationAcceptSerializer,
    InvitationCreateSerializer,
    InvitationSummarySerializer,
    MemberRemoveSerializer,
    MemberRoleUpdateSerializer,
    MemberSummarySerializer,
    OnboardingApplicationCreateSerializer,
    OnboardingApplicationResponseSerializer,
    OwnershipTransferResponseSerializer,
    OwnershipTransferSerializer,
    RoleSummarySerializer,
)
from apps.companies.services.governance import close_company, transfer_ownership
from apps.companies.services.invitations import (
    accept_invitation,
    create_invitation,
    revoke_invitation,
)
from apps.companies.services.onboarding import (
    OnboardingApplicationInput,
    create_company_onboarding,
    resolve_onboarding_post_commit,
)
from apps.companies.services.team import (
    change_member_role,
    create_custom_role,
    delete_custom_role,
    remove_member,
    update_custom_role,
)
from apps.users.permissions import RequireMFAIfMandatory
from apps.users.services.preauth import attach_preauth_cookie


def _apply_no_store_headers(response: Response) -> Response:
    """Applique des en-têtes stricts no-store sur les réponses d'onboarding et de gestion tenant."""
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


def _logout_and_clear_session_cookie(request: Request, response: Response) -> None:
    """Vide la session Django et demande au navigateur de supprimer le cookie de session."""
    logout(request._request)
    response.delete_cookie(
        settings.SESSION_COOKIE_NAME,
        path=settings.SESSION_COOKIE_PATH,
        domain=settings.SESSION_COOKIE_DOMAIN,
        samesite=settings.SESSION_COOKIE_SAMESITE,
    )


def _serialize_invitation(invitation: Invitation) -> dict[str, Any]:
    """Sérialise les métadonnées sûres d'une invitation (n'expose jamais token_hash)."""
    return {
        "id": str(invitation.id),
        "company_id": str(invitation.company_id),
        "email": invitation.email,
        "role_id": str(invitation.role_id),
        "role_name": invitation.role.name,
        "role_code": invitation.role.code,
        "status": invitation.status,
        "expires_at": invitation.expires_at,
        "created_at": invitation.created_at,
    }


def _serialize_membership(membership: Membership) -> dict[str, Any]:
    """Sérialise les métadonnées d'une adhésion tenant."""
    return {
        "id": str(membership.id),
        "user_id": str(membership.user_id),
        "email": membership.user.email,
        "role_id": str(membership.role_id),
        "role_name": membership.role.name,
        "role_code": membership.role.code,
        "status": membership.status,
        "joined_at": membership.joined_at,
    }


def _serialize_role(role: Role) -> dict[str, Any]:
    """Sérialise les métadonnées d'un rôle tenant avec les codes de permissions triés."""
    return {
        "id": str(role.id),
        "company_id": str(role.company_id),
        "name": role.name,
        "code": role.code,
        "description": role.description,
        "is_system": role.is_system,
        "is_protected": role.is_protected,
        "permissions": sorted(get_role_permission_codes(role)),
    }


class _BaseCompanyErrorView(APIView):
    """APIView de base traduisant les exceptions CompanyError en réponses JSON no-store."""

    authentication_classes = [SessionAuthentication]

    def handle_exception(self, exc: Exception) -> Response:
        """Traduit les exceptions métier CompanyError en réponses JSON structurées."""
        if isinstance(exc, CompanyError):
            return _apply_no_store_headers(Response(exc.to_payload(), status=exc.status_code))
        return super().handle_exception(exc)


class _BaseTenantView(_BaseCompanyErrorView):
    """APIView de base appliquant Session + RequireMFAIfMandatory + HasTenantPermission."""

    permission_classes = [IsAuthenticated, RequireMFAIfMandatory, HasTenantPermission]

    def _get_company(self, request: Request) -> Company:
        """Retourne l'entreprise autorisée par HasTenantPermission."""
        return request.tenant_company  # type: ignore[attr-defined, no-any-return]


class OnboardingApplicationCreateView(_BaseCompanyErrorView):
    """Soumet un dossier d'onboarding et déclenche le MFA obligatoire si nécessaire (§7.1)."""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        request=OnboardingApplicationCreateSerializer,
        responses={201: OnboardingApplicationResponseSerializer},
    )
    def post(self, request: Request) -> Response:
        """Crée Company, les 4 rôles système, l'adhésion Owner, le dossier et gère le MFA."""
        serializer = OnboardingApplicationCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)

        session_hash, session_mfa_verified_at = _get_session_auth_context(request)
        payload = OnboardingApplicationInput(**serializer.validated_data)

        phase_a = create_company_onboarding(
            user_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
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
            _logout_and_clear_session_cookie(request, response)

        if phase_b.preauth_challenge is not None:
            attach_preauth_cookie(response, phase_b.preauth_challenge)

        return _apply_no_store_headers(response)


class CompanyProfileView(_BaseTenantView):
    """Récupère le profil de l'entreprise courante (Owner autorisé en pending_validation)."""

    required_tenant_permission = "company.read"
    allowed_company_statuses = OWNER_PROFILE_READ_STATUSES

    @extend_schema(responses={200: CompanyProfileSerializer})
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Retourne les métadonnées en lecture seule de l'entreprise tenant autorisée."""
        company = self._get_company(request)
        return _apply_no_store_headers(
            Response(
                {
                    "id": str(company.id),
                    "name": company.name,
                    "slug": company.slug,
                    "country_code": company.country_code,
                    "status": company.status,
                    "closed_at": company.closed_at,
                    "created_at": company.created_at,
                },
                status=status.HTTP_200_OK,
            )
        )


class CompanyInvitationListCreateView(_BaseTenantView):
    """Liste les invitations (members.read) ou en crée une (members.manage, sandbox/active)."""

    tenant_permission_by_method = {"GET": "members.read", "POST": "members.manage"}
    allowed_company_statuses_by_method = {
        "GET": READ_COMPANY_STATUSES,
        "POST": OPERATIONAL_COMPANY_STATUSES,
    }

    @extend_schema(responses={200: InvitationSummarySerializer(many=True)})
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste les invitations de l'entreprise autorisée."""
        company = self._get_company(request)
        invitations = (
            Invitation.objects.filter(company=company)
            .select_related("role")
            .order_by("-created_at")
        )
        return _apply_no_store_headers(
            Response([_serialize_invitation(inv) for inv in invitations], status=status.HTTP_200_OK)
        )

    @extend_schema(
        request=InvitationCreateSerializer,
        responses={201: InvitationSummarySerializer},
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Crée une invitation SHA-256 et planifie l'envoi d'email via Celery on_commit."""
        serializer = InvitationCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        invitation = create_invitation(
            company_id=company_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            email=serializer.validated_data["email"],
            role_id=serializer.validated_data["role_id"],
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(_serialize_invitation(invitation), status=status.HTTP_201_CREATED)
        )


class CompanyInvitationRevokeView(_BaseTenantView):
    """Révoque une invitation en attente (members.manage, sandbox/active)."""

    required_tenant_permission = "members.manage"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES

    @extend_schema(request=None, responses={200: InvitationSummarySerializer})
    def post(
        self,
        request: Request,
        company_id: uuid.UUID,
        invitation_id: uuid.UUID,
    ) -> Response:
        """Révoque l'invitation en attente ciblée."""
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)
        invitation = revoke_invitation(
            company_id=company_id,
            invitation_id=invitation_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(_serialize_invitation(invitation), status=status.HTTP_200_OK)
        )


class InvitationAcceptView(_BaseCompanyErrorView):
    """Accepte une invitation par jeton brut et réactive une adhésion retirée (§5.2)."""

    permission_classes = [IsAuthenticated]

    @extend_schema(
        request=InvitationAcceptSerializer,
        responses={200: InvitationAcceptResponseSerializer},
    )
    def post(self, request: Request) -> Response:
        """Valide le jeton SHA-256 et crée ou réactive l'adhésion à l'entreprise."""
        serializer = InvitationAcceptSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        result = accept_invitation(
            raw_token=serializer.validated_data["token"],
            user_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        response = Response(
            {
                "company_id": str(result.membership.company_id),
                "membership_id": str(result.membership.id),
                "role_id": str(result.membership.role_id),
                "role_code": result.membership.role.code,
                "reactivated": result.reactivated,
                "session_invalidated": result.session_invalidated,
                "mfa_enrollment_required": result.mfa_enrollment_required,
            },
            status=status.HTTP_200_OK,
        )
        if result.session_invalidated:
            _logout_and_clear_session_cookie(request, response)
        return _apply_no_store_headers(response)


class CompanyMemberListView(_BaseTenantView):
    """Liste les membres de l'entreprise (members.read)."""

    required_tenant_permission = "members.read"
    allowed_company_statuses = READ_COMPANY_STATUSES

    @extend_schema(responses={200: MemberSummarySerializer(many=True)})
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste toutes les adhésions de l'entreprise autorisée."""
        company = self._get_company(request)
        memberships = (
            Membership.objects.filter(company=company)
            .select_related("user", "role")
            .order_by("created_at")
        )
        return _apply_no_store_headers(
            Response([_serialize_membership(m) for m in memberships], status=status.HTTP_200_OK)
        )


class CompanyMemberRoleUpdateView(_BaseTenantView):
    """Modifie le rôle d'un membre (non-escalade, dernier Owner et règles MFA, §5.2)."""

    required_tenant_permission = "members.manage"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES

    @extend_schema(
        request=MemberRoleUpdateSerializer,
        responses={200: MemberSummarySerializer},
    )
    def patch(
        self,
        request: Request,
        company_id: uuid.UUID,
        membership_id: uuid.UUID,
    ) -> Response:
        """Met à jour le rôle tenant du membre ciblé."""
        serializer = MemberRoleUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        result = change_member_role(
            company_id=company_id,
            membership_id=membership_id,
            new_role_id=serializer.validated_data["role_id"],
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        payload = _serialize_membership(result.membership)
        payload["target_session_invalidated"] = result.target_session_invalidated
        return _apply_no_store_headers(Response(payload, status=status.HTTP_200_OK))


class CompanyMemberRemoveView(_BaseTenantView):
    """Retire un membre de l'entreprise en protégeant le dernier Owner actif (§5.2, §5.5)."""

    required_tenant_permission = "members.manage"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES

    @extend_schema(
        request=MemberRemoveSerializer,
        responses={200: MemberSummarySerializer},
    )
    def delete(
        self,
        request: Request,
        company_id: uuid.UUID,
        membership_id: uuid.UUID,
    ) -> Response:
        """Passe l'adhésion ciblée au statut removed."""
        serializer = MemberRemoveSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        membership = remove_member(
            company_id=company_id,
            membership_id=membership_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            reason=serializer.validated_data["reason"],
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(_serialize_membership(membership), status=status.HTTP_200_OK)
        )


class CompanyRoleListCreateView(_BaseTenantView):
    """Liste les rôles (roles.read) ou crée un rôle personnalisé (roles.manage)."""

    tenant_permission_by_method = {"GET": "roles.read", "POST": "roles.manage"}
    allowed_company_statuses_by_method = {
        "GET": READ_COMPANY_STATUSES,
        "POST": OPERATIONAL_COMPANY_STATUSES,
    }

    @extend_schema(responses={200: RoleSummarySerializer(many=True)})
    def get(self, request: Request, company_id: uuid.UUID) -> Response:
        """Liste tous les rôles tenant système et personnalisés de l'entreprise."""
        company = self._get_company(request)
        roles = Role.objects.filter(company=company).order_by("-is_system", "name")
        return _apply_no_store_headers(
            Response([_serialize_role(role) for role in roles], status=status.HTTP_200_OK)
        )

    @extend_schema(
        request=CustomRoleCreateSerializer,
        responses={201: RoleSummarySerializer},
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Crée un rôle tenant personnalisé sous règles strictes de non-escalade."""
        serializer = CustomRoleCreateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        role = create_custom_role(
            company_id=company_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            name=serializer.validated_data["name"],
            description=serializer.validated_data["description"],
            permission_codes=serializer.validated_data["permissions"],
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(_serialize_role(role), status=status.HTTP_201_CREATED)
        )


class CompanyRoleDetailView(_BaseTenantView):
    """Modifie ou supprime un rôle personnalisé inutilisé (roles.manage, sandbox/active)."""

    required_tenant_permission = "roles.manage"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES

    @extend_schema(
        request=CustomRoleUpdateSerializer,
        responses={200: RoleSummarySerializer},
    )
    def patch(
        self,
        request: Request,
        company_id: uuid.UUID,
        role_id: uuid.UUID,
    ) -> Response:
        """Met à jour un rôle tenant personnalisé sous règles strictes de non-escalade."""
        serializer = CustomRoleUpdateSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        data = serializer.validated_data
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        role = update_custom_role(
            company_id=company_id,
            role_id=role_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            name=data.get("name"),
            description=data.get("description"),
            permission_codes=data.get("permissions"),
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(_serialize_role(role), status=status.HTTP_200_OK)
        )

    @extend_schema(responses={204: None})
    def delete(
        self,
        request: Request,
        company_id: uuid.UUID,
        role_id: uuid.UUID,
    ) -> Response:
        """Supprime un rôle tenant personnalisé non protégé et inutilisé."""
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)
        delete_custom_role(
            company_id=company_id,
            role_id=role_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(Response(status=status.HTTP_204_NO_CONTENT))


class CompanyOwnershipTransferView(_BaseTenantView):
    """Transfère la propriété de l'entreprise à un autre membre actif (§5.5)."""

    required_tenant_permission = "company.transfer_ownership"
    allowed_company_statuses = OPERATIONAL_COMPANY_STATUSES

    @extend_schema(
        request=OwnershipTransferSerializer,
        responses={200: OwnershipTransferResponseSerializer},
    )
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Exécute un transfert atomique avec écritures ordonnées et contrôle MFA cible."""
        serializer = OwnershipTransferSerializer(data=request.data)
        serializer.is_valid(raise_exception=True)
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)

        result = transfer_ownership(
            company_id=company_id,
            actor_id=request.user.id,
            target_membership_id=serializer.validated_data["target_membership_id"],
            downgrade_role_id=serializer.validated_data["downgrade_role_id"],
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "company_id": str(result.company.id),
                    "new_owner_membership_id": str(result.new_owner_membership.id),
                    "former_owner_membership_id": str(result.former_owner_membership.id),
                    "former_owner_new_role_id": str(result.former_owner_membership.role_id),
                    "target_session_invalidated": result.target_session_invalidated,
                },
                status=status.HTTP_200_OK,
            )
        )


class CompanyCloseView(_BaseTenantView):
    """Ferme définitivement une entreprise en retirant membres, invitations et clés API (§7.2)."""

    required_tenant_permission = "company.close"
    allowed_company_statuses = CLOSEABLE_COMPANY_STATUSES

    @extend_schema(request=None, responses={200: CompanyCloseResponseSerializer})
    def post(self, request: Request, company_id: uuid.UUID) -> Response:
        """Ferme l'entreprise de façon atomique."""
        session_hash, session_mfa_verified_at = _get_session_auth_context(request)
        result = close_company(
            company_id=company_id,
            actor_id=request.user.id,
            session_hash=session_hash,
            session_mfa_verified_at=session_mfa_verified_at,
            request_meta=_get_audit_request_meta(request),
        )
        return _apply_no_store_headers(
            Response(
                {
                    "company_id": str(result.company.id),
                    "status": result.company.status,
                    "removed_memberships_count": result.removed_memberships_count,
                    "revoked_invitations_count": result.revoked_invitations_count,
                    "revoked_api_keys_count": result.revoked_api_keys_count,
                },
                status=status.HTTP_200_OK,
            )
        )
