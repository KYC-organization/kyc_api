"""Domain exceptions for company onboarding and tenant RBAC operations."""

from typing import Any


class CompanyError(Exception):
    """Base domain error for company and tenant lifecycle operations."""

    status_code: int = 400
    code: str = "COMPANY_ERROR"
    detail: str = "Erreur lors de l'opération entreprise."

    def __init__(
        self,
        detail: str | None = None,
        *,
        code: str | None = None,
        status_code: int | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        self.detail = detail or self.detail
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        self.extra: dict[str, Any] = dict(extra or {})
        super().__init__(self.detail)

    def to_payload(self) -> dict[str, Any]:
        """Build the JSON error response payload."""
        return {"code": self.code, "detail": self.detail, **self.extra}


class EmailNotVerifiedError(CompanyError):
    """User must verify their email address before submitting an onboarding application."""

    status_code = 403
    code = "EMAIL_NOT_VERIFIED"
    detail = "Vous devez vérifier votre adresse email avant de créer une entreprise."


class OnboardingSessionInvalidError(CompanyError):
    """Session auth hash is no longer valid after acquiring the User row lock."""

    status_code = 401
    code = "SESSION_EXPIRED"
    detail = "Votre session n'est plus valide."


class SlugGenerationError(CompanyError):
    """Unable to allocate a unique company slug within the bounded retry limit."""

    status_code = 500
    code = "SLUG_GENERATION_FAILED"
    detail = "Impossible de générer un identifiant unique pour cette entreprise."


class TenantAccessDeniedError(CompanyError):
    """Uniform 403 returned for missing membership, nonexistent company, or missing RBAC."""

    status_code = 403
    code = "TENANT_ACCESS_DENIED"
    detail = "Vous n'avez pas accès à cette ressource."


class TenantMFARequiredError(CompanyError):
    """Mandatory MFA is enabled/required for the actor but not verified in the current session."""

    status_code = 403
    code = "MFA_REQUIRED"
    detail = "La vérification MFA est requise pour accéder à cette ressource."


class CompanyStatusForbiddenError(CompanyError):
    """Company lifecycle status forbids the requested operation."""

    status_code = 403
    code = "COMPANY_STATUS_FORBIDDEN"
    detail = "Le statut actuel de l'entreprise ne permet pas cette opération."


class CompanyClosedError(CompanyStatusForbiddenError):
    """Operation is permanently forbidden on a closed company (§7.2)."""

    status_code = 403
    code = "COMPANY_CLOSED"
    detail = "Cette entreprise est définitivement fermée."


class CompanyAlreadyClosedError(CompanyError):
    """Raised when attempting to close an already closed company."""

    status_code = 409
    code = "COMPANY_ALREADY_CLOSED"
    detail = "Cette entreprise est déjà fermée."


class RoleEscalationError(CompanyError):
    """Actor attempted to assign or create privileges beyond their own permissions (§5.2)."""

    status_code = 403
    code = "ROLE_ESCALATION_FORBIDDEN"
    detail = "Vous ne pouvez pas attribuer ou gérer des privilèges supérieurs aux vôtres."


class ProtectedRoleError(CompanyError):
    """System or protected roles cannot be modified or deleted."""

    status_code = 403
    code = "PROTECTED_ROLE"
    detail = "Les rôles système protégés ne peuvent pas être modifiés ou supprimés."


class RoleInUseError(CompanyError):
    """Custom role cannot be deleted while referenced by any membership or invitation."""

    status_code = 409
    code = "ROLE_IN_USE"
    detail = "Ce rôle est encore utilisé par un membre ou une invitation."


class RoleNameConflictError(CompanyError):
    """Case-insensitive duplicate role name inside the same company."""

    status_code = 409
    code = "ROLE_NAME_ALREADY_EXISTS"
    detail = "Un rôle portant ce nom existe déjà dans cette entreprise."


class TenantResourceNotFoundError(CompanyError):
    """Targeted membership, invitation, or role does not exist inside the company."""

    status_code = 404
    code = "TENANT_RESOURCE_NOT_FOUND"
    detail = "Ressource introuvable dans cette entreprise."


class LastOwnerProtectedError(CompanyError):
    """Company must always keep at least one active Owner (§5.5)."""

    status_code = 409
    code = "LAST_OWNER_PROTECTED"
    detail = "L'entreprise doit conserver au moins un Owner actif."


class TargetAlreadyOwnerError(CompanyError):
    """Ownership transfer target already holds the Owner role (§5.5)."""

    status_code = 409
    code = "TARGET_ALREADY_OWNER"
    detail = "Le membre cible possède déjà le rôle Owner."


class InvalidOwnershipTransferError(CompanyError):
    """Invalid ownership transfer parameters (e.g. self-transfer or invalid downgrade role)."""

    status_code = 400
    code = "INVALID_OWNERSHIP_TRANSFER"
    detail = "Les paramètres du transfert de propriété sont invalides."


class MemberAlreadyExistsError(CompanyError):
    """User already has a non-removed membership in the company."""

    status_code = 409
    code = "MEMBER_ALREADY_EXISTS"
    detail = "Cet utilisateur est déjà membre de cette entreprise."


class MemberAlreadyRemovedError(CompanyError):
    """Membership is already in removed state."""

    status_code = 409
    code = "MEMBER_ALREADY_REMOVED"
    detail = "Ce membre a déjà été retiré de l'entreprise."


class InvitationConflictError(CompanyError):
    """Duplicate pending invitation or invalid invitation state transition."""

    status_code = 409
    code = "INVITATION_CONFLICT"
    detail = "Une invitation active existe déjà ou son statut ne permet pas cette action."


class InvalidInvitationTokenError(CompanyError):
    """Invitation token is invalid, expired, revoked, or already accepted."""

    status_code = 400
    code = "INVALID_OR_EXPIRED_INVITATION"
    detail = "Le lien d'invitation est invalide ou expiré."


class InvitationEmailMismatchError(CompanyError):
    """Authenticated user's email does not match the invitation email."""

    status_code = 403
    code = "INVITATION_EMAIL_MISMATCH"
    detail = "Cette invitation ne correspond pas à votre adresse email."


class InternalAccessDeniedError(CompanyError):
    """User lacks active internal staff assignment, flag consistency, or internal permission."""

    status_code = 403
    code = "INTERNAL_ACCESS_DENIED"
    detail = "Accès réservé au personnel interne autorisé de SikaID."


class LastInternalSuperAdminError(CompanyError):
    """Platform must always retain at least one active internal_super_admin (§5.3)."""

    status_code = 409
    code = "LAST_INTERNAL_SUPER_ADMIN"
    detail = "La plateforme doit conserver au moins un internal_super_admin actif."


class SelfInternalRoleMutationError(CompanyError):
    """Internal staff member cannot assign, change, suspend, or revoke their own role (§5.3)."""

    status_code = 403
    code = "SELF_INTERNAL_MUTATION_FORBIDDEN"
    detail = "Vous ne pouvez pas modifier votre propre rôle interne."


class InternalRoleConflictError(CompanyError):
    """Invalid state or duplicate non-revoked InternalRoleAssignment (§5.3)."""

    status_code = 409
    code = "INTERNAL_ROLE_CONFLICT"
    detail = "L'état actuel de l'affectation interne ne permet pas cette opération."


class InternalResourceNotFoundError(CompanyError):
    """Targeted user, internal role, company, or application does not exist."""

    status_code = 404
    code = "INTERNAL_RESOURCE_NOT_FOUND"
    detail = "Ressource interne introuvable."


class ApplicationStateError(CompanyError):
    """CompanyApplication type or status forbids the requested review action (§7.1, §7.2)."""

    status_code = 409
    code = "INVALID_APPLICATION_STATE"
    detail = "Le type ou le statut du dossier ne permet pas cette action."


class InvalidCompanyTransitionError(CompanyError):
    """Requested Company status transition violates the §7.2 lifecycle state machine."""

    status_code = 409
    code = "INVALID_COMPANY_TRANSITION"
    detail = "Cette transition de statut d'entreprise n'est pas autorisée."


