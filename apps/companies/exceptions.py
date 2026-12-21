"""Exceptions métier pour l'onboarding d'entreprise et les opérations RBAC tenant."""

from typing import Any


class CompanyError(Exception):
    """Erreur métier de base pour les opérations sur le cycle de vie des entreprises."""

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
        """Construit le corps JSON de la réponse d'erreur."""
        return {"code": self.code, "detail": self.detail, **self.extra}


class EmailNotVerifiedError(CompanyError):
    """L'utilisateur doit vérifier son adresse email avant de soumettre un dossier d'onboarding."""

    status_code = 403
    code = "EMAIL_NOT_VERIFIED"
    detail = "Vous devez vérifier votre adresse email avant de créer une entreprise."


class OnboardingSessionInvalidError(CompanyError):
    """Le hash d'authentification de session n'est plus valide après verrouillage de User."""

    status_code = 401
    code = "SESSION_EXPIRED"
    detail = "Votre session n'est plus valide."


class SlugGenerationError(CompanyError):
    """Impossible d'allouer un slug d'entreprise unique dans la limite de tentatives autorisée."""

    status_code = 500
    code = "SLUG_GENERATION_FAILED"
    detail = "Impossible de générer un identifiant unique pour cette entreprise."


class TenantAccessDeniedError(CompanyError):
    """Erreur 403 uniforme si l'adhésion, l'entreprise ou la permission RBAC manque."""

    status_code = 403
    code = "TENANT_ACCESS_DENIED"
    detail = "Vous n'avez pas accès à cette ressource."


class TenantMFARequiredError(CompanyError):
    """Le MFA obligatoire est activé ou requis pour l'acteur mais non vérifié dans la session."""

    status_code = 403
    code = "MFA_REQUIRED"
    detail = "La vérification MFA est requise pour accéder à cette ressource."


class CompanyStatusForbiddenError(CompanyError):
    """Le statut actuel de l'entreprise interdit l'opération demandée."""

    status_code = 403
    code = "COMPANY_STATUS_FORBIDDEN"
    detail = "Le statut actuel de l'entreprise ne permet pas cette opération."


class CompanyClosedError(CompanyStatusForbiddenError):
    """Opération définitivement interdite sur une entreprise fermée (§7.2)."""

    status_code = 403
    code = "COMPANY_CLOSED"
    detail = "Cette entreprise est définitivement fermée."


class CompanyAlreadyClosedError(CompanyError):
    """Levée lors d'une tentative de fermeture d'une entreprise déjà fermée."""

    status_code = 409
    code = "COMPANY_ALREADY_CLOSED"
    detail = "Cette entreprise est déjà fermée."


class RoleEscalationError(CompanyError):
    """L'acteur a tenté d'attribuer ou de créer des privilèges supérieurs aux siens (§5.2)."""

    status_code = 403
    code = "ROLE_ESCALATION_FORBIDDEN"
    detail = "Vous ne pouvez pas attribuer ou gérer des privilèges supérieurs aux vôtres."


class ProtectedRoleError(CompanyError):
    """Les rôles système ou protégés ne peuvent ni être modifiés ni être supprimés."""

    status_code = 403
    code = "PROTECTED_ROLE"
    detail = "Les rôles système protégés ne peuvent pas être modifiés ou supprimés."


class RoleInUseError(CompanyError):
    """Un rôle personnalisé ne peut pas être supprimé tant qu'il est référencé."""

    status_code = 409
    code = "ROLE_IN_USE"
    detail = "Ce rôle est encore utilisé par un membre ou une invitation."


class RoleNameConflictError(CompanyError):
    """Nom de rôle en doublon (insensible à la casse) au sein de la même entreprise."""

    status_code = 409
    code = "ROLE_NAME_ALREADY_EXISTS"
    detail = "Un rôle portant ce nom existe déjà dans cette entreprise."


class TenantResourceNotFoundError(CompanyError):
    """L'adhésion, l'invitation ou le rôle ciblé n'existe pas dans cette entreprise."""

    status_code = 404
    code = "TENANT_RESOURCE_NOT_FOUND"
    detail = "Ressource introuvable dans cette entreprise."


class LastOwnerProtectedError(CompanyError):
    """L'entreprise doit toujours conserver au moins un Owner actif (§5.5)."""

    status_code = 409
    code = "LAST_OWNER_PROTECTED"
    detail = "L'entreprise doit conserver au moins un Owner actif."


class TargetAlreadyOwnerError(CompanyError):
    """Le membre cible du transfert de propriété détient déjà le rôle Owner (§5.5)."""

    status_code = 409
    code = "TARGET_ALREADY_OWNER"
    detail = "Le membre cible possède déjà le rôle Owner."


class InvalidOwnershipTransferError(CompanyError):
    """Paramètres de transfert de propriété invalides (ex. auto-transfert ou rôle invalide)."""

    status_code = 400
    code = "INVALID_OWNERSHIP_TRANSFER"
    detail = "Les paramètres du transfert de propriété sont invalides."


class MemberAlreadyExistsError(CompanyError):
    """L'utilisateur détient déjà une adhésion non retirée dans cette entreprise."""

    status_code = 409
    code = "MEMBER_ALREADY_EXISTS"
    detail = "Cet utilisateur est déjà membre de cette entreprise."


class MemberAlreadyRemovedError(CompanyError):
    """L'adhésion est déjà à l'état retiré (removed)."""

    status_code = 409
    code = "MEMBER_ALREADY_REMOVED"
    detail = "Ce membre a déjà été retiré de l'entreprise."


class InvitationConflictError(CompanyError):
    """Invitation en attente en doublon ou transition de statut d'invitation invalide."""

    status_code = 409
    code = "INVITATION_CONFLICT"
    detail = "Une invitation active existe déjà ou son statut ne permet pas cette action."


class InvalidInvitationTokenError(CompanyError):
    """Le jeton d'invitation est invalide, expiré, révoqué ou déjà accepté."""

    status_code = 400
    code = "INVALID_OR_EXPIRED_INVITATION"
    detail = "Le lien d'invitation est invalide ou expiré."


class InvitationEmailMismatchError(CompanyError):
    """L'adresse email de l'utilisateur authentifié ne correspond pas à celle de l'invitation."""

    status_code = 403
    code = "INVITATION_EMAIL_MISMATCH"
    detail = "Cette invitation ne correspond pas à votre adresse email."


class InternalAccessDeniedError(CompanyError):
    """Affectation interne active, cohérence du flag ou permission interne manquante."""

    status_code = 403
    code = "INTERNAL_ACCESS_DENIED"
    detail = "Accès réservé au personnel interne autorisé de SikaID."


class LastInternalSuperAdminError(CompanyError):
    """La plateforme doit toujours conserver au moins un internal_super_admin actif (§5.3)."""

    status_code = 409
    code = "LAST_INTERNAL_SUPER_ADMIN"
    detail = "La plateforme doit conserver au moins un internal_super_admin actif."


class SelfInternalRoleMutationError(CompanyError):
    """Un membre interne ne peut pas attribuer, changer, suspendre ou révoquer son rôle (§5.3)."""

    status_code = 403
    code = "SELF_INTERNAL_MUTATION_FORBIDDEN"
    detail = "Vous ne pouvez pas modifier votre propre rôle interne."


class InternalRoleConflictError(CompanyError):
    """État invalide ou doublon d'InternalRoleAssignment non révoqué (§5.3)."""

    status_code = 409
    code = "INTERNAL_ROLE_CONFLICT"
    detail = "L'état actuel de l'affectation interne ne permet pas cette opération."


class InternalResourceNotFoundError(CompanyError):
    """L'utilisateur, le rôle interne, l'entreprise ou le dossier ciblé n'existe pas."""

    status_code = 404
    code = "INTERNAL_RESOURCE_NOT_FOUND"
    detail = "Ressource interne introuvable."


class ApplicationStateError(CompanyError):
    """Le type ou le statut du dossier interdit l'action de revue demandée (§7.1, §7.2)."""

    status_code = 409
    code = "INVALID_APPLICATION_STATE"
    detail = "Le type ou le statut du dossier ne permet pas cette action."


class InvalidCompanyTransitionError(CompanyError):
    """La transition de statut demandée viole la machine à états du cycle de vie (§7.2)."""

    status_code = 409
    code = "INVALID_COMPANY_TRANSITION"
    detail = "Cette transition de statut d'entreprise n'est pas autorisée."


