"""Exceptions métier pour le cycle de vie MFA et les challenges pré-auth (§3.4–§3.6)."""

from typing import Any


class MFAError(Exception):
    """Erreur métier de base portant un statut HTTP, un code stable et un message."""

    status_code: int = 400
    code: str = "MFA_ERROR"
    detail: str = "Erreur MFA."
    clear_preauth_cookie: bool = False

    def __init__(
        self,
        detail: str | None = None,
        *,
        code: str | None = None,
        status_code: int | None = None,
        clear_preauth_cookie: bool | None = None,
        extra: dict[str, Any] | None = None,
    ) -> None:
        self.detail = detail or self.detail
        if code is not None:
            self.code = code
        if status_code is not None:
            self.status_code = status_code
        if clear_preauth_cookie is not None:
            self.clear_preauth_cookie = clear_preauth_cookie
        self.extra: dict[str, Any] = dict(extra or {})
        super().__init__(self.detail)

    def to_payload(self) -> dict[str, Any]:
        """Construit le payload JSON de réponse d'erreur."""
        return {"code": self.code, "detail": self.detail, **self.extra}


class PreAuthExpiredError(MFAError):
    """Le challenge pré-authentification a expiré ou n'est plus présent dans Redis."""

    status_code = 401
    code = "PREAUTH_EXPIRED"
    detail = "Le challenge pré-authentification a expiré. Veuillez vous reconnecter."
    clear_preauth_cookie = True


class PreAuthInvalidError(MFAError):
    """Le challenge pré-auth est invalide, incohérent ou lié à un nonce obsolète."""

    status_code = 401
    code = "PREAUTH_INVALID"
    detail = "Challenge pré-authentification invalide."
    clear_preauth_cookie = True


class PreAuthAlreadyUsedError(MFAError):
    """Le challenge pré-authentification a déjà été consommé durablement en PostgreSQL."""

    status_code = 401
    code = "PREAUTH_ALREADY_USED"
    detail = "Ce challenge pré-authentification a déjà été utilisé."
    clear_preauth_cookie = True


class SessionInvalidError(MFAError):
    """Le hash de session ne correspond plus au session_nonce ou mot de passe actuel."""

    status_code = 401
    code = "SESSION_EXPIRED"
    detail = "Votre session n'est plus valide."


class InvalidCredentialsError(MFAError):
    """La vérification du mot de passe actuel a échoué."""

    status_code = 401
    code = "INVALID_CREDENTIALS"
    detail = "Identifiants invalides."


class InvalidMFACodeError(MFAError):
    """Le code TOTP ou de secours fourni est invalide ou déjà rejoué."""

    status_code = 401
    code = "INVALID_MFA_CODE"
    detail = "Code MFA invalide."


class MFAMandatoryCannotDisableError(MFAError):
    """L'utilisateur a un rôle imposant le MFA obligatoire et ne peut le désactiver."""

    status_code = 403
    code = "MFA_MANDATORY_CANNOT_DISABLE"
    detail = "Le MFA est obligatoire pour votre compte et ne peut pas être désactivé."


class MFAAlreadyEnabledError(MFAError):
    """L'utilisateur possède déjà une configuration MFA activée."""

    status_code = 409
    code = "MFA_ALREADY_ENABLED"
    detail = "Le MFA est déjà activé sur ce compte."


class MFANotPendingError(MFAError):
    """L'utilisateur n'a aucun enrôlement MFA en attente de confirmation."""

    status_code = 409
    code = "MFA_NOT_PENDING"
    detail = "Aucun enrôlement MFA en attente."


class MFANotEnabledError(MFAError):
    """L'utilisateur ne possède pas de configuration MFA activée."""

    status_code = 409
    code = "MFA_NOT_ENABLED"
    detail = "Le MFA n'est pas activé sur ce compte."


class MFALockedError(MFAError):
    """La vérification MFA est temporairement verrouillée en PostgreSQL après échecs répétés."""

    status_code = 429
    code = "MFA_LOCKED"
    detail = "Trop de tentatives MFA échouées. Réessayez plus tard."

    def __init__(
        self,
        *,
        retry_after: int,
        clear_preauth_cookie: bool = False,
    ) -> None:
        super().__init__(
            clear_preauth_cookie=clear_preauth_cookie,
            extra={"retry_after": max(1, int(retry_after))},
        )


class InvalidAccountTokenError(MFAError):
    """Jeton de vérification email ou de reset invalide, révoqué, utilisé ou expiré."""

    status_code = 400
    code = "INVALID_OR_EXPIRED_TOKEN"
    detail = "Le lien est invalide ou a expiré."


class PasswordValidationError(MFAError):
    """Le mot de passe a échoué aux validateurs Django configurés."""

    status_code = 400
    code = "INVALID_PASSWORD"
    detail = "Le mot de passe ne respecte pas la politique de sécurité."

    def __init__(self, messages: list[str]) -> None:
        super().__init__(extra={"errors": messages})
