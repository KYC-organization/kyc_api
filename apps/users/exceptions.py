"""Domain exceptions for MFA lifecycle and pre-authentication challenges (§3.4–§3.6)."""

from typing import Any


class MFAError(Exception):
    """Base domain error carrying an HTTP status, stable error code, and message."""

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
        """Build the JSON error response payload."""
        return {"code": self.code, "detail": self.detail, **self.extra}


class PreAuthExpiredError(MFAError):
    """Pre-authentication challenge is expired or no longer present in Redis."""

    status_code = 401
    code = "PREAUTH_EXPIRED"
    detail = "Le challenge pré-authentification a expiré. Veuillez vous reconnecter."
    clear_preauth_cookie = True


class PreAuthInvalidError(MFAError):
    """Pre-authentication challenge is invalid, mismatched, or bound to a stale nonce."""

    status_code = 401
    code = "PREAUTH_INVALID"
    detail = "Challenge pré-authentification invalide."
    clear_preauth_cookie = True


class PreAuthAlreadyUsedError(MFAError):
    """Pre-authentication challenge was already durably consumed in PostgreSQL."""

    status_code = 401
    code = "PREAUTH_ALREADY_USED"
    detail = "Ce challenge pré-authentification a déjà été utilisé."
    clear_preauth_cookie = True


class SessionInvalidError(MFAError):
    """Session auth hash no longer matches the user's current session_nonce/password."""

    status_code = 401
    code = "SESSION_EXPIRED"
    detail = "Votre session n'est plus valide."


class InvalidCredentialsError(MFAError):
    """Current password verification failed."""

    status_code = 401
    code = "INVALID_CREDENTIALS"
    detail = "Identifiants invalides."


class InvalidMFACodeError(MFAError):
    """Provided TOTP or recovery code is invalid or replayed."""

    status_code = 401
    code = "INVALID_MFA_CODE"
    detail = "Code MFA invalide."


class MFAMandatoryCannotDisableError(MFAError):
    """User holds a role requiring mandatory MFA and cannot disable it."""

    status_code = 403
    code = "MFA_MANDATORY_CANNOT_DISABLE"
    detail = "Le MFA est obligatoire pour votre compte et ne peut pas être désactivé."


class MFAAlreadyEnabledError(MFAError):
    """User already has an enabled MFA configuration."""

    status_code = 409
    code = "MFA_ALREADY_ENABLED"
    detail = "Le MFA est déjà activé sur ce compte."


class MFANotPendingError(MFAError):
    """User has no pending MFA enrollment to confirm."""

    status_code = 409
    code = "MFA_NOT_PENDING"
    detail = "Aucun enrôlement MFA en attente."


class MFANotEnabledError(MFAError):
    """User does not have an enabled MFA configuration."""

    status_code = 409
    code = "MFA_NOT_ENABLED"
    detail = "Le MFA n'est pas activé sur ce compte."


class MFALockedError(MFAError):
    """MFA verification is temporarily locked in PostgreSQL after repeated failures."""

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
    """Email verification or password reset token is invalid, revoked, used, or expired."""

    status_code = 400
    code = "INVALID_OR_EXPIRED_TOKEN"
    detail = "Le lien est invalide ou a expiré."


class PasswordValidationError(MFAError):
    """Password failed Django's configured password validators."""

    status_code = 400
    code = "INVALID_PASSWORD"
    detail = "Le mot de passe ne respecte pas la politique de sécurité."

    def __init__(self, messages: list[str]) -> None:
        super().__init__(extra={"errors": messages})
