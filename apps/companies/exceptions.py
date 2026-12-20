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
