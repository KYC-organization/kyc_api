"""Domain exceptions for B2B API key lifecycle services."""


class APIKeyServiceError(Exception):
    """Base structured domain error raised by API key services."""

    default_code = "API_KEY_ERROR"
    default_status_code = 400

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        status_code: int | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code or self.default_code
        self.status_code = status_code or self.default_status_code


class ConflictingExpirationParametersError(APIKeyServiceError):
    """Raised when both ttl_days and expires_at are provided simultaneously."""

    default_code = "CONFLICTING_EXPIRATION_PARAMETERS"
    default_status_code = 400


class InvalidAPIKeyParametersError(APIKeyServiceError):
    """Raised when API key inputs violate domain validation rules."""

    default_code = "INVALID_API_KEY_PARAMETERS"
    default_status_code = 400


class APIKeyOperationForbiddenError(APIKeyServiceError):
    """Raised when company status or actor role forbids the API key operation."""

    default_code = "API_KEY_OPERATION_FORBIDDEN"
    default_status_code = 403


class APIKeyNotFoundError(APIKeyServiceError):
    """Raised when the targeted API key does not exist inside the company."""

    default_code = "API_KEY_NOT_FOUND"
    default_status_code = 404


class APIKeyAlreadyInactiveError(APIKeyServiceError):
    """Raised when rotating or revoking a key that is already revoked or expired."""

    default_code = "API_KEY_ALREADY_INACTIVE"
    default_status_code = 409


class APIKeyPrefixGenerationError(APIKeyServiceError):
    """Raised when bounded prefix collision retries are exhausted."""

    default_code = "API_KEY_PREFIX_COLLISION"
    default_status_code = 500


class APIKeyPepperConfigurationError(APIKeyServiceError):
    """Raised when the requested API key HMAC pepper version is missing or invalid."""

    default_code = "API_KEY_PEPPER_NOT_CONFIGURED"
    default_status_code = 500
