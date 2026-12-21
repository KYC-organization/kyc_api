"""Domain exceptions for verification input validation, tenant scoping, and private storage."""


class VerificationError(Exception):
    """Base domain exception with a stable machine-readable error code."""

    default_code = "VERIFICATION_ERROR"
    default_message = "Erreur lors du traitement de la vérification."
    http_status = 400

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        http_status: int | None = None,
    ) -> None:
        self.code = code or self.default_code
        self.message = message or self.default_message
        if http_status is not None:
            self.http_status = http_status
        super().__init__(self.message)


class VerificationNotFoundError(VerificationError):
    """Raised when a verification or document does not exist in the caller's tenant scope."""

    default_code = "VERIFICATION_NOT_FOUND"
    default_message = "Vérification introuvable."
    http_status = 404


class VerificationValidationError(VerificationError):
    """Raised when verification metadata or an uploaded document fails security validation."""

    default_code = "INVALID_VERIFICATION_INPUT"
    default_message = "Les données ou le document fourni sont invalides."
    http_status = 400


class PrivateStorageError(VerificationError):
    """Raised when private document storage configuration, path safety, or I/O fails."""

    default_code = "PRIVATE_STORAGE_ERROR"
    default_message = "Erreur de stockage privé du document."
    http_status = 500


class VerificationPayloadTooLargeError(VerificationError):
    """Levée lorsque la requête ou un document dépasse la limite de taille autorisée."""

    default_code = "PAYLOAD_TOO_LARGE"
    default_message = "La taille de la requête dépasse la limite autorisée."
    http_status = 413
