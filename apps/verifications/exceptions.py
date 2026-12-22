"""Exceptions métier pour la validation, le cloisonnement tenant et le stockage privé."""


class VerificationError(Exception):
    """Exception métier de base portant un code d'erreur stable exploitable par machine."""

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
    """Levée lorsqu'une vérification ou un document est introuvable dans le périmètre tenant."""

    default_code = "VERIFICATION_NOT_FOUND"
    default_message = "Vérification introuvable."
    http_status = 404


class VerificationValidationError(VerificationError):
    """Levée lorsque les métadonnées ou le document envoyé échouent à la validation sécurité."""

    default_code = "INVALID_VERIFICATION_INPUT"
    default_message = "Les données ou le document fourni sont invalides."
    http_status = 400


class PrivateStorageError(VerificationError):
    """Levée en cas d'erreur de configuration, de sûreté de chemin ou d'E/S du stockage privé."""

    default_code = "PRIVATE_STORAGE_ERROR"
    default_message = "Erreur de stockage privé du document."
    http_status = 500


class VerificationPayloadTooLargeError(VerificationError):
    """Levée lorsque la requête ou un document dépasse la limite de taille autorisée."""

    default_code = "PAYLOAD_TOO_LARGE"
    default_message = "La taille de la requête dépasse la limite autorisée."
    http_status = 413
