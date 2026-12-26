"""Exceptions métier pour les services de cycle de vie des clés API B2B."""


class APIKeyServiceError(Exception):
    """Erreur métier structurée de base levée par les services de clés API."""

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
    """Levée lorsque ttl_days et expires_at sont fournis simultanément."""

    default_code = "CONFLICTING_EXPIRATION_PARAMETERS"
    default_status_code = 400


class InvalidAPIKeyParametersError(APIKeyServiceError):
    """Levée lorsque les paramètres d'une clé API violent les règles de validation métier."""

    default_code = "INVALID_API_KEY_PARAMETERS"
    default_status_code = 400


class APIKeyOperationForbiddenError(APIKeyServiceError):
    """Levée lorsque le statut de l'entreprise ou le rôle de l'acteur interdit l'opération."""

    default_code = "API_KEY_OPERATION_FORBIDDEN"
    default_status_code = 403


class APIKeyNotFoundError(APIKeyServiceError):
    """Levée lorsque la clé API ciblée n'existe pas dans l'entreprise."""

    default_code = "API_KEY_NOT_FOUND"
    default_status_code = 404


class APIKeyAlreadyInactiveError(APIKeyServiceError):
    """Levée lors de la rotation ou révocation d'une clé déjà révoquée ou expirée."""

    default_code = "API_KEY_ALREADY_INACTIVE"
    default_status_code = 409


class APIKeyLimitExceededError(APIKeyServiceError):
    """Levée lorsque le plafond de clés API actives par environnement est atteint."""

    default_code = "API_KEY_LIMIT_EXCEEDED"
    default_status_code = 409


class APIKeyAlreadyRotatedError(APIKeyServiceError):
    """Levée lors de la rotation d'une clé déjà remplacée en période de grâce."""

    default_code = "API_KEY_ALREADY_ROTATED"
    default_status_code = 409


class APIKeyGraceLimitExceededError(APIKeyServiceError):
    """Levée lorsque le plafond de clés API actives en période de grâce est atteint."""

    default_code = "API_KEY_GRACE_LIMIT_EXCEEDED"
    default_status_code = 409


class APIKeyPrefixGenerationError(APIKeyServiceError):
    """Levée lorsque les tentatives bornées de résolution de collision de préfixe sont épuisées."""

    default_code = "API_KEY_PREFIX_COLLISION"
    default_status_code = 500


class APIKeyPepperConfigurationError(APIKeyServiceError):
    """Levée lorsque la version de pepper HMAC demandée est absente ou invalide."""

    default_code = "API_KEY_PEPPER_NOT_CONFIGURED"
    default_status_code = 500
