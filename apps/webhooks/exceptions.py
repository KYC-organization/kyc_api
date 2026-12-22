"""Exceptions métier structurées de l'application webhooks (sans fuite de secret)."""


class WebhookError(Exception):
    """Erreur de base pour les opérations de configuration et livraison webhook."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "WEBHOOK_ERROR",
        http_status: int = 400,
    ) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.http_status = http_status

    def to_payload(self) -> dict[str, str]:
        """Retourne le format JSON uniforme {code, detail} exposé par l'API."""
        return {"code": self.code, "detail": self.message}


class WebhookCryptoError(WebhookError):
    """Erreur interne de chiffrement ou déchiffrement d'un secret HMAC webhook."""

    def __init__(
        self,
        message: str = "Erreur interne de chiffrement du secret webhook.",
        *,
        code: str = "WEBHOOK_CRYPTO_ERROR",
    ) -> None:
        super().__init__(message, code=code, http_status=500)


class WebhookValidationError(WebhookError):
    """Erreur de validation des entrées webhook (URL, événements, environnement)."""

    def __init__(
        self,
        message: str,
        *,
        code: str = "INVALID_WEBHOOK_INPUT",
    ) -> None:
        super().__init__(message, code=code, http_status=400)


class WebhookSSRFError(WebhookValidationError):
    """URL ou adresse réseau rejetée par la politique anti-SSRF."""

    def __init__(
        self,
        message: str = "L'URL webhook cible une adresse réseau non autorisée.",
        *,
        code: str = "WEBHOOK_URL_FORBIDDEN",
    ) -> None:
        super().__init__(message, code=code)


class WebhookNotFoundError(WebhookError):
    """Endpoint ou livraison webhook introuvable dans le périmètre tenant."""

    def __init__(
        self,
        message: str = "Ressource webhook introuvable.",
        *,
        code: str = "WEBHOOK_NOT_FOUND",
    ) -> None:
        super().__init__(message, code=code, http_status=404)


class WebhookLimitError(WebhookError):
    """Quota maximal d'endpoints webhook actifs atteint pour un environnement."""

    def __init__(
        self,
        message: str = "Le nombre maximal d'endpoints webhook actifs est atteint.",
        *,
        code: str = "WEBHOOK_LIMIT_EXCEEDED",
    ) -> None:
        super().__init__(message, code=code, http_status=409)
