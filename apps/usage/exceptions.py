"""Exceptions métier typées de l'application de consommation (usage)."""


class UsageError(Exception):
    """Exception de base du domaine consommation avec code structuré et statut HTTP."""

    default_code = "USAGE_ERROR"
    default_message = "Erreur lors du traitement de la consommation."
    http_status = 400

    def __init__(
        self,
        message: str | None = None,
        *,
        code: str | None = None,
        http_status: int | None = None,
    ) -> None:
        self.message = message or self.default_message
        self.code = code or self.default_code
        if http_status is not None:
            self.http_status = http_status
        super().__init__(self.message)

    def to_payload(self) -> dict[str, str]:
        """Sérialise l'erreur métier au format JSON uniforme {code, detail}."""
        return {"code": self.code, "detail": self.message}


class UsageRecordImmutabilityError(UsageError):
    """Levée lors d'une tentative de modification ou suppression d'un UsageRecord."""

    default_code = "USAGE_RECORD_IMMUTABLE"
    default_message = "Les enregistrements de consommation sont strictement immuables."
    http_status = 409


class UsageValidationError(UsageError):
    """Paramètre de filtre ou de période invalide sur les endpoints de consommation."""

    default_code = "INVALID_USAGE_PARAMETER"
    default_message = "Paramètre de consultation de consommation invalide."
    http_status = 400


class UsageNotFoundError(UsageError):
    """Ressource de consommation introuvable dans le périmètre de l'entreprise."""

    default_code = "USAGE_RECORD_NOT_FOUND"
    default_message = "Enregistrement de consommation introuvable."
    http_status = 404
