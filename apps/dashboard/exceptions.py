"""Exceptions métier typées de l'application Dashboard client."""


class DashboardError(Exception):
    """Exception de base du domaine Dashboard avec code structuré et statut HTTP."""

    default_code = "DASHBOARD_ERROR"
    default_message = "Erreur lors du traitement de la requête Dashboard."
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


class DashboardValidationError(DashboardError):
    """Paramètre de filtre, période ou format d'export invalide sur le Dashboard."""

    default_code = "INVALID_DASHBOARD_PARAMETER"
    default_message = "Paramètre de requête Dashboard invalide."
    http_status = 400


class DashboardExportLimitError(DashboardError):
    """Le volume demandé pour un export dépasse le plafond strict autorisé."""

    default_code = "EXPORT_LIMIT_EXCEEDED"
    default_message = "Le volume de données dépasse la limite maximale d'export autorisée."
    http_status = 400


class DashboardNotFoundError(DashboardError):
    """Ressource introuvable dans le périmètre strict de l'entreprise courante."""

    default_code = "DASHBOARD_RESOURCE_NOT_FOUND"
    default_message = "Ressource introuvable pour cette entreprise."
    http_status = 404
