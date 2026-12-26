"""Exceptions métier typées de l'application d'administration interne et support."""


class InternalAdminError(Exception):
    """Exception de base du domaine administration interne avec code et statut HTTP."""

    default_code = "INTERNAL_ADMIN_ERROR"
    default_message = "Erreur lors du traitement de l'administration interne."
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
        """Sérialise l'erreur au format JSON uniforme {code, detail}."""
        return {"code": self.code, "detail": self.message}


class InternalAdminValidationError(InternalAdminError):
    """Paramètre de filtre, période, motif ou cible invalide."""

    default_code = "INVALID_INTERNAL_ADMIN_PARAMETER"
    default_message = "Paramètre d'administration interne invalide."
    http_status = 400


class InternalAdminNotFoundError(InternalAdminError):
    """Ressource interne ou support introuvable."""

    default_code = "INTERNAL_ADMIN_RESOURCE_NOT_FOUND"
    default_message = "Ressource d'administration interne introuvable."
    http_status = 404


class InternalAdminConflictError(InternalAdminError):
    """Conflit d'état lors d'une opération d'administration ou de rejeu support."""

    default_code = "INTERNAL_ADMIN_CONFLICT"
    default_message = "Conflit détecté sur l'état de la ressource."
    http_status = 409


class InternalAdminImmutabilityError(InternalAdminConflictError):
    """Tentative interdite de modification ou suppression d'un enregistrement append-only."""

    default_code = "INTERNAL_ADMIN_IMMUTABLE_RECORD"
    default_message = "Cet enregistrement de support interne est immuable."
    http_status = 409
