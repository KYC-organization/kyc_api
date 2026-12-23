"""Exceptions métier typées de l'application de facturation B2B SikaID."""


class BillingError(Exception):
    """Exception de base du domaine facturation avec code structuré et statut HTTP."""

    default_code = "BILLING_ERROR"
    default_message = "Erreur lors du traitement de la facturation."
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


class BillingValidationError(BillingError):
    """Paramètre, période, montant ou règle tarifaire invalide."""

    default_code = "INVALID_BILLING_PARAMETER"
    default_message = "Paramètre de facturation invalide."
    http_status = 400


class BillingOverpaymentError(BillingValidationError):
    """Règlement refusé car le total payé dépasserait le montant TTC de la facture."""

    default_code = "INVOICE_OVERPAYMENT"
    default_message = "Le montant du règlement dépasse le solde restant dû."
    http_status = 400


class BillingNotFoundError(BillingError):
    """Ressource de facturation introuvable dans le périmètre autorisé."""

    default_code = "BILLING_RESOURCE_NOT_FOUND"
    default_message = "Ressource de facturation introuvable."
    http_status = 404


class BillingConflictError(BillingError):
    """Conflit de chevauchement tarifaire, de transition de statut ou de doublon de facture."""

    default_code = "BILLING_CONFLICT"
    default_message = "Conflit détecté sur l'état de facturation."
    http_status = 409


class BillingImmutabilityError(BillingConflictError):
    """Tentative interdite de modification ou suppression d'un enregistrement figé."""

    default_code = "BILLING_IMMUTABLE_RECORD"
    default_message = "Cet enregistrement de facturation est immuable."
    http_status = 409
