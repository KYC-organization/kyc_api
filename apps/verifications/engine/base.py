"""Contrat stable d'intégration des moteurs documentaires (Cahier des charges v2.2 §4)."""

from dataclasses import dataclass, field
from typing import Any, Protocol


class EngineConfigurationError(Exception):
    """Levée lorsque le moteur documentaire configuré est inconnu ou invalide."""


class TransientProcessingError(Exception):
    """Erreur technique temporaire autorisant une reprise ultérieure (retry borné)."""

    def __init__(self, message: str = "Erreur temporaire du moteur.", *, code: str = "") -> None:
        self.code = code or "PROCESSING_TRANSIENT_ERROR"
        super().__init__(message)


class PermanentProcessingError(Exception):
    """Erreur définitive ne devant pas être retentée automatiquement."""

    def __init__(
        self,
        message: str = "Erreur définitive de traitement.",
        *,
        code: str = "",
    ) -> None:
        self.code = code or "PROCESSING_ENGINE_ERROR"
        super().__init__(message)


@dataclass(frozen=True)
class EngineProcessingResult:
    """Résultat structuré conforme au contrat moteur (extracted_data, quality, errors).

    En Phase 4, ce résultat n'est ni persisté, ni loggé, ni mis en cache tant que la
    Phase 5 n'a pas défini le stockage chiffré des données extraites.
    """

    extracted_data: dict[str, Any] = field(default_factory=dict)
    quality: dict[str, Any] = field(default_factory=dict)
    errors: list[dict[str, str]] = field(default_factory=list)
    engine_name: str = ""
    is_simulated: bool = False


class DocumentProcessingEngine(Protocol):
    """Interface stable imposée à tout moteur documentaire (simulé ou OCR réel)."""

    engine_name: str
    is_simulated: bool

    def process_document(
        self,
        front_image: bytes,
        back_image: bytes | None = None,
        document_type: str = "national_id",
        country: str = "TG",
    ) -> EngineProcessingResult:
        """Traite un document d'identité et retourne un EngineProcessingResult structuré."""
        ...
