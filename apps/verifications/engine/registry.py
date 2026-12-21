"""Fabrique de sélection du moteur documentaire actif à partir de la configuration."""

from django.conf import settings

from apps.verifications.engine.base import DocumentProcessingEngine, EngineConfigurationError
from apps.verifications.engine.simulated import SimulatedDocumentEngine


def get_document_processing_engine() -> DocumentProcessingEngine:
    """Retourne l'instance de moteur documentaire configurée par VERIFICATION_ENGINE."""
    configured = str(getattr(settings, "VERIFICATION_ENGINE", "simulated")).strip().lower()
    if configured == "simulated":
        return SimulatedDocumentEngine()
    raise EngineConfigurationError(
        f"Moteur documentaire non pris en charge : {configured!r}."
    )
