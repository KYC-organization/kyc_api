"""Contrat du moteur documentaire et moteur simulé déterministe (Phase 4)."""

from apps.verifications.engine.base import (
    DocumentProcessingEngine,
    EngineConfigurationError,
    EngineProcessingResult,
    PermanentProcessingError,
    TransientProcessingError,
)
from apps.verifications.engine.registry import get_document_processing_engine
from apps.verifications.engine.simulated import SimulatedDocumentEngine

__all__ = [
    "DocumentProcessingEngine",
    "EngineConfigurationError",
    "EngineProcessingResult",
    "PermanentProcessingError",
    "SimulatedDocumentEngine",
    "TransientProcessingError",
    "get_document_processing_engine",
]
