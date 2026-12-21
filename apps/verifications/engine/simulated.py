"""Moteur documentaire simulé déterministe sans OCR ni IA (Phase 4)."""

from apps.verifications.engine.base import EngineProcessingResult, PermanentProcessingError


class SimulatedDocumentEngine:
    """Implémentation simulée du contrat moteur pour valider le pipeline asynchrone.

    Explicitement marquée comme simulation (`is_simulated=True`), sans aucun appel OCR,
    IA ni réseau externe, et sans inspecter le contenu image au-delà de la présence
    non vide exigée par le contrat.
    """

    engine_name = "simulated_mvp"
    is_simulated = True

    def process_document(
        self,
        front_image: bytes,
        back_image: bytes | None = None,
        document_type: str = "national_id",
        country: str = "TG",
    ) -> EngineProcessingResult:
        """Retourne un résultat simulé déterministe après contrôle minimal du contrat."""
        if not front_image:
            raise PermanentProcessingError(
                "Image recto vide fournie au moteur.",
                code="MISSING_REQUIRED_DOCUMENTS",
            )
        if document_type == "national_id" and not back_image:
            raise PermanentProcessingError(
                "Image verso vide fournie au moteur.",
                code="MISSING_REQUIRED_DOCUMENTS",
            )
        return EngineProcessingResult(
            extracted_data={},
            quality={"simulated": True, "document_type": document_type, "country": country},
            errors=[],
            engine_name=self.engine_name,
            is_simulated=True,
        )
