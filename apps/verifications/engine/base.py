"""Contrat stable v1.0 d'intégration des moteurs documentaires (Cahier des charges v2.2 §4)."""

import math
from dataclasses import dataclass, field
from typing import Any, Protocol

ENGINE_CONTRACT_VERSION = "1.0"
SUPPORTED_ENGINE_CONTRACT_VERSIONS: frozenset[str] = frozenset({ENGINE_CONTRACT_VERSION})
ERROR_ENGINE_CONTRACT_MISMATCH = "ENGINE_CONTRACT_MISMATCH"

# Liste blanche stricte des clés autorisées dans Verification.engine_metadata (zéro PII).
ENGINE_METADATA_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "engine_name",
        "engine_version",
        "contract_version",
        "is_simulated",
        "mrz_checksums_valid",
    }
)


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
class EngineFieldValue:
    """Champ individuel extrait par le moteur avec score de confiance borné dans [0, 1]."""

    value: str | None = None
    confidence: float | None = None
    source: str = "front"

    def __repr__(self) -> str:
        # Masque systématiquement la valeur extraite pour prévenir toute fuite dans les traces.
        has_value = self.value is not None
        return (
            f"EngineFieldValue(has_value={has_value}, "
            f"confidence={self.confidence!r}, source={self.source!r})"
        )


@dataclass(frozen=True)
class EngineMRZChecksums:
    """Résultats des sommes de contrôle ICAO 9303 annoncés par le moteur pour la MRZ."""

    document_number_valid: bool | None = None
    date_of_birth_valid: bool | None = None
    expiry_date_valid: bool | None = None
    composite_valid: bool | None = None
    all_valid: bool | None = None


@dataclass(frozen=True)
class EngineMRZBlock:
    """Bloc MRZ extrait du verso (3 lignes TD1 pour CNI togolaise), jamais persisté ni loggé."""

    format: str = "TD1"
    lines: tuple[str, ...] = ()
    checksums: EngineMRZChecksums = field(default_factory=EngineMRZChecksums)

    def __repr__(self) -> str:
        # Ne jamais exposer les lignes MRZ brutes dans une représentation texte ou une trace.
        return (
            f"EngineMRZBlock(format={self.format!r}, lines_count={len(self.lines)}, "
            f"checksums={self.checksums!r})"
        )


@dataclass(frozen=True)
class EngineProcessingResult:
    """Résultat structuré conforme au contrat moteur v1.0 (jamais persisté ni loggé).

    Les champs sensibles (`fields`, `mrz`, `extracted_data`) sont consommés uniquement
    en mémoire pour calculer les verdicts de comparaison puis libérés immédiatement.
    """

    contract_version: str = ENGINE_CONTRACT_VERSION
    fields: dict[str, EngineFieldValue] = field(default_factory=dict)
    mrz: EngineMRZBlock | None = None
    extracted_data: dict[str, Any] = field(default_factory=dict)
    quality: dict[str, Any] = field(default_factory=dict)
    errors: list[dict[str, Any]] = field(default_factory=list)
    engine_name: str = ""
    engine_version: str = ""
    is_simulated: bool = False

    def __repr__(self) -> str:
        return (
            f"EngineProcessingResult(contract_version={self.contract_version!r}, "
            f"engine_name={self.engine_name!r}, is_simulated={self.is_simulated!r}, "
            f"fields_count={len(self.fields)}, has_mrz={self.mrz is not None}, "
            f"errors_count={len(self.errors)})"
        )


def validate_engine_result_contract(result: EngineProcessingResult) -> None:
    """Vérifie la version du contrat moteur et les bornes de confiance [0.0, 1.0]."""
    version = getattr(result, "contract_version", "")
    if version not in SUPPORTED_ENGINE_CONTRACT_VERSIONS:
        raise PermanentProcessingError(
            "Version du contrat moteur non prise en charge.",
            code=ERROR_ENGINE_CONTRACT_MISMATCH,
        )

    for field_item in result.fields.values():
        conf = field_item.confidence
        if conf is None:
            continue
        if isinstance(conf, bool) or not isinstance(conf, (int, float)):
            raise PermanentProcessingError(
                "Score de confiance moteur invalide.",
                code=ERROR_ENGINE_CONTRACT_MISMATCH,
            )
        if not math.isfinite(conf) or conf < 0.0 or conf > 1.0:
            raise PermanentProcessingError(
                "Score de confiance moteur hors de l'intervalle [0, 1].",
                code=ERROR_ENGINE_CONTRACT_MISMATCH,
            )


def validate_engine_metadata_whitelist(metadata: dict[str, Any]) -> dict[str, Any]:
    """Vérifie strictement que engine_metadata ne contient que les clés autorisées."""
    if not isinstance(metadata, dict):
        raise ValueError("engine_metadata doit être un dictionnaire.")
    forbidden_keys = set(metadata.keys()) - ENGINE_METADATA_ALLOWED_KEYS
    if forbidden_keys:
        sorted_keys = ", ".join(sorted(forbidden_keys))
        raise ValueError(f"Clés non autorisées dans engine_metadata : {sorted_keys}.")
    return dict(metadata)


def build_safe_engine_metadata(
    result: EngineProcessingResult,
    *,
    mrz_checksums_valid: bool | None,
) -> dict[str, Any]:
    """Construit un dictionnaire engine_metadata strictement conforme à la liste blanche."""
    metadata: dict[str, Any] = {
        "engine_name": str(result.engine_name or ""),
        "engine_version": str(result.engine_version or ""),
        "contract_version": str(result.contract_version or ""),
        "is_simulated": bool(result.is_simulated),
        "mrz_checksums_valid": mrz_checksums_valid,
    }
    return validate_engine_metadata_whitelist(metadata)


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
        *,
        front_content_type: str | None = None,
        back_content_type: str | None = None,
    ) -> EngineProcessingResult:
        """Traite un document d'identité (octets originaux + content_type) sans ré-encodage."""
        ...
