"""Comparaison déterministe champ par champ entre declared_data et sortie moteur v1.0."""

from dataclasses import dataclass
from typing import Any

from django.conf import settings

from apps.verifications.engine.base import (
    EngineFieldValue,
    EngineProcessingResult,
    build_safe_engine_metadata,
    validate_engine_result_contract,
)
from apps.verifications.matching.mrz import evaluate_front_mrz_consistency
from apps.verifications.matching.normalization import (
    levenshtein_distance,
    normalize_document_number,
    normalize_iso_date,
    normalize_sex,
    normalize_text,
    tokenize_name,
)

REQUIRED_DECLARED_FIELDS: tuple[str, ...] = (
    "last_name",
    "first_names",
    "date_of_birth",
    "document_number",
)
OPTIONAL_DECLARED_FIELDS: tuple[str, ...] = (
    "expiry_date",
    "sex",
    "place_of_birth",
)
ALL_DECLARED_FIELDS: tuple[str, ...] = REQUIRED_DECLARED_FIELDS + OPTIONAL_DECLARED_FIELDS

# Mapping champ déclaré -> champ moteur recto correspondant.
# Le numéro déclaré est comparé EXCLUSIVEMENT à front_document_number (jamais mrz_document_number).
DECLARED_TO_ENGINE_FIELD: dict[str, str] = {
    "last_name": "last_name",
    "first_names": "first_names",
    "date_of_birth": "date_of_birth",
    "document_number": "front_document_number",
    "expiry_date": "expiry_date",
    "sex": "sex",
    "place_of_birth": "place_of_birth",
}

VERDICT_MATCH = "match"
VERDICT_MISMATCH = "mismatch"
VERDICT_INCONCLUSIVE = "inconclusive"
VERDICT_NOT_PROVIDED = "not_provided"

REASON_EXACT_MATCH = "EXACT_MATCH"
REASON_NORMALIZED_MATCH = "NORMALIZED_MATCH"
REASON_TOKEN_ORDER_MATCH = "TOKEN_ORDER_MATCH"
REASON_TOLERATED_MATCH = "TOLERATED_MATCH"
REASON_VALUE_MISMATCH = "VALUE_MISMATCH"
REASON_NOT_PROVIDED = "NOT_PROVIDED"
REASON_UNREADABLE_FIELD = "UNREADABLE_FIELD"
REASON_LOW_CONFIDENCE = "LOW_CONFIDENCE"

_STRICT_CONFIDENCE_FIELDS: frozenset[str] = frozenset(
    {"document_number", "date_of_birth", "expiry_date"}
)
_NAME_TOLERANT_FIELDS: frozenset[str] = frozenset({"last_name", "first_names"})


@dataclass(frozen=True)
class MatchingConfig:
    """Seuils de confiance et tolérance typographique configurables pour la comparaison."""

    min_confidence_strict: float = 0.85
    min_confidence_text: float = 0.80
    # 0 = égalité stricte après normalisation/ordre ; >= 1 = distance max sur noms longs.
    name_max_edit_distance: int = 1
    name_min_length_for_tolerance: int = 6


@dataclass(frozen=True)
class FieldVerdict:
    """Verdict non sensible pour un champ individuel (aucune valeur extraite ni déclarée)."""

    status: str
    reason: str
    required: bool

    def to_dict(self) -> dict[str, Any]:
        """Sérialise le verdict en dictionnaire JSON sûr."""
        return {
            "status": self.status,
            "reason": self.reason,
            "required": self.required,
        }


@dataclass(frozen=True)
class ComparisonOutcome:
    """Résultat complet et non-PII de la comparaison pour persistance sur Verification."""

    overall_result: str
    field_verdicts: dict[str, FieldVerdict]
    engine_metadata: dict[str, Any]

    def serialize_field_verdicts(self) -> dict[str, dict[str, Any]]:
        """Retourne le dictionnaire JSON prêt à persister dans Verification.field_verdicts."""
        return {name: verdict.to_dict() for name, verdict in self.field_verdicts.items()}

    def count_verdict_statuses(self) -> dict[str, int]:
        """Compte les verdicts par statut pour la journalisation AuditLog sans PII."""
        counts = {
            "match_count": 0,
            "mismatch_count": 0,
            "inconclusive_count": 0,
            "not_provided_count": 0,
        }
        for verdict in self.field_verdicts.values():
            key = f"{verdict.status}_count"
            if key in counts:
                counts[key] += 1
        return counts


def get_matching_config() -> MatchingConfig:
    """Charge la configuration de comparaison depuis les paramètres Django."""
    return MatchingConfig(
        min_confidence_strict=float(
            getattr(settings, "VERIFICATION_MATCH_MIN_CONFIDENCE_STRICT", 0.85)
        ),
        min_confidence_text=float(
            getattr(settings, "VERIFICATION_MATCH_MIN_CONFIDENCE_TEXT", 0.80)
        ),
        name_max_edit_distance=max(
            0,
            int(getattr(settings, "VERIFICATION_NAME_MAX_EDIT_DISTANCE", 1)),
        ),
        name_min_length_for_tolerance=max(
            1,
            int(getattr(settings, "VERIFICATION_NAME_MIN_LENGTH_FOR_TOLERANCE", 6)),
        ),
    )


def _min_confidence_for_field(field_name: str, config: MatchingConfig) -> float:
    """Retourne le seuil de confiance minimal applicable à un champ donné."""
    if field_name in _STRICT_CONFIDENCE_FIELDS:
        return config.min_confidence_strict
    return config.min_confidence_text


def _compare_document_number(declared_value: str, extracted_value: str) -> tuple[str, str]:
    """Compare le numéro déclaré au numéro recto par égalité exacte (hors espaces/tirets)."""
    norm_declared = normalize_document_number(declared_value)
    norm_extracted = normalize_document_number(extracted_value)
    if not norm_extracted:
        return VERDICT_INCONCLUSIVE, REASON_UNREADABLE_FIELD
    if declared_value.strip().upper() == extracted_value.strip().upper():
        return VERDICT_MATCH, REASON_EXACT_MATCH
    if norm_declared == norm_extracted:
        return VERDICT_MATCH, REASON_NORMALIZED_MATCH
    return VERDICT_MISMATCH, REASON_VALUE_MISMATCH


def _compare_date_field(declared_value: str, extracted_value: str) -> tuple[str, str]:
    """Compare deux dates normalisées en ISO 8601 (YYYY-MM-DD)."""
    declared_iso = normalize_iso_date(declared_value)
    extracted_iso = normalize_iso_date(extracted_value)
    if not extracted_iso:
        return VERDICT_INCONCLUSIVE, REASON_UNREADABLE_FIELD
    if not declared_iso:
        return VERDICT_INCONCLUSIVE, REASON_UNREADABLE_FIELD
    if declared_iso == extracted_iso:
        return VERDICT_MATCH, REASON_EXACT_MATCH
    return VERDICT_MISMATCH, REASON_VALUE_MISMATCH


def _compare_sex_field(declared_value: str, extracted_value: str) -> tuple[str, str]:
    """Compare le sexe normalisé ('M' ou 'F')."""
    declared_sex = normalize_sex(declared_value)
    extracted_sex = normalize_sex(extracted_value)
    if not extracted_sex or not declared_sex:
        return VERDICT_INCONCLUSIVE, REASON_UNREADABLE_FIELD
    if declared_sex == extracted_sex:
        return VERDICT_MATCH, REASON_EXACT_MATCH
    return VERDICT_MISMATCH, REASON_VALUE_MISMATCH


def _is_tolerated_name_match(
    declared_value: str,
    extracted_value: str,
    config: MatchingConfig,
) -> bool:
    """Autorise une distance d'édition bornée uniquement sur des jetons suffisamment longs."""
    max_dist = config.name_max_edit_distance
    min_len = config.name_min_length_for_tolerance
    if max_dist <= 0:
        return False

    norm_declared = normalize_text(declared_value)
    norm_extracted = normalize_text(extracted_value)
    if len(norm_declared) < min_len or len(norm_extracted) < min_len:
        return False

    declared_tokens = tokenize_name(declared_value)
    extracted_tokens = tokenize_name(extracted_value)
    if len(declared_tokens) != len(extracted_tokens):
        # Tolère uniquement un écart d'espacement (ex. "DE SOUZA" vs "DESOUZA") sans substitution.
        return norm_declared.replace(" ", "") == norm_extracted.replace(" ", "")

    total_distance = 0
    for dec_tok, ext_tok in zip(declared_tokens, extracted_tokens, strict=True):
        if dec_tok == ext_tok:
            continue
        if len(dec_tok) < min_len or len(ext_tok) < min_len:
            return False
        total_distance += levenshtein_distance(dec_tok, ext_tok)
        if total_distance > max_dist:
            return False

    return 0 < total_distance <= max_dist


def _compare_text_field(
    field_name: str,
    declared_value: str,
    extracted_value: str,
    config: MatchingConfig,
) -> tuple[str, str]:
    """Compare un champ texte (normalisation, ordre des prénoms et tolérance bornée)."""
    norm_declared = normalize_text(declared_value)
    norm_extracted = normalize_text(extracted_value)
    if not norm_extracted:
        return VERDICT_INCONCLUSIVE, REASON_UNREADABLE_FIELD

    if declared_value.strip() == extracted_value.strip():
        return VERDICT_MATCH, REASON_EXACT_MATCH
    if norm_declared == norm_extracted:
        return VERDICT_MATCH, REASON_NORMALIZED_MATCH

    # Insensibilité à l'ordre des jetons pour les noms et prénoms composés.
    if field_name in _NAME_TOLERANT_FIELDS:
        declared_tokens = tokenize_name(declared_value)
        extracted_tokens = tokenize_name(extracted_value)
        if len(declared_tokens) > 1 and sorted(declared_tokens) == sorted(extracted_tokens):
            return VERDICT_MATCH, REASON_TOKEN_ORDER_MATCH

        # Tolérance typographique bornée et configurable (0 = exact) ; protégée sur noms courts.
        if _is_tolerated_name_match(declared_value, extracted_value, config):
            return VERDICT_MATCH, REASON_TOLERATED_MATCH

    return VERDICT_MISMATCH, REASON_VALUE_MISMATCH


def _evaluate_single_field(
    *,
    field_name: str,
    declared_value: str | None,
    extracted_item: EngineFieldValue | None,
    mrz_issue_reason: str | None,
    config: MatchingConfig,
) -> FieldVerdict:
    """Calcule le verdict d'un champ : en cas de doute, toujours inconclusive (jamais mismatch)."""
    is_required = field_name in REQUIRED_DECLARED_FIELDS
    if declared_value is None or not str(declared_value).strip():
        return FieldVerdict(
            status=VERDICT_NOT_PROVIDED,
            reason=REASON_NOT_PROVIDED,
            required=is_required,
        )

    if mrz_issue_reason is not None:
        return FieldVerdict(
            status=VERDICT_INCONCLUSIVE,
            reason=mrz_issue_reason,
            required=is_required,
        )

    if extracted_item is None or extracted_item.value is None or not extracted_item.value.strip():
        return FieldVerdict(
            status=VERDICT_INCONCLUSIVE,
            reason=REASON_UNREADABLE_FIELD,
            required=is_required,
        )

    min_conf = _min_confidence_for_field(field_name, config)
    if extracted_item.confidence is None or extracted_item.confidence < min_conf:
        return FieldVerdict(
            status=VERDICT_INCONCLUSIVE,
            reason=REASON_LOW_CONFIDENCE,
            required=is_required,
        )

    if field_name == "document_number":
        verdict_status, reason = _compare_document_number(declared_value, extracted_item.value)
    elif field_name in ("date_of_birth", "expiry_date"):
        verdict_status, reason = _compare_date_field(declared_value, extracted_item.value)
    elif field_name == "sex":
        verdict_status, reason = _compare_sex_field(declared_value, extracted_item.value)
    else:
        verdict_status, reason = _compare_text_field(
            field_name,
            declared_value,
            extracted_item.value,
            config,
        )
    return FieldVerdict(status=verdict_status, reason=reason, required=is_required)


def compute_overall_verdict(field_verdicts: dict[str, FieldVerdict]) -> str:
    """Calcule le verdict global : mismatch prioritaire sur les 4 champs obligatoires."""
    required_statuses = [field_verdicts[name].status for name in REQUIRED_DECLARED_FIELDS]
    if any(status == VERDICT_MISMATCH for status in required_statuses):
        return VERDICT_MISMATCH
    if any(status in (VERDICT_INCONCLUSIVE, VERDICT_NOT_PROVIDED) for status in required_statuses):
        return VERDICT_INCONCLUSIVE
    return VERDICT_MATCH


def compare_declared_with_extraction(
    declared_data: dict[str, str],
    engine_result: EngineProcessingResult,
    *,
    config: MatchingConfig | None = None,
) -> ComparisonOutcome:
    """Compare en mémoire declared_data et engine_result sans persister aucune valeur extraite."""
    validate_engine_result_contract(engine_result)
    active_config = config or get_matching_config()
    mrz_report = evaluate_front_mrz_consistency(engine_result.fields, engine_result.mrz)

    field_verdicts: dict[str, FieldVerdict] = {}
    for field_name in ALL_DECLARED_FIELDS:
        engine_key = DECLARED_TO_ENGINE_FIELD[field_name]
        field_verdicts[field_name] = _evaluate_single_field(
            field_name=field_name,
            declared_value=declared_data.get(field_name),
            extracted_item=engine_result.fields.get(engine_key),
            mrz_issue_reason=mrz_report.field_issues.get(field_name),
            config=active_config,
        )

    overall_result = compute_overall_verdict(field_verdicts)
    engine_metadata = build_safe_engine_metadata(
        engine_result,
        mrz_checksums_valid=mrz_report.checksums.all_valid,
    )
    return ComparisonOutcome(
        overall_result=overall_result,
        field_verdicts=field_verdicts,
        engine_metadata=engine_metadata,
    )
