"""Validation stricte et normalisation de declared_data sans jamais refléter les valeurs."""

import json
from typing import Any

from django.conf import settings

from apps.verifications.exceptions import VerificationValidationError
from apps.verifications.matching.comparator import (
    ALL_DECLARED_FIELDS,
    REQUIRED_DECLARED_FIELDS,
)
from apps.verifications.matching.normalization import normalize_iso_date, normalize_sex
from apps.verifications.models import VerificationMode

_ALLOWED_DECLARED_FIELDS_SET: frozenset[str] = frozenset(ALL_DECLARED_FIELDS)
_MAX_FIELD_VALUE_LENGTH = 200
_DATE_FIELDS: frozenset[str] = frozenset({"date_of_birth", "expiry_date"})


def _get_max_declared_data_bytes() -> int:
    """Retourne la taille maximale autorisée (en octets UTF-8) pour le champ JSON declared_data."""
    return max(256, int(getattr(settings, "VERIFICATION_MAX_DECLARED_DATA_BYTES", 4096)))


def _parse_declared_json_object(raw_declared_data: str) -> dict[str, Any]:
    """Décode le JSON declared_data en objet plat borné en taille sans exposer son contenu."""
    if len(raw_declared_data.encode("utf-8")) > _get_max_declared_data_bytes():
        raise VerificationValidationError(
            "Le champ declared_data dépasse la taille maximale autorisée.",
            code="DECLARED_DATA_TOO_LARGE",
        )
    try:
        parsed = json.loads(raw_declared_data)
    except json.JSONDecodeError as exc:
        raise VerificationValidationError(
            "Le champ declared_data doit être un objet JSON valide.",
            code="INVALID_DECLARED_DATA",
        ) from exc

    if not isinstance(parsed, dict):
        raise VerificationValidationError(
            "Le champ declared_data doit être un objet JSON clé/valeur.",
            code="INVALID_DECLARED_DATA",
        )
    return parsed


def _validate_and_normalize_single_field(field_name: str, raw_value: Any) -> str | None:
    """Valide et normalise une valeur de champ declared_data sans jamais la refléter en erreur."""
    if raw_value is None:
        return None
    if not isinstance(raw_value, str):
        raise VerificationValidationError(
            f"Le champ '{field_name}' dans declared_data doit être une chaîne de caractères.",
            code="INVALID_DECLARED_DATA",
        )
    if any(not ch.isprintable() for ch in raw_value):
        raise VerificationValidationError(
            f"Le champ '{field_name}' dans declared_data contient des caractères non autorisés.",
            code="INVALID_DECLARED_DATA",
        )
    cleaned = raw_value.strip()
    if not cleaned:
        return None
    if len(cleaned) > _MAX_FIELD_VALUE_LENGTH:
        raise VerificationValidationError(
            f"Le champ '{field_name}' dans declared_data dépasse la longueur maximale autorisée.",
            code="INVALID_DECLARED_DATA",
        )

    if field_name in _DATE_FIELDS:
        normalized_date = normalize_iso_date(cleaned)
        if normalized_date is None:
            raise VerificationValidationError(
                f"Le champ '{field_name}' dans declared_data doit être une date valide "
                "(YYYY-MM-DD ou JJ-MM-AAAA).",
                code="INVALID_DECLARED_DATA",
            )
        return normalized_date

    if field_name == "sex":
        normalized_sex = normalize_sex(cleaned)
        if normalized_sex is None:
            raise VerificationValidationError(
                "Le champ 'sex' dans declared_data doit valoir 'M' ou 'F'.",
                code="INVALID_DECLARED_DATA",
            )
        return normalized_sex

    return cleaned


def parse_and_validate_declared_data(
    raw_declared_data: str | None,
    *,
    mode: str,
) -> dict[str, str] | None:
    """Valide declared_data selon le mode (extraction vs verification) sans exposer de PII.

    - En mode `extraction` : `declared_data` est refusé (`DECLARED_DATA_NOT_ALLOWED`).
    - En mode `verification` : `declared_data` est obligatoire avec les 4 champs requis
      (`last_name`, `first_names`, `date_of_birth`, `document_number`) ; sinon
      `MISSING_REQUIRED_DECLARED_FIELDS` en citant uniquement les noms de champs manquants.
    """
    has_payload = raw_declared_data is not None and raw_declared_data.strip() != ""
    if mode == VerificationMode.EXTRACTION:
        if has_payload:
            raise VerificationValidationError(
                "Le champ declared_data n'est pas autorisé en mode extraction.",
                code="DECLARED_DATA_NOT_ALLOWED",
            )
        return None

    if not has_payload:
        missing_list = ", ".join(sorted(REQUIRED_DECLARED_FIELDS))
        raise VerificationValidationError(
            f"Champs obligatoires manquants dans declared_data : {missing_list}.",
            code="MISSING_REQUIRED_DECLARED_FIELDS",
        )

    assert raw_declared_data is not None
    parsed = _parse_declared_json_object(raw_declared_data)

    unknown_keys = sorted(set(parsed.keys()) - _ALLOWED_DECLARED_FIELDS_SET)
    if unknown_keys:
        unknown_list = ", ".join(unknown_keys)
        raise VerificationValidationError(
            f"Champs non autorisés dans declared_data : {unknown_list}.",
            code="UNKNOWN_DECLARED_FIELDS",
        )

    normalized: dict[str, str] = {}
    for field_name in ALL_DECLARED_FIELDS:
        if field_name not in parsed:
            continue
        value = _validate_and_normalize_single_field(field_name, parsed[field_name])
        if value is not None:
            normalized[field_name] = value

    missing_required = sorted(
        field_name for field_name in REQUIRED_DECLARED_FIELDS if field_name not in normalized
    )
    if missing_required:
        missing_list = ", ".join(missing_required)
        raise VerificationValidationError(
            f"Champs obligatoires manquants dans declared_data : {missing_list}.",
            code="MISSING_REQUIRED_DECLARED_FIELDS",
        )

    return normalized
