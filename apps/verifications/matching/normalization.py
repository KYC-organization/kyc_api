"""Normalisation déterministe des champs textuels, dates, numéros de pièce et distances."""

import re
import unicodedata
from datetime import date

_WHITESPACE_RE = re.compile(r"\s+")
_PUNCT_AS_SPACE_RE = re.compile(r"[-'’`./]+")
_NON_ALNUM_SPACE_RE = re.compile(r"[^A-Z0-9 ]+")
_DOC_NUMBER_STRIP_RE = re.compile(r"[\s\-]+")

_DATE_PATTERNS: tuple[tuple[re.Pattern[str], tuple[int, int, int]], ...] = (
    # Format ISO 8601 : YYYY-MM-DD ou YYYY/MM/DD
    (re.compile(r"^(\d{4})[-/](\d{2})[-/](\d{2})$"), (1, 2, 3)),
    # Format CNI togolaise : JJ-MM-AAAA ou JJ/MM/AAAA
    (re.compile(r"^(\d{2})[-/](\d{2})[-/](\d{4})$"), (3, 2, 1)),
)


def strip_accents(value: str) -> str:
    """Supprime les diacritiques Unicode (NFKD) sans altérer les lettres ASCII de base."""
    decomposed = unicodedata.normalize("NFKD", value)
    return "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")


def normalize_text(value: str | None) -> str:
    """Normalise un texte pour comparaison (accents, casse, tirets, apostrophes, espaces)."""
    if not value:
        return ""
    ascii_upper = strip_accents(value).upper()
    spaced = _PUNCT_AS_SPACE_RE.sub(" ", ascii_upper)
    cleaned = _NON_ALNUM_SPACE_RE.sub("", spaced)
    return _WHITESPACE_RE.sub(" ", cleaned).strip()


def tokenize_name(value: str | None) -> tuple[str, ...]:
    """Découpe un nom ou des prénoms normalisés en jetons élémentaires non vides."""
    normalized = normalize_text(value)
    if not normalized:
        return ()
    return tuple(normalized.split(" "))


def normalize_document_number(value: str | None) -> str:
    """Normalise un numéro de pièce : retrait espaces/tirets uniquement, majuscules."""
    if not value:
        return ""
    ascii_upper = strip_accents(value).upper().strip()
    return _DOC_NUMBER_STRIP_RE.sub("", ascii_upper)


def normalize_iso_date(value: str | None) -> str | None:
    """Convertit une date texte (ISO ou JJ-MM-AAAA) en chaîne ISO 8601 YYYY-MM-DD."""
    if not value or not isinstance(value, str):
        return None
    cleaned = value.strip()
    for pattern, (year_idx, month_idx, day_idx) in _DATE_PATTERNS:
        match = pattern.fullmatch(cleaned)
        if not match:
            continue
        try:
            parsed = date(
                int(match.group(year_idx)),
                int(match.group(month_idx)),
                int(match.group(day_idx)),
            )
        except ValueError:
            return None
        return parsed.isoformat()
    return None


def normalize_sex(value: str | None) -> str | None:
    """Normalise le sexe vers 'M' ou 'F' (retourne None si inconnu ou illisible)."""
    if not value or not isinstance(value, str):
        return None
    cleaned = strip_accents(value).strip().upper()
    if cleaned in ("M", "H", "MASCULIN", "MALE"):
        return "M"
    if cleaned in ("F", "FEMININ", "FEMALE"):
        return "F"
    return None


def levenshtein_distance(left: str, right: str) -> int:
    """Calcule la distance d'édition de Levenshtein entre deux chaînes normalisées."""
    if left == right:
        return 0
    if not left:
        return len(right)
    if not right:
        return len(left)
    if len(left) < len(right):
        left, right = right, left

    previous_row = list(range(len(right) + 1))
    for i, left_char in enumerate(left, start=1):
        current_row = [i]
        for j, right_char in enumerate(right, start=1):
            substitution_cost = 0 if left_char == right_char else 1
            current_row.append(
                min(
                    previous_row[j] + 1,
                    current_row[j - 1] + 1,
                    previous_row[j - 1] + substitution_cost,
                )
            )
        previous_row = current_row
    return previous_row[-1]
