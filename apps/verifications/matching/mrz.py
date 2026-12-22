"""Contrôles ICAO 9303 TD1 (checksums MRZ) et croisement de cohérence recto / MRZ."""

from dataclasses import dataclass, field

from apps.verifications.engine.base import EngineFieldValue, EngineMRZBlock
from apps.verifications.matching.normalization import (
    normalize_iso_date,
    normalize_sex,
    normalize_text,
)

_ICAO_WEIGHTS: tuple[int, int, int] = (7, 3, 1)
_TD1_LINE_LENGTH = 30
_TD1_LINE_COUNT = 3

REASON_FRONT_MRZ_DISAGREEMENT = "FRONT_MRZ_DISAGREEMENT"
REASON_INVALID_MRZ_CHECKSUM = "INVALID_MRZ_CHECKSUM"


@dataclass(frozen=True)
class MRZChecksumReport:
    """Résultat combiné (moteur + recalcul indépendant) des checksums ICAO 9303 TD1."""

    document_number_valid: bool | None = None
    date_of_birth_valid: bool | None = None
    expiry_date_valid: bool | None = None
    composite_valid: bool | None = None
    all_valid: bool | None = None


@dataclass(frozen=True)
class FrontMRZConsistencyReport:
    """Anomalies de cohérence détectées entre le recto et la bande MRZ (sans PII)."""

    checksums: MRZChecksumReport = field(default_factory=MRZChecksumReport)
    field_issues: dict[str, str] = field(default_factory=dict)


def _icao_char_value(char: str) -> int | None:
    """Convertit un caractère MRZ en sa valeur numérique ICAO 9303 (0-9, A-Z, '<')."""
    if char == "<":
        return 0
    if "0" <= char <= "9":
        return ord(char) - ord("0")
    if "A" <= char <= "Z":
        return ord(char) - ord("A") + 10
    return None


def compute_icao_check_digit(value: str) -> str:
    """Calcule le chiffre de contrôle ICAO 9303 (pondération 7, 3, 1 modulo 10)."""
    total = 0
    for idx, ch in enumerate(value.upper()):
        numeric = _icao_char_value(ch)
        if numeric is None:
            raise ValueError(f"Caractère MRZ invalide pour le calcul ICAO : position {idx}.")
        total += numeric * _ICAO_WEIGHTS[idx % 3]
    return str(total % 10)


def _check_segment_digit(segment: str, expected_digit: str) -> bool:
    """Vérifie qu'un segment MRZ correspond exactement à son chiffre de contrôle ICAO."""
    if len(expected_digit) != 1 or not expected_digit.isdigit():
        return False
    try:
        return compute_icao_check_digit(segment) == expected_digit
    except ValueError:
        return False


def verify_td1_mrz_lines(lines: tuple[str, ...] | list[str]) -> MRZChecksumReport:
    """Recalcule indépendamment les 4 checksums ICAO 9303 d'une bande MRZ TD1 (3 x 30)."""
    if len(lines) != _TD1_LINE_COUNT:
        return MRZChecksumReport(
            document_number_valid=False,
            date_of_birth_valid=False,
            expiry_date_valid=False,
            composite_valid=False,
            all_valid=False,
        )

    cleaned = tuple(line.strip().upper() for line in lines)
    if any(len(line) != _TD1_LINE_LENGTH for line in cleaned):
        return MRZChecksumReport(
            document_number_valid=False,
            date_of_birth_valid=False,
            expiry_date_valid=False,
            composite_valid=False,
            all_valid=False,
        )

    line1, line2, _ = cleaned
    doc_num_ok = _check_segment_digit(line1[5:14], line1[14])
    dob_ok = _check_segment_digit(line2[0:6], line2[6])
    expiry_ok = _check_segment_digit(line2[8:14], line2[14])
    composite_payload = line1[5:30] + line2[0:7] + line2[8:15] + line2[18:29]
    composite_ok = _check_segment_digit(composite_payload, line2[29])
    all_ok = doc_num_ok and dob_ok and expiry_ok and composite_ok

    return MRZChecksumReport(
        document_number_valid=doc_num_ok,
        date_of_birth_valid=dob_ok,
        expiry_date_valid=expiry_ok,
        composite_valid=composite_ok,
        all_valid=all_ok,
    )


def _combine_bool_flags(engine_flag: bool | None, computed_flag: bool | None) -> bool | None:
    """Combine le booléen moteur et le recalcul local : False l'emporte en défense en profondeur."""
    if engine_flag is False or computed_flag is False:
        return False
    if computed_flag is True:
        return True
    return engine_flag


def resolve_mrz_checksums(mrz_block: EngineMRZBlock | None) -> MRZChecksumReport:
    """Combine les checksums annoncés par le moteur et le recalcul indépendant sur les lignes."""
    if mrz_block is None:
        return MRZChecksumReport()

    declared = mrz_block.checksums
    computed = verify_td1_mrz_lines(mrz_block.lines) if mrz_block.lines else MRZChecksumReport()

    doc_ok = _combine_bool_flags(declared.document_number_valid, computed.document_number_valid)
    dob_ok = _combine_bool_flags(declared.date_of_birth_valid, computed.date_of_birth_valid)
    expiry_ok = _combine_bool_flags(declared.expiry_date_valid, computed.expiry_date_valid)
    composite_ok = _combine_bool_flags(declared.composite_valid, computed.composite_valid)

    flags = (doc_ok, dob_ok, expiry_ok, composite_ok)
    if any(flag is False for flag in flags) or declared.all_valid is False:
        all_ok: bool | None = False
    elif all(flag is True for flag in flags):
        all_ok = True
    else:
        all_ok = declared.all_valid

    return MRZChecksumReport(
        document_number_valid=doc_ok,
        date_of_birth_valid=dob_ok,
        expiry_date_valid=expiry_ok,
        composite_valid=composite_ok,
        all_valid=all_ok,
    )


def _is_mrz_line3_truncated(mrz_block: EngineMRZBlock | None) -> bool:
    """Indique si la ligne 3 TD1 (noms/prénoms) atteint 30 caractères sans remplissage '<'."""
    if mrz_block is None or len(mrz_block.lines) < _TD1_LINE_COUNT:
        return False
    line3 = mrz_block.lines[2].strip()
    return len(line3) == _TD1_LINE_LENGTH and not line3.endswith("<")


def _names_consistent_with_mrz(
    front_value: str,
    mrz_value: str,
    *,
    allow_truncation: bool,
) -> bool:
    """Vérifie la cohérence entre un nom/prénom recto et son équivalent MRZ (troncature TD1)."""
    front_norm = normalize_text(front_value)
    mrz_norm = normalize_text(mrz_value)
    if not front_norm or not mrz_norm:
        return True
    if front_norm == mrz_norm:
        return True
    if allow_truncation and len(mrz_norm) >= 3 and front_norm.startswith(mrz_norm):
        return True
    return False


def _field_value(fields: dict[str, EngineFieldValue], key: str) -> str | None:
    """Retourne la valeur texte d'un champ moteur s'il existe et n'est pas vide."""
    item = fields.get(key)
    if item is None or item.value is None:
        return None
    cleaned = item.value.strip()
    return cleaned if cleaned else None


def evaluate_front_mrz_consistency(
    fields: dict[str, EngineFieldValue],
    mrz_block: EngineMRZBlock | None,
) -> FrontMRZConsistencyReport:
    """Croise les champs recto et MRZ (hors numéro recto/MRZ) et contrôle les checksums ICAO.

    Sur la CNI togolaise, `front_document_number` et `mrz_document_number` sont distincts :
    le numéro MRZ n'est vérifié que via son checksum ICAO, jamais comparé au numéro recto.
    """
    checksums = resolve_mrz_checksums(mrz_block)
    issues: dict[str, str] = {}
    line3_truncated = _is_mrz_line3_truncated(mrz_block)

    if checksums.date_of_birth_valid is False:
        issues["date_of_birth"] = REASON_INVALID_MRZ_CHECKSUM
    if checksums.expiry_date_valid is False:
        issues["expiry_date"] = REASON_INVALID_MRZ_CHECKSUM

    # Croisement dates recto / MRZ (ISO 8601).
    for field_name, mrz_key in (
        ("date_of_birth", "mrz_date_of_birth"),
        ("expiry_date", "mrz_expiry_date"),
    ):
        if field_name in issues:
            continue
        front_date = normalize_iso_date(_field_value(fields, field_name))
        mrz_date = normalize_iso_date(_field_value(fields, mrz_key))
        if front_date and mrz_date and front_date != mrz_date:
            issues[field_name] = REASON_FRONT_MRZ_DISAGREEMENT

    # Croisement sexe recto / MRZ.
    front_sex = normalize_sex(_field_value(fields, "sex"))
    mrz_sex = normalize_sex(_field_value(fields, "mrz_sex"))
    if front_sex and mrz_sex and front_sex != mrz_sex:
        issues["sex"] = REASON_FRONT_MRZ_DISAGREEMENT

    # Croisement nom et prénoms recto / MRZ (tolérant la troncature TD1 sur ligne 3).
    for field_name, mrz_key in (
        ("last_name", "mrz_last_name"),
        ("first_names", "mrz_first_names"),
    ):
        front_val = _field_value(fields, field_name)
        mrz_val = _field_value(fields, mrz_key)
        if front_val and mrz_val and not _names_consistent_with_mrz(
            front_val,
            mrz_val,
            allow_truncation=line3_truncated,
        ):
            issues[field_name] = REASON_FRONT_MRZ_DISAGREEMENT

    return FrontMRZConsistencyReport(checksums=checksums, field_issues=issues)
