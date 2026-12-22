"""Moteur documentaire simulé déterministe multi-scénarios sans OCR ni IA (100 % fictif)."""

from django.conf import settings

from apps.verifications.engine.base import (
    ENGINE_CONTRACT_VERSION,
    EngineConfigurationError,
    EngineFieldValue,
    EngineMRZBlock,
    EngineMRZChecksums,
    EngineProcessingResult,
    PermanentProcessingError,
)
from apps.verifications.matching.mrz import compute_icao_check_digit

SCENARIO_PERFECT = "perfect"
SCENARIO_MISSING_ACCENT = "missing_accent"
SCENARIO_DATE_MISMATCH = "date_mismatch"
SCENARIO_UNREADABLE_FIELD = "unreadable_field"
SCENARIO_FRONT_MRZ_DISAGREEMENT = "front_mrz_disagreement"
SCENARIO_DOCUMENT_NUMBER_MISMATCH = "document_number_mismatch"

SIMULATED_SCENARIOS: frozenset[str] = frozenset(
    {
        SCENARIO_PERFECT,
        SCENARIO_MISSING_ACCENT,
        SCENARIO_DATE_MISMATCH,
        SCENARIO_UNREADABLE_FIELD,
        SCENARIO_FRONT_MRZ_DISAGREEMENT,
        SCENARIO_DOCUMENT_NUMBER_MISMATCH,
    }
)

# Jeu de données synthétique 100 % fictif (valeurs de démo évidentes, aucune donnée réelle).
SYNTHETIC_CNI_DECLARED_DATA: dict[str, str] = {
    "last_name": "EXÉMPLETEST",
    "first_names": "Prénom Démo-Un",
    "date_of_birth": "1990-01-01",
    "document_number": "0000-111-2222",
    "expiry_date": "2030-01-01",
    "sex": "M",
    "place_of_birth": "Ville-Démo",
}


def build_valid_td1_mrz_lines(
    *,
    mrz_doc_number: str,
    dob_yymmdd: str,
    sex: str,
    expiry_yymmdd: str,
    mrz_last_name: str,
    mrz_first_names: str,
    nationality: str = "TGO",
) -> tuple[str, str, str]:
    """Construit 3 lignes MRZ TD1 (3 x 30) mathématiquement valides selon ICAO 9303."""
    doc_padded = mrz_doc_number.upper().ljust(9, "<")[:9]
    doc_cd = compute_icao_check_digit(doc_padded)
    line1 = f"ID{nationality}{doc_padded}{doc_cd}".ljust(30, "<")[:30]

    dob_cd = compute_icao_check_digit(dob_yymmdd)
    exp_cd = compute_icao_check_digit(expiry_yymmdd)
    opt2 = "<" * 11
    composite_payload = line1[5:30] + dob_yymmdd + dob_cd + expiry_yymmdd + exp_cd + opt2
    composite_cd = compute_icao_check_digit(composite_payload)
    line2 = f"{dob_yymmdd}{dob_cd}{sex}{expiry_yymmdd}{exp_cd}{nationality}{opt2}{composite_cd}"

    given_part = "<".join(mrz_first_names.upper().split())
    line3 = f"{mrz_last_name.upper()}<<{given_part}".ljust(30, "<")[:30]
    return line1, line2, line3


def _build_base_synthetic_fields() -> dict[str, EngineFieldValue]:
    """Retourne les champs synthétiques par défaut (scénario perfect, 100 % fictifs)."""
    return {
        "front_document_number": EngineFieldValue("0000-111-2222", 0.98, "front"),
        "last_name": EngineFieldValue("EXÉMPLETEST", 0.96, "front"),
        "first_names": EngineFieldValue("Prénom Démo-Un", 0.95, "front"),
        "date_of_birth": EngineFieldValue("1990-01-01", 0.97, "front"),
        "sex": EngineFieldValue("M", 0.99, "front"),
        "place_of_birth": EngineFieldValue("Ville-Démo", 0.92, "front"),
        "profession": EngineFieldValue("Profession-Démo", 0.90, "front"),
        "issue_date": EngineFieldValue("2020-01-01", 0.94, "front"),
        "expiry_date": EngineFieldValue("2030-01-01", 0.96, "front"),
        # Numéro MRZ volontairement distinct du numéro recto (spécificité CNI togolaise).
        "mrz_document_number": EngineFieldValue("TG0000001", 0.99, "mrz"),
        "mrz_last_name": EngineFieldValue("EXEMPLETEST", 0.99, "mrz"),
        "mrz_first_names": EngineFieldValue("PRENOM DEMO UN", 0.98, "mrz"),
        "mrz_date_of_birth": EngineFieldValue("1990-01-01", 0.99, "mrz"),
        "mrz_sex": EngineFieldValue("M", 0.99, "mrz"),
        "mrz_expiry_date": EngineFieldValue("2030-01-01", 0.99, "mrz"),
        "mrz_nationality": EngineFieldValue("TGO", 0.99, "mrz"),
    }


def _build_scenario_payload(scenario: str) -> tuple[dict[str, EngineFieldValue], EngineMRZBlock]:
    """Adapte le jeu synthétique selon la variante déterministe demandée."""
    fields = _build_base_synthetic_fields()
    mrz_dob_yymmdd = "900101"

    if scenario == SCENARIO_MISSING_ACCENT:
        fields["last_name"] = EngineFieldValue("EXEMPLETEST", 0.96, "front")
        fields["first_names"] = EngineFieldValue("PRENOM DEMO UN", 0.95, "front")
        fields["place_of_birth"] = EngineFieldValue("VILLE DEMO", 0.92, "front")
    elif scenario == SCENARIO_DATE_MISMATCH:
        fields["date_of_birth"] = EngineFieldValue("1985-06-15", 0.97, "front")
        fields["mrz_date_of_birth"] = EngineFieldValue("1985-06-15", 0.99, "mrz")
        mrz_dob_yymmdd = "850615"
    elif scenario == SCENARIO_UNREADABLE_FIELD:
        fields["date_of_birth"] = EngineFieldValue(None, None, "front")
    elif scenario == SCENARIO_FRONT_MRZ_DISAGREEMENT:
        fields["mrz_date_of_birth"] = EngineFieldValue("1995-02-02", 0.99, "mrz")
        mrz_dob_yymmdd = "950202"
    elif scenario == SCENARIO_DOCUMENT_NUMBER_MISMATCH:
        fields["front_document_number"] = EngineFieldValue("9999-999-9999", 0.98, "front")

    lines = build_valid_td1_mrz_lines(
        mrz_doc_number="TG0000001",
        dob_yymmdd=mrz_dob_yymmdd,
        sex="M",
        expiry_yymmdd="300101",
        mrz_last_name="EXEMPLETEST",
        mrz_first_names="PRENOM DEMO UN",
    )
    mrz_block = EngineMRZBlock(
        format="TD1",
        lines=lines,
        checksums=EngineMRZChecksums(
            document_number_valid=True,
            date_of_birth_valid=True,
            expiry_date_valid=True,
            composite_valid=True,
            all_valid=True,
        ),
    )
    return fields, mrz_block


class SimulatedDocumentEngine:
    """Implémentation simulée du contrat moteur v1.0 avec variantes déterministes.

    Explicitement marquée comme simulation (`is_simulated=True`), sans aucun appel OCR,
    IA ni réseau externe, et sans inspecter les pixels au-delà de la présence non vide.
    """

    engine_name = "simulated_mvp"
    engine_version = "1.0.0"
    is_simulated = True

    def __init__(self, *, scenario: str | None = None) -> None:
        raw_scenario = (
            scenario
            if scenario is not None
            else str(getattr(settings, "VERIFICATION_SIMULATED_SCENARIO", "") or "")
        ).strip().lower()
        resolved = raw_scenario or SCENARIO_PERFECT
        if resolved not in SIMULATED_SCENARIOS:
            raise EngineConfigurationError(
                f"Scénario de moteur simulé inconnu : {resolved!r}."
            )
        self.scenario = resolved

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
        """Retourne un résultat simulé déterministe conforme au contrat moteur v1.0."""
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

        fields, mrz_block = _build_scenario_payload(self.scenario)
        return EngineProcessingResult(
            contract_version=ENGINE_CONTRACT_VERSION,
            fields=fields,
            mrz=mrz_block,
            extracted_data={},
            quality={
                "simulated": True,
                "document_type": document_type,
                "country": country,
                "front_readable": True,
                "back_readable": True,
                "front_content_type": front_content_type or "",
                "back_content_type": back_content_type or "",
                "overall_score": 0.96,
                "warnings": [],
            },
            errors=[],
            engine_name=self.engine_name,
            engine_version=self.engine_version,
            is_simulated=True,
        )
