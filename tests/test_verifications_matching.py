"""Tests unitaires Phase 5A : normalisation, MRZ ICAO 9303, comparateur et contrat moteur."""

from dataclasses import replace

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.test import override_settings

from apps.verifications.engine import (
    ENGINE_CONTRACT_VERSION,
    ENGINE_METADATA_ALLOWED_KEYS,
    ERROR_ENGINE_CONTRACT_MISMATCH,
    SCENARIO_DATE_MISMATCH,
    SCENARIO_DOCUMENT_NUMBER_MISMATCH,
    SCENARIO_FRONT_MRZ_DISAGREEMENT,
    SCENARIO_MISSING_ACCENT,
    SCENARIO_PERFECT,
    SCENARIO_UNREADABLE_FIELD,
    SYNTHETIC_CNI_DECLARED_DATA,
    EngineConfigurationError,
    EngineFieldValue,
    EngineMRZBlock,
    EngineMRZChecksums,
    EngineProcessingResult,
    PermanentProcessingError,
    SimulatedDocumentEngine,
    build_safe_engine_metadata,
    build_valid_td1_mrz_lines,
    validate_engine_metadata_whitelist,
    validate_engine_result_contract,
)
from apps.verifications.matching import (
    REASON_FRONT_MRZ_DISAGREEMENT,
    REASON_INVALID_MRZ_CHECKSUM,
    VERDICT_INCONCLUSIVE,
    VERDICT_MATCH,
    VERDICT_MISMATCH,
    VERDICT_NOT_PROVIDED,
    FieldVerdict,
    MatchingConfig,
    compare_declared_with_extraction,
    compute_icao_check_digit,
    compute_overall_verdict,
    evaluate_front_mrz_consistency,
    get_matching_config,
    levenshtein_distance,
    normalize_document_number,
    normalize_iso_date,
    normalize_sex,
    normalize_text,
    resolve_mrz_checksums,
    strip_accents,
    tokenize_name,
    verify_td1_mrz_lines,
)
from apps.verifications.matching.comparator import (
    REASON_EXACT_MATCH,
    REASON_LOW_CONFIDENCE,
    REASON_NORMALIZED_MATCH,
    REASON_NOT_PROVIDED,
    REASON_TOKEN_ORDER_MATCH,
    REASON_TOLERATED_MATCH,
    REASON_UNREADABLE_FIELD,
    REASON_VALUE_MISMATCH,
)
from config.settings.validators import validate_production_verification_settings


def _simulated_result(scenario: str = SCENARIO_PERFECT) -> EngineProcessingResult:
    """Produit un résultat simulé déterministe avec octets fictifs non vides."""
    engine = SimulatedDocumentEngine(scenario=scenario)
    return engine.process_document(
        b"fake-front-jpeg-bytes",
        b"fake-back-jpeg-bytes",
        front_content_type="image/jpeg",
        back_content_type="image/jpeg",
        document_type="national_id",
        country="TG",
    )


class TestNormalization:
    """Vérifie la normalisation déterministe des textes, dates, sexes et numéros."""

    def test_strip_accents_and_normalize_text(self) -> None:
        assert strip_accents("EXÉMPLETEST Ville-Démo") == "EXEMPLETEST Ville-Demo"
        assert normalize_text("  Prénom   Démo-Un  ") == "PRENOM DEMO UN"
        assert normalize_text("D'Exemple – Épreuve") == "D EXEMPLE EPREUVE"
        assert tokenize_name("Prénom Démo-Un") == ("PRENOM", "DEMO", "UN")

    def test_normalize_document_number_removes_spaces_and_hyphens(self) -> None:
        assert normalize_document_number("0000-111-2222") == "00001112222"
        assert normalize_document_number("  0000 111 2222 ") == "00001112222"
        assert normalize_document_number("tg-0000 111") == "TG0000111"

    @pytest.mark.parametrize(
        ("raw_value", "expected"),
        [
            ("1990-01-01", "1990-01-01"),
            ("01-01-1990", "1990-01-01"),
            ("01/01/1990", "1990-01-01"),
            ("  1990/01/01  ", "1990-01-01"),
            ("01.01.1990", None),
            ("31-02-1990", None),
            ("not-a-date", None),
            ("", None),
        ],
    )
    def test_normalize_iso_date(self, raw_value: str, expected: str | None) -> None:
        assert normalize_iso_date(raw_value) == expected

    @pytest.mark.parametrize(
        ("raw_value", "expected"),
        [("M", "M"), ("m", "M"), (" F ", "F"), ("X", None), ("", None)],
    )
    def test_normalize_sex(self, raw_value: str, expected: str | None) -> None:
        assert normalize_sex(raw_value) == expected

    def test_levenshtein_distance(self) -> None:
        assert levenshtein_distance("EXEMPLETEST", "EXEMPLETEST") == 0
        assert levenshtein_distance("EXEMPLETEST", "EXEMPLETIST") == 1
        assert levenshtein_distance("ALFA", "ALPA") == 1
        assert levenshtein_distance("", "ABC") == 3


class TestMRZAndFrontConsistency:
    """Vérifie les checksums ICAO 9303 TD1 et le croisement recto/MRZ."""

    def test_compute_icao_check_digit_standard_vectors(self) -> None:
        # Vecteurs normatifs ICAO Doc 9303 Partie 3 (données de spécification).
        assert compute_icao_check_digit("520727") == "3"
        assert compute_icao_check_digit("D23145890") == "7"
        assert compute_icao_check_digit("AB2134<<<") == "5"
        with pytest.raises(ValueError, match="Caractère MRZ invalide"):
            compute_icao_check_digit("12-34")

    def test_verify_td1_mrz_lines_valid_and_corrupted(self) -> None:
        lines = build_valid_td1_mrz_lines(
            mrz_doc_number="TG0000001",
            dob_yymmdd="900101",
            sex="M",
            expiry_yymmdd="300101",
            mrz_last_name="EXEMPLETEST",
            mrz_first_names="PRENOM DEMO UN",
        )
        valid_report = verify_td1_mrz_lines(lines)
        assert valid_report.all_valid is True
        assert valid_report.document_number_valid is True
        assert valid_report.date_of_birth_valid is True
        assert valid_report.expiry_date_valid is True
        assert valid_report.composite_valid is True

        # Altération d'un chiffre de date de naissance en ligne 2.
        bad_line2 = "900102" + lines[1][6:]
        corrupted_report = verify_td1_mrz_lines((lines[0], bad_line2, lines[2]))
        assert corrupted_report.date_of_birth_valid is False
        assert corrupted_report.composite_valid is False
        assert corrupted_report.all_valid is False

        # Format de lignes invalide (nombre ou longueur incorrects).
        assert verify_td1_mrz_lines(("SHORT",)).all_valid is False
        assert verify_td1_mrz_lines(("A" * 29, "B" * 30, "C" * 30)).all_valid is False

    def test_resolve_mrz_checksums_defense_in_depth(self) -> None:
        lines = build_valid_td1_mrz_lines(
            mrz_doc_number="TG0000001",
            dob_yymmdd="900101",
            sex="M",
            expiry_yymmdd="300101",
            mrz_last_name="EXEMPLETEST",
            mrz_first_names="PRENOM DEMO UN",
        )
        # Même si le moteur prétend all_valid=True, une ligne altérée doit retourner False.
        corrupted = (lines[0], "900109" + lines[1][6:], lines[2])
        mrz_block = EngineMRZBlock(
            format="TD1",
            lines=corrupted,
            checksums=EngineMRZChecksums(
                document_number_valid=True,
                date_of_birth_valid=True,
                expiry_date_valid=True,
                composite_valid=True,
                all_valid=True,
            ),
        )
        resolved = resolve_mrz_checksums(mrz_block)
        assert resolved.date_of_birth_valid is False
        assert resolved.all_valid is False

    def test_front_and_mrz_distinct_document_numbers_do_not_conflict(self) -> None:
        # Ajustement 1 : numéro recto et numéro MRZ sont naturellement distincts sur CNI TG.
        result = _simulated_result(SCENARIO_PERFECT)
        assert (
            result.fields["front_document_number"].value
            != result.fields["mrz_document_number"].value
        )
        report = evaluate_front_mrz_consistency(result.fields, result.mrz)
        assert report.checksums.all_valid is True
        assert report.field_issues == {}

    def test_front_mrz_disagreement_and_td1_name_truncation(self) -> None:
        # Désaccord sur date_of_birth entre recto et MRZ.
        disagreement_result = _simulated_result(SCENARIO_FRONT_MRZ_DISAGREEMENT)
        report = evaluate_front_mrz_consistency(
            disagreement_result.fields,
            disagreement_result.mrz,
        )
        assert report.field_issues == {"date_of_birth": REASON_FRONT_MRZ_DISAGREEMENT}

        # Troncature MRZ TD1 à 30 caractères sur prénoms longs : cohérence préfixe acceptée.
        fields = dict(_simulated_result(SCENARIO_PERFECT).fields)
        fields["first_names"] = EngineFieldValue("Prénom Démo-Un Deuxième", 0.95, "front")
        fields["mrz_first_names"] = EngineFieldValue("PRENOM DEMO UN DEUX", 0.98, "mrz")
        truncated_lines = build_valid_td1_mrz_lines(
            mrz_doc_number="TG0000001",
            dob_yymmdd="900101",
            sex="M",
            expiry_yymmdd="300101",
            mrz_last_name="EXEMPLETEST",
            mrz_first_names="PRENOM DEMO UN DEUXIEME",
        )
        assert len(truncated_lines[2]) == 30 and not truncated_lines[2].endswith("<")
        truncated_mrz = EngineMRZBlock(
            format="TD1",
            lines=truncated_lines,
            checksums=EngineMRZChecksums(all_valid=True),
        )
        trunc_report = evaluate_front_mrz_consistency(fields, truncated_mrz)
        assert "first_names" not in trunc_report.field_issues

        # Sans troncature TD1 (ligne 3 complétée par '<'), un préfixe incomplet est signalé.
        non_trunc_report = evaluate_front_mrz_consistency(fields, _simulated_result().mrz)
        assert non_trunc_report.field_issues["first_names"] == REASON_FRONT_MRZ_DISAGREEMENT

    def test_invalid_mrz_checksum_flags_affected_fields(self) -> None:
        result = _simulated_result(SCENARIO_PERFECT)
        assert result.mrz is not None
        bad_line2 = "900109" + result.mrz.lines[1][6:]
        corrupted_mrz = EngineMRZBlock(
            format="TD1",
            lines=(result.mrz.lines[0], bad_line2, result.mrz.lines[2]),
            checksums=EngineMRZChecksums(all_valid=True),
        )
        report = evaluate_front_mrz_consistency(result.fields, corrupted_mrz)
        assert report.field_issues["date_of_birth"] == REASON_INVALID_MRZ_CHECKSUM


class TestComparatorAndVerdicts:
    """Vérifie la comparaison champ par champ, les seuils et les règles de verdict global."""

    def test_perfect_match_all_fields_and_optional_omitted(self) -> None:
        result = _simulated_result(SCENARIO_PERFECT)
        outcome = compare_declared_with_extraction(SYNTHETIC_CNI_DECLARED_DATA, result)
        assert outcome.overall_result == VERDICT_MATCH
        for field_name, verdict in outcome.field_verdicts.items():
            assert verdict.status == VERDICT_MATCH, field_name

        # Sans les 3 champs optionnels : not_provided sur les optionnels, verdict global = match.
        required_only = {
            k: SYNTHETIC_CNI_DECLARED_DATA[k]
            for k in ("last_name", "first_names", "date_of_birth", "document_number")
        }
        outcome_req = compare_declared_with_extraction(required_only, result)
        assert outcome_req.overall_result == VERDICT_MATCH
        assert outcome_req.field_verdicts["expiry_date"].status == VERDICT_NOT_PROVIDED
        assert outcome_req.field_verdicts["expiry_date"].reason == REASON_NOT_PROVIDED
        assert outcome_req.field_verdicts["sex"].status == VERDICT_NOT_PROVIDED
        assert outcome_req.field_verdicts["place_of_birth"].status == VERDICT_NOT_PROVIDED

    def test_optional_field_mismatch_does_not_fail_overall_match(self) -> None:
        result = _simulated_result(SCENARIO_PERFECT)
        declared = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared["place_of_birth"] = "Autre-Ville"
        declared["sex"] = "F"
        outcome = compare_declared_with_extraction(declared, result)
        assert outcome.field_verdicts["place_of_birth"].status == VERDICT_MISMATCH
        assert outcome.field_verdicts["sex"].status == VERDICT_MISMATCH
        assert outcome.overall_result == VERDICT_MATCH

    def test_overall_verdict_gives_priority_to_mismatch_over_inconclusive(self) -> None:
        # Décision 2 : mismatch prioritaire sur inconclusive parmi les champs obligatoires.
        verdicts = {
            "last_name": FieldVerdict(VERDICT_MATCH, REASON_EXACT_MATCH, True),
            "first_names": FieldVerdict(VERDICT_INCONCLUSIVE, REASON_UNREADABLE_FIELD, True),
            "date_of_birth": FieldVerdict(VERDICT_MISMATCH, REASON_VALUE_MISMATCH, True),
            "document_number": FieldVerdict(VERDICT_MATCH, REASON_EXACT_MATCH, True),
        }
        assert compute_overall_verdict(verdicts) == VERDICT_MISMATCH

        verdicts["date_of_birth"] = FieldVerdict(VERDICT_MATCH, REASON_EXACT_MATCH, True)
        assert compute_overall_verdict(verdicts) == VERDICT_INCONCLUSIVE

    def test_document_number_compared_strictly_against_front_document_number_only(self) -> None:
        result = _simulated_result(SCENARIO_PERFECT)

        # Format sans tirets ni espaces : NORMALIZED_MATCH.
        declared_no_hyphen = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared_no_hyphen["document_number"] = "0000 111 2222"
        outcome_norm = compare_declared_with_extraction(declared_no_hyphen, result)
        assert outcome_norm.field_verdicts["document_number"].status == VERDICT_MATCH
        assert outcome_norm.field_verdicts["document_number"].reason == REASON_NORMALIZED_MATCH

        # 1 caractère différent : MISMATCH (aucune tolérance typographique).
        declared_typo = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared_typo["document_number"] = "0000-111-2223"
        outcome_typo = compare_declared_with_extraction(declared_typo, result)
        assert outcome_typo.field_verdicts["document_number"].status == VERDICT_MISMATCH
        assert outcome_typo.overall_result == VERDICT_MISMATCH

        # Ajustement 1 : déclarer le numéro MRZ fictif (TG0000001) NE DOIT PAS matcher.
        declared_mrz_num = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared_mrz_num["document_number"] = "TG0000001"
        outcome_mrz = compare_declared_with_extraction(declared_mrz_num, result)
        assert outcome_mrz.field_verdicts["document_number"].status == VERDICT_MISMATCH
        assert outcome_mrz.overall_result == VERDICT_MISMATCH

    def test_name_normalization_token_order_and_configurable_tolerance(self) -> None:
        result = _simulated_result(SCENARIO_PERFECT)

        # Accents / casse / ordre inversé des prénoms composés.
        declared = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared["last_name"] = "exempletest"
        declared["first_names"] = "Démo-Un Prénom"
        outcome = compare_declared_with_extraction(declared, result)
        assert outcome.field_verdicts["last_name"].status == VERDICT_MATCH
        assert outcome.field_verdicts["last_name"].reason == REASON_NORMALIZED_MATCH
        assert outcome.field_verdicts["first_names"].status == VERDICT_MATCH
        assert outcome.field_verdicts["first_names"].reason == REASON_TOKEN_ORDER_MATCH

        # Ajustement 4 : tolérance = 0 (strict) vs 1 (tolère 1 faute sur nom long >= 6).
        declared_typo = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared_typo["last_name"] = "EXEMPLETIST"  # distance 1 de EXEMPLETEST (11 caractères)

        strict_outcome = compare_declared_with_extraction(
            declared_typo,
            result,
            config=MatchingConfig(name_max_edit_distance=0),
        )
        assert strict_outcome.field_verdicts["last_name"].status == VERDICT_MISMATCH

        tolerant_outcome = compare_declared_with_extraction(
            declared_typo,
            result,
            config=MatchingConfig(name_max_edit_distance=1, name_min_length_for_tolerance=6),
        )
        assert tolerant_outcome.field_verdicts["last_name"].status == VERDICT_MATCH
        assert tolerant_outcome.field_verdicts["last_name"].reason == REASON_TOLERATED_MATCH

        # 2 fautes sur nom long : toujours mismatch même avec tolérance = 1.
        declared_two_typos = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared_two_typos["last_name"] = "EXAMPLETIST"
        two_typos_outcome = compare_declared_with_extraction(
            declared_two_typos,
            result,
            config=MatchingConfig(name_max_edit_distance=1, name_min_length_for_tolerance=6),
        )
        assert two_typos_outcome.field_verdicts["last_name"].status == VERDICT_MISMATCH

    @pytest.mark.parametrize(
        ("field_name", "extracted_value", "declared_value"),
        [
            ("last_name", "ALFAA", "ALFBB"),
            ("last_name", "ALFA", "ALPA"),
            ("last_name", "ABC", "ABD"),
            ("last_name", "TEST", "TIST"),
            ("last_name", "DEMO", "DEMOA"),
            # Protection aussi sur jetons courts à l'intérieur d'un prénom composé.
            ("first_names", "Alfa Demo", "Alpa Demo"),
            ("first_names", "Prenom Demo-Un", "Prenom Demo-Ux"),
        ],
    )
    def test_short_name_false_positives_are_always_rejected(
        self,
        field_name: str,
        extracted_value: str,
        declared_value: str,
    ) -> None:
        # Ajustement 4 : aucun faux positif sur noms/prénoms courts même avec tolérance = 1.
        base = _simulated_result(SCENARIO_PERFECT)
        fields = dict(base.fields)
        fields[field_name] = EngineFieldValue(extracted_value, 0.96, "front")
        fields[f"mrz_{field_name}"] = EngineFieldValue(
            normalize_text(extracted_value),
            0.98,
            "mrz",
        )
        custom_result = replace(base, fields=fields)

        declared = dict(SYNTHETIC_CNI_DECLARED_DATA)
        declared[field_name] = declared_value
        outcome = compare_declared_with_extraction(
            declared,
            custom_result,
            config=MatchingConfig(name_max_edit_distance=1, name_min_length_for_tolerance=6),
        )
        assert outcome.field_verdicts[field_name].status == VERDICT_MISMATCH
        assert outcome.overall_result == VERDICT_MISMATCH

    def test_low_confidence_or_unreadable_field_is_inconclusive_never_mismatch(self) -> None:
        base = _simulated_result(SCENARIO_PERFECT)
        fields = dict(base.fields)
        # Confiance sous seuil strict (0.85) pour document_number -> inconclusive.
        fields["front_document_number"] = EngineFieldValue("9999-888-7777", 0.70, "front")
        # Confiance sous seuil texte (0.80) pour last_name -> inconclusive.
        fields["last_name"] = EngineFieldValue("AUTRE", 0.75, "front")
        fields["mrz_last_name"] = EngineFieldValue("AUTRE", 0.99, "mrz")
        # Confiance absente (None) pour first_names -> inconclusive.
        fields["first_names"] = EngineFieldValue("Prénom Démo-Un", None, "front")
        custom_result = replace(base, fields=fields)

        outcome = compare_declared_with_extraction(SYNTHETIC_CNI_DECLARED_DATA, custom_result)
        assert outcome.field_verdicts["document_number"].status == VERDICT_INCONCLUSIVE
        assert outcome.field_verdicts["document_number"].reason == REASON_LOW_CONFIDENCE
        assert outcome.field_verdicts["last_name"].status == VERDICT_INCONCLUSIVE
        assert outcome.field_verdicts["last_name"].reason == REASON_LOW_CONFIDENCE
        assert outcome.field_verdicts["first_names"].status == VERDICT_INCONCLUSIVE
        assert outcome.field_verdicts["first_names"].reason == REASON_LOW_CONFIDENCE
        assert outcome.overall_result == VERDICT_INCONCLUSIVE

    @override_settings(
        VERIFICATION_MATCH_MIN_CONFIDENCE_STRICT=0.90,
        VERIFICATION_MATCH_MIN_CONFIDENCE_TEXT=0.82,
        VERIFICATION_NAME_MAX_EDIT_DISTANCE=0,
        VERIFICATION_NAME_MIN_LENGTH_FOR_TOLERANCE=7,
    )
    def test_get_matching_config_reads_django_settings(self) -> None:
        cfg = get_matching_config()
        assert cfg.min_confidence_strict == 0.90
        assert cfg.min_confidence_text == 0.82
        assert cfg.name_max_edit_distance == 0
        assert cfg.name_min_length_for_tolerance == 7


class TestSimulatedEngineScenariosAndContract:
    """Vérifie les 6 scénarios simulés, la version de contrat, engine_metadata et la sécurité."""

    @pytest.mark.parametrize(
        ("scenario", "expected_overall", "checked_field", "expected_field_status"),
        [
            (SCENARIO_PERFECT, VERDICT_MATCH, "last_name", VERDICT_MATCH),
            (SCENARIO_MISSING_ACCENT, VERDICT_MATCH, "last_name", VERDICT_MATCH),
            (SCENARIO_DATE_MISMATCH, VERDICT_MISMATCH, "date_of_birth", VERDICT_MISMATCH),
            (
                SCENARIO_UNREADABLE_FIELD,
                VERDICT_INCONCLUSIVE,
                "date_of_birth",
                VERDICT_INCONCLUSIVE,
            ),
            (
                SCENARIO_FRONT_MRZ_DISAGREEMENT,
                VERDICT_INCONCLUSIVE,
                "date_of_birth",
                VERDICT_INCONCLUSIVE,
            ),
            (
                SCENARIO_DOCUMENT_NUMBER_MISMATCH,
                VERDICT_MISMATCH,
                "document_number",
                VERDICT_MISMATCH,
            ),
        ],
    )
    def test_all_simulated_scenarios(
        self,
        scenario: str,
        expected_overall: str,
        checked_field: str,
        expected_field_status: str,
    ) -> None:
        result = _simulated_result(scenario)
        assert result.contract_version == ENGINE_CONTRACT_VERSION
        assert result.is_simulated is True

        outcome = compare_declared_with_extraction(SYNTHETIC_CNI_DECLARED_DATA, result)
        assert outcome.overall_result == expected_overall
        assert outcome.field_verdicts[checked_field].status == expected_field_status
        assert set(outcome.engine_metadata.keys()) == ENGINE_METADATA_ALLOWED_KEYS
        assert outcome.engine_metadata["is_simulated"] is True
        assert outcome.engine_metadata["contract_version"] == ENGINE_CONTRACT_VERSION

    def test_simulated_engine_rejects_unknown_scenario_and_empty_images(self) -> None:
        with pytest.raises(EngineConfigurationError, match="inconnu"):
            SimulatedDocumentEngine(scenario="not_a_real_scenario")

        engine = SimulatedDocumentEngine(scenario=SCENARIO_PERFECT)
        with pytest.raises(PermanentProcessingError) as front_exc:
            engine.process_document(b"", b"back")
        assert front_exc.value.code == "MISSING_REQUIRED_DOCUMENTS"

        with pytest.raises(PermanentProcessingError) as back_exc:
            engine.process_document(b"front", b"", document_type="national_id")
        assert back_exc.value.code == "MISSING_REQUIRED_DOCUMENTS"

    @pytest.mark.parametrize("bad_version", ["", "0.9", "2.0", "1.1"])
    def test_unknown_contract_version_raises_engine_contract_mismatch(
        self,
        bad_version: str,
    ) -> None:
        # Ajustement 7 : version de contrat inconnue => ENGINE_CONTRACT_MISMATCH.
        bad_result = replace(_simulated_result(), contract_version=bad_version)
        with pytest.raises(PermanentProcessingError) as exc_info:
            validate_engine_result_contract(bad_result)
        assert exc_info.value.code == ERROR_ENGINE_CONTRACT_MISMATCH

        with pytest.raises(PermanentProcessingError) as comp_exc:
            compare_declared_with_extraction(SYNTHETIC_CNI_DECLARED_DATA, bad_result)
        assert comp_exc.value.code == ERROR_ENGINE_CONTRACT_MISMATCH

    @pytest.mark.parametrize("bad_conf", [-0.01, 1.01, float("nan"), float("inf"), True])
    def test_invalid_confidence_bounds_raise_engine_contract_mismatch(
        self,
        bad_conf: object,
    ) -> None:
        bad_result = EngineProcessingResult(
            contract_version=ENGINE_CONTRACT_VERSION,
            fields={"last_name": EngineFieldValue("TEST", bad_conf, "front")},  # type: ignore[arg-type]
        )
        with pytest.raises(PermanentProcessingError) as exc_info:
            validate_engine_result_contract(bad_result)
        assert exc_info.value.code == ERROR_ENGINE_CONTRACT_MISMATCH

    def test_engine_metadata_whitelist_rejects_any_extra_key(self) -> None:
        # Ajustement 5 : liste blanche stricte, refus explicite de toute clé hors liste.
        valid_meta = build_safe_engine_metadata(_simulated_result(), mrz_checksums_valid=True)
        assert set(valid_meta.keys()) == ENGINE_METADATA_ALLOWED_KEYS
        assert validate_engine_metadata_whitelist(valid_meta) == valid_meta

        forbidden_keys = (
            "raw_mrz",
            "last_name",
            "extracted_data",
            "fields",
            "document_number",
        )
        for forbidden_key in forbidden_keys:
            polluted = dict(valid_meta)
            polluted[forbidden_key] = "SHOULD_BE_REJECTED"
            with pytest.raises(ValueError, match="Clés non autorisées"):
                validate_engine_metadata_whitelist(polluted)

    def test_engine_dataclasses_repr_never_exposes_pii_or_mrz(self) -> None:
        sentinel_name = "DEMO-SENTINEL-PII-999"
        sentinel_mrz = "IDTGOTG00000012<<<<<<<<<<<<<<<"
        field_val = EngineFieldValue(sentinel_name, 0.95, "front")
        mrz_block = EngineMRZBlock(format="TD1", lines=(sentinel_mrz, sentinel_mrz, sentinel_mrz))
        result = EngineProcessingResult(
            contract_version=ENGINE_CONTRACT_VERSION,
            fields={"last_name": field_val},
            mrz=mrz_block,
            engine_name="simulated_mvp",
            engine_version="1.0.0",
            is_simulated=True,
        )
        for rendered in (repr(field_val), repr(mrz_block), repr(result)):
            assert sentinel_name not in rendered
            assert sentinel_mrz not in rendered

    def test_production_validator_forbids_simulated_scenario(self) -> None:
        # Ajustement 2 : VERIFICATION_SIMULATED_SCENARIO strictement interdit en production.
        validate_production_verification_settings("")
        validate_production_verification_settings("   ")
        for forbidden_value in ("perfect", "date_mismatch", "  perfect  "):
            with pytest.raises(ImproperlyConfigured, match="VERIFICATION_SIMULATED_SCENARIO"):
                validate_production_verification_settings(forbidden_value)
