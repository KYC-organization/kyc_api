"""Tests d'intégration Phase 5B : chiffrement, POST verification, worker, GET, purge, zéro PII."""

import base64
import hashlib
import io
import json
import logging
import traceback
import uuid
from dataclasses import replace
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pillow_heif
import pytest
from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured
from django.core.files.uploadedfile import SimpleUploadedFile
from django.db import IntegrityError
from django.test import override_settings
from django.utils import timezone
from PIL import Image
from rest_framework.test import APIClient

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services.lifecycle import create_api_key
from apps.api_keys.services.seed import seed_api_key_scopes
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import Company, CompanyStatus, Membership, MembershipStatus
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import User
from apps.verifications.engine import (
    ENGINE_CONTRACT_VERSION,
    ERROR_ENGINE_CONTRACT_MISMATCH,
    SCENARIO_DATE_MISMATCH,
    SCENARIO_DOCUMENT_NUMBER_MISMATCH,
    SCENARIO_FRONT_MRZ_DISAGREEMENT,
    SCENARIO_MISSING_ACCENT,
    SCENARIO_PERFECT,
    SCENARIO_UNREADABLE_FIELD,
    SYNTHETIC_CNI_DECLARED_DATA,
    EngineFieldValue,
    EngineProcessingResult,
    PermanentProcessingError,
    SimulatedDocumentEngine,
    TransientProcessingError,
)
from apps.verifications.models import (
    Verification,
    VerificationComparisonResult,
    VerificationDocument,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services.crypto import (
    VerificationCryptoError,
    decrypt_declared_data,
    encrypt_declared_data,
)
from apps.verifications.services.processing import (
    ERROR_MAX_ATTEMPTS_EXCEEDED,
    acquire_verification_for_processing,
    mark_verification_completed,
    run_verification_processing,
)
from apps.verifications.services.recovery import recover_stalled_verifications
from apps.verifications.services.retention import purge_expired_verification_documents
from config.settings.validators import validate_production_verification_crypto_settings

_TEST_PEPPERS = {1: "test-v1-pepper-for-phase5b-tests-only"}
_KEY_V1 = Fernet.generate_key().decode("ascii")
_KEY_V2 = Fernet.generate_key().decode("ascii")


def _noop_guard(_company: Company, _actor: User) -> None:
    """Garde post-verrou sans effet pour les tests unitaires."""


def _make_image_bytes(fmt: str = "PNG") -> bytes:
    """Génère une image synthétique valide en mémoire (PNG ou JPEG)."""
    buf = io.BytesIO()
    Image.new("RGB", (240, 160), color=(40, 80, 120)).save(buf, format=fmt)
    return buf.getvalue()


def _make_uploaded_image(name: str, fmt: str = "PNG", content_type: str = "image/png"):
    """Construit un fichier uploadé multipart contenant une image synthétique valide."""
    return SimpleUploadedFile(name, _make_image_bytes(fmt), content_type=content_type)


def _create_tenant_and_key(
    slug: str,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
) -> tuple[Company, uuid.UUID, str]:
    """Crée une entreprise active, son propriétaire et une clé API B2B valide."""
    seed_api_key_scopes()
    suffix = uuid.uuid4().hex[:6]
    company = Company.objects.create(
        name=f"Societe {slug}",
        slug=f"{slug}-{suffix}",
        country_code="TG",
        status=CompanyStatus.ACTIVE,
    )
    roles = create_tenant_system_roles(company)
    owner = User.objects.create_user(
        email=f"{slug}-{suffix}@example.com",
        password="StrongPassword123!",
        is_active=True,
        is_email_verified=True,
    )
    Membership.objects.create(
        user=owner,
        company=company,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    with override_settings(
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        created = create_api_key(
            company=company,
            actor=owner,
            name="Cle Phase 5B",
            environment=environment,
            scope_codes=["verifications:create", "verifications:read"],
            ttl_days=30,
            post_lock_guard=_noop_guard,
        )
    return company, created.api_key.id, created.raw_key


def _auth_headers(raw_key: str) -> dict[str, str]:
    """Construit l'en-tête Authorization Api-Key."""
    return {"HTTP_AUTHORIZATION": f"Api-Key {raw_key}"}


class TestVersionedCryptoAndProdValidation:
    """Vérifie le chiffrement Fernet versionné, la rotation et les règles de production."""

    def test_encrypt_decrypt_roundtrip_and_key_rotation_v1_to_v2(self) -> None:
        sample = {"last_name": "EXEMPLETEST", "document_number": "0000-111-2222"}

        with override_settings(
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
        ):
            token_v1, version_v1 = encrypt_declared_data(sample)
            assert version_v1 == 1
            assert "EXEMPLETEST" not in token_v1
            assert "0000-111-2222" not in token_v1

        # Rotation vers v2 : v1 reste déchiffrable et les nouveaux chiffrements utilisent v2.
        with override_settings(
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1, 2: _KEY_V2},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=2,
        ):
            assert decrypt_declared_data(token_v1, version_v1) == sample
            token_v2, version_v2 = encrypt_declared_data(sample)
            assert version_v2 == 2
            assert decrypt_declared_data(token_v2, version_v2) == sample

        # Clé absente ou texte corrompu -> VerificationCryptoError sans divulguer de secret.
        with override_settings(
            VERIFICATION_DATA_ENCRYPTION_KEYS={2: _KEY_V2},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=2,
        ):
            with pytest.raises(VerificationCryptoError) as missing_exc:
                decrypt_declared_data(token_v1, 1)
            assert _KEY_V1 not in str(missing_exc.value)
            assert "EXEMPLETEST" not in str(missing_exc.value)

            with pytest.raises(VerificationCryptoError):
                decrypt_declared_data("corrupted-token", 2)

    def test_production_crypto_validator_enforces_dedicated_valid_keys(self) -> None:
        mfa_key = Fernet.generate_key().decode("ascii")
        validate_production_verification_crypto_settings(
            {1: _KEY_V1, 2: _KEY_V2},
            2,
            mfa_encryption_key=mfa_key,
        )

        with pytest.raises(ImproperlyConfigured, match="at least one key"):
            validate_production_verification_crypto_settings({}, 1, mfa_encryption_key=mfa_key)

        with pytest.raises(ImproperlyConfigured, match="ACTIVE_KEY_VERSION"):
            validate_production_verification_crypto_settings(
                {1: _KEY_V1},
                2,
                mfa_encryption_key=mfa_key,
            )

        placeholder = base64.urlsafe_b64encode(b"dev-only-verif-data-key-32bytes!").decode("ascii")
        with pytest.raises(ImproperlyConfigured, match="placeholder"):
            validate_production_verification_crypto_settings(
                {1: placeholder},
                1,
                mfa_encryption_key=mfa_key,
            )

        # Séparation stricte des domaines cryptographiques : distincte de MFA_ENCRYPTION_KEY.
        with pytest.raises(ImproperlyConfigured, match="distinct from MFA_ENCRYPTION_KEY"):
            validate_production_verification_crypto_settings(
                {1: mfa_key},
                1,
                mfa_encryption_key=mfa_key,
            )


@pytest.mark.django_db
def test_post_verification_mode_validates_declared_data_without_echoing_values(
    tmp_path: Path,
) -> None:
    """Vérifie 400 MISSING_REQUIRED / UNKNOWN / INVALID sans refléter aucune valeur soumise."""
    client = APIClient()
    company, _, raw_key = _create_tenant_and_key("post-decl-val")
    sentinel_secret = "VALEUR-SECRETE-DEMO-7711"

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
        VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
        VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
    ):
        # 1. Champ obligatoire manquant : le nom du champ est cité, jamais la valeur soumise.
        resp_missing = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(
                    {
                        "last_name": sentinel_secret,
                        "first_names": "Prénom Démo-Un",
                        "document_number": "0000-111-2222",
                    }
                ),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_missing.status_code == 400
        body_missing = resp_missing.json()
        assert body_missing["code"] == "MISSING_REQUIRED_DECLARED_FIELDS"
        assert "date_of_birth" in body_missing["detail"]
        assert sentinel_secret not in resp_missing.content.decode("utf-8")

        # 2. Clé inconnue dans declared_data -> 400 UNKNOWN_DECLARED_FIELDS (sans valeur).
        resp_unknown = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(
                    {
                        **SYNTHETIC_CNI_DECLARED_DATA,
                        "unauthorized_field": sentinel_secret,
                    }
                ),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_unknown.status_code == 400
        assert resp_unknown.json()["code"] == "UNKNOWN_DECLARED_FIELDS"
        assert "unauthorized_field" in resp_unknown.json()["detail"]
        assert sentinel_secret not in resp_unknown.content.decode("utf-8")

        # 3. Date invalide -> 400 INVALID_DECLARED_DATA sans refléter la valeur.
        resp_bad_date = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(
                    {
                        **SYNTHETIC_CNI_DECLARED_DATA,
                        "date_of_birth": sentinel_secret,
                    }
                ),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_bad_date.status_code == 400
        assert resp_bad_date.json()["code"] == "INVALID_DECLARED_DATA"
        assert "date_of_birth" in resp_bad_date.json()["detail"]
        assert sentinel_secret not in resp_bad_date.content.decode("utf-8")

        # 4. Payload trop volumineux -> 400 DECLARED_DATA_TOO_LARGE.
        with override_settings(VERIFICATION_MAX_DECLARED_DATA_BYTES=256):
            resp_big = client.post(
                "/api/v1/verifications",
                data={
                    "mode": VerificationMode.VERIFICATION,
                    "declared_data": json.dumps(
                        {
                            **SYNTHETIC_CNI_DECLARED_DATA,
                            "place_of_birth": "X" * 500,
                        }
                    ),
                    "front": _make_uploaded_image("front.png"),
                    "back": _make_uploaded_image("back.png"),
                },
                format="multipart",
                **_auth_headers(raw_key),
            )
            assert resp_big.status_code == 400
            assert resp_big.json()["code"] == "DECLARED_DATA_TOO_LARGE"

        # Aucun fichier ni ligne Verification créé sur rejets.
        assert Verification.objects.filter(company=company).count() == 0
        assert VerificationDocument.objects.count() == 0


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("scenario", "expected_result", "checked_field", "expected_field_status"),
    [
        (SCENARIO_PERFECT, VerificationComparisonResult.MATCH, "document_number", "match"),
        (SCENARIO_MISSING_ACCENT, VerificationComparisonResult.MATCH, "last_name", "match"),
        (
            SCENARIO_DATE_MISMATCH,
            VerificationComparisonResult.MISMATCH,
            "date_of_birth",
            "mismatch",
        ),
        (
            SCENARIO_DOCUMENT_NUMBER_MISMATCH,
            VerificationComparisonResult.MISMATCH,
            "document_number",
            "mismatch",
        ),
        (
            SCENARIO_UNREADABLE_FIELD,
            VerificationComparisonResult.INCONCLUSIVE,
            "date_of_birth",
            "inconclusive",
        ),
        (
            SCENARIO_FRONT_MRZ_DISAGREEMENT,
            VerificationComparisonResult.INCONCLUSIVE,
            "date_of_birth",
            "inconclusive",
        ),
    ],
)
def test_end_to_end_verification_mode_scenarios_and_original_bytes_forwarding(
    tmp_path: Path,
    scenario: str,
    expected_result: str,
    checked_field: str,
    expected_field_status: str,
) -> None:
    """Flux complet POST -> worker -> GET : verdicts exacts, octets originaux et effacement PII."""
    client = APIClient()
    company, _, raw_key = _create_tenant_and_key(f"e2e-{scenario[:8]}")
    front_bytes = _make_image_bytes("PNG")
    back_bytes = _make_image_bytes("JPEG")
    captured_inputs: dict[str, object] = {}

    class _SpySimulatedEngine(SimulatedDocumentEngine):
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
            captured_inputs["front_image"] = front_image
            captured_inputs["back_image"] = back_image
            captured_inputs["front_content_type"] = front_content_type
            captured_inputs["back_content_type"] = back_content_type
            return super().process_document(
                front_image,
                back_image,
                document_type,
                country,
                front_content_type=front_content_type,
                back_content_type=back_content_type,
            )

    # Envoi des 4 champs obligatoires uniquement -> champs optionnels = not_provided.
    required_payload = {
        "last_name": SYNTHETIC_CNI_DECLARED_DATA["last_name"],
        "first_names": SYNTHETIC_CNI_DECLARED_DATA["first_names"],
        "date_of_birth": SYNTHETIC_CNI_DECLARED_DATA["date_of_birth"],
        "document_number": SYNTHETIC_CNI_DECLARED_DATA["document_number"],
    }

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
        ),
        patch(
            "apps.verifications.services.verifications._enqueue_after_commit",
        ),
    ):
        post_resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(required_payload),
                "front": SimpleUploadedFile("front.png", front_bytes, content_type="image/png"),
                "back": SimpleUploadedFile("back.jpg", back_bytes, content_type="image/jpeg"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert post_resp.status_code == 201
        post_body = post_resp.json()
        verification_id = uuid.UUID(post_body["id"])
        assert post_body["status"] == VerificationStatus.PENDING
        assert post_body["comparison_result"] is None
        assert post_body["field_verdicts"] is None
        assert post_body["is_simulated"] is None

        # En pending, declared_data_encrypted est présent et chiffré (aucun clair en DB).
        verif = Verification.objects.get(pk=verification_id)
        assert verif.declared_data_encrypted != ""
        assert verif.declared_data_key_version == 1
        assert SYNTHETIC_CNI_DECLARED_DATA["last_name"] not in verif.declared_data_encrypted

        # Exécution du worker avec le scénario simulé.
        outcome = run_verification_processing(
            verification_id,
            engine=_SpySimulatedEngine(scenario=scenario),
        )
        assert outcome.status == "completed"

        # Images transmises telles que reçues (octets originaux + content_type, sans ré-encodage).
        assert captured_inputs["front_image"] == front_bytes
        assert captured_inputs["back_image"] == back_bytes
        assert captured_inputs["front_content_type"] == "image/png"
        assert captured_inputs["back_content_type"] == "image/jpeg"

        # Décision 3 : declared_data_encrypted effacé atomiquement dès completed.
        verif.refresh_from_db()
        assert verif.status == VerificationStatus.COMPLETED
        assert verif.declared_data_encrypted == ""
        assert verif.declared_data_key_version is None
        assert verif.comparison_result == expected_result

        get_resp = client.get(
            f"/api/v1/verifications/{verification_id}",
            **_auth_headers(raw_key),
        )
        assert get_resp.status_code == 200
        body = get_resp.json()
        assert body["status"] == VerificationStatus.COMPLETED
        assert body["comparison_result"] == expected_result
        assert body["is_simulated"] is True
        assert body["field_verdicts"][checked_field]["status"] == expected_field_status
        assert body["field_verdicts"]["expiry_date"]["status"] == "not_provided"
        assert body["field_verdicts"]["sex"]["status"] == "not_provided"
        assert body["field_verdicts"]["place_of_birth"]["status"] == "not_provided"
        # Jamais aucune valeur extraite ni déclarée dans la réponse GET.
        raw_text = get_resp.content.decode("utf-8")
        assert SYNTHETIC_CNI_DECLARED_DATA["last_name"] not in raw_text
        assert SYNTHETIC_CNI_DECLARED_DATA["document_number"] not in raw_text
        assert "TG0000001" not in raw_text
        assert "declared_data_encrypted" not in raw_text


@pytest.mark.django_db
def test_extraction_mode_exposes_null_comparison_result_and_field_verdicts(
    tmp_path: Path,
) -> None:
    """Décision 4 : en mode extraction, comparison_result et field_verdicts restent null."""
    client = APIClient()
    _, _, raw_key = _create_tenant_and_key("e2e-extract")

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
        ),
        patch("apps.verifications.services.verifications._enqueue_after_commit"),
    ):
        post_resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert post_resp.status_code == 201
        verification_id = uuid.UUID(post_resp.json()["id"])

        outcome = run_verification_processing(
            verification_id,
            engine=SimulatedDocumentEngine(scenario=SCENARIO_PERFECT),
        )
        assert outcome.status == "completed"

        get_resp = client.get(
            f"/api/v1/verifications/{verification_id}",
            **_auth_headers(raw_key),
        )
        assert get_resp.status_code == 200
        body = get_resp.json()
        assert body["status"] == VerificationStatus.COMPLETED
        assert body["comparison_result"] is None
        assert body["field_verdicts"] is None
        assert body["is_simulated"] is True


@pytest.mark.django_db
def test_declared_data_survives_retry_and_recovery_and_is_erased_on_terminal_and_purge(
    tmp_path: Path,
) -> None:
    """Décision 3 : conservé sur retry/rattrapage, effacé sur completed/failed et filet de purge."""
    client = APIClient()
    company, _, raw_key = _create_tenant_and_key("lifecycle")

    class _TransientThenOkEngine(SimulatedDocumentEngine):
        def __init__(self) -> None:
            super().__init__(scenario=SCENARIO_PERFECT)
            self.calls = 0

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
            self.calls += 1
            if self.calls == 1:
                raise TransientProcessingError("surcharge temporaire")
            return super().process_document(
                front_image,
                back_image,
                document_type,
                country,
                front_content_type=front_content_type,
                back_content_type=back_content_type,
            )

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
            VERIFICATION_MAX_PROCESSING_ATTEMPTS=3,
        ),
        patch("apps.verifications.services.verifications._enqueue_after_commit"),
        patch("apps.verifications.services.recovery.enqueue_verification_processing"),
    ):
        # Cas A : erreur transitoire puis reprise réussie -> declared_data survit au retry.
        resp_a = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(SYNTHETIC_CNI_DECLARED_DATA),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        verif_a = Verification.objects.get(pk=resp_a.json()["id"])
        engine_a = _TransientThenOkEngine()
        out_1 = run_verification_processing(verif_a.id, engine=engine_a)
        assert out_1.status == "retry_scheduled"
        verif_a.refresh_from_db()
        assert verif_a.status == VerificationStatus.PENDING
        assert verif_a.declared_data_encrypted != ""
        assert verif_a.declared_data_key_version == 1

        out_2 = run_verification_processing(verif_a.id, engine=engine_a)
        assert out_2.status == "completed"
        verif_a.refresh_from_db()
        assert verif_a.comparison_result == VerificationComparisonResult.MATCH
        assert verif_a.declared_data_encrypted == ""
        assert verif_a.declared_data_key_version is None

        # Cas B : échec au plafond lors du rattrapage Beat -> effacement atomique.
        resp_b = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(SYNTHETIC_CNI_DECLARED_DATA),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        verif_b = Verification.objects.get(pk=resp_b.json()["id"])
        stale_time = timezone.now() - timedelta(hours=2)
        Verification.objects.filter(pk=verif_b.id).update(
            status=VerificationStatus.PROCESSING,
            processing_started_at=stale_time,
            processing_attempts=3,
        )
        rec_summary = recover_stalled_verifications(now=timezone.now())
        assert rec_summary.failed_processing == 1
        verif_b.refresh_from_db()
        assert verif_b.status == VerificationStatus.FAILED
        assert verif_b.error_code == ERROR_MAX_ATTEMPTS_EXCEEDED
        assert verif_b.declared_data_encrypted == ""
        assert verif_b.declared_data_key_version is None

        # Cas C : filet de purge d'expiration sur un dossier pending jamais terminé.
        resp_c = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(SYNTHETIC_CNI_DECLARED_DATA),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        verif_c = Verification.objects.get(pk=resp_c.json()["id"])
        assert verif_c.declared_data_encrypted != ""
        future_time = verif_c.expires_at + timedelta(minutes=5)
        purge_summary = purge_expired_verification_documents(now=future_time)
        assert purge_summary.purged_verifications >= 1
        verif_c.refresh_from_db()
        assert verif_c.documents_purged_at is not None
        assert verif_c.declared_data_encrypted == ""
        assert verif_c.declared_data_key_version is None
        assert AuditLog.objects.filter(
            company_id=company.id,
            action=AuditAction.VERIFICATION_DOCUMENTS_PURGED,
            target_id=str(verif_c.id),
            metadata__declared_data_purged=True,
        ).exists()

        # Cas D : un dossier completed purgé conserve ses verdicts non-PII.
        verif_a.refresh_from_db()
        assert verif_a.documents_purged_at is not None
        assert verif_a.comparison_result == VerificationComparisonResult.MATCH
        assert verif_a.field_verdicts["last_name"]["status"] == "match"

        # Cas E : contrainte PostgreSQL ck_verif_declared_erased_on_terminal.
        with pytest.raises(IntegrityError):
            Verification.objects.filter(pk=verif_a.id).update(
                declared_data_encrypted="should-be-blocked-by-db",
                declared_data_key_version=1,
            )


@pytest.mark.django_db
def test_unknown_contract_version_and_engine_metadata_whitelist_in_worker(
    tmp_path: Path,
) -> None:
    """Ajustements 5 & 7 : ENGINE_CONTRACT_MISMATCH en worker et rejet liste blanche metadata."""
    client = APIClient()
    _, _, raw_key = _create_tenant_and_key("contract-meta")

    class _BadContractEngine(SimulatedDocumentEngine):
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
            res = super().process_document(front_image, back_image, document_type, country)
            return replace(res, contract_version="9.9")

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
        ),
        patch("apps.verifications.services.verifications._enqueue_after_commit"),
    ):
        resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(SYNTHETIC_CNI_DECLARED_DATA),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        verif_id = uuid.UUID(resp.json()["id"])
        outcome = run_verification_processing(verif_id, engine=_BadContractEngine())
        assert outcome.status == "failed"
        assert outcome.error_code == ERROR_ENGINE_CONTRACT_MISMATCH

        verif = Verification.objects.get(pk=verif_id)
        assert verif.status == VerificationStatus.FAILED
        assert verif.error_code == ERROR_ENGINE_CONTRACT_MISMATCH
        assert verif.declared_data_encrypted == ""
        assert verif.declared_data_key_version is None

        # Ajustement 5 : mark_verification_completed refuse toute clé hors liste blanche.
        resp_meta = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        meta_verif_id = uuid.UUID(resp_meta.json()["id"])
        acquired = acquire_verification_for_processing(meta_verif_id)
        assert acquired is not None
        with pytest.raises(ValueError, match="Clés non autorisées"):
            mark_verification_completed(
                meta_verif_id,
                expected_attempt=acquired.attempt,
                engine_metadata={
                    "engine_name": "simulated_mvp",
                    "engine_version": "1.0.0",
                    "contract_version": ENGINE_CONTRACT_VERSION,
                    "is_simulated": True,
                    "mrz_checksums_valid": True,
                    "raw_mrz": "SHOULD_NEVER_BE_STORED",
                },
            )


@pytest.mark.django_db
def test_zero_pii_leak_across_db_logs_http_celery_messages_and_exception_tracebacks(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Ajustement 3 : aucune fuite PII en DB, AuditLog, logs, HTTP, Celery ni tracebacks."""
    client = APIClient()
    company, _, raw_key = _create_tenant_and_key("zero-leak")
    sentinel_declared_name = "SENTINEL-DECLARED-NAME-8841"
    sentinel_declared_doc = "7777-888-9999"
    sentinel_extracted_val = "SENTINEL-EXTRACTED-VALUE-9931"

    celery_dispatched: list[dict[str, object]] = []

    def _capture_apply_async(*args: object, **kwargs: object) -> None:
        celery_dispatched.append({"args": args, "kwargs": kwargs})

    class _ExplodingSentinelEngine(SimulatedDocumentEngine):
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
            # Simule une panne inattendue dans le moteur avec une valeur extraite sentinelle.
            bad_res = EngineProcessingResult(
                contract_version="BAD-CONTRACT-VERSION",
                fields={
                    "last_name": EngineFieldValue(sentinel_extracted_val, 0.99, "front"),
                },
                engine_name="simulated_mvp",
                engine_version="1.0.0",
                is_simulated=True,
            )
            return bad_res

    declared_payload = {
        "last_name": sentinel_declared_name,
        "first_names": "Prénom Sentinelle-Test",
        "date_of_birth": "1990-01-01",
        "document_number": sentinel_declared_doc,
    }

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
        ),
        patch(
            "apps.verifications.tasks.process_verification.apply_async",
            side_effect=_capture_apply_async,
        ),
        caplog.at_level(logging.DEBUG),
    ):
        with pytest.MonkeyPatch.context():
            # Soumission POST + déclenchement du callback on_commit (capture message Celery).
            post_resp = client.post(
                "/api/v1/verifications",
                data={
                    "mode": VerificationMode.VERIFICATION,
                    "declared_data": json.dumps(declared_payload),
                    "front": _make_uploaded_image("front.png"),
                    "back": _make_uploaded_image("back.png"),
                },
                format="multipart",
                **_auth_headers(raw_key),
            )
        assert post_resp.status_code == 201
        verif_id = uuid.UUID(post_resp.json()["id"])

        # Exécute l'appel enqueue_verification_processing explicitement pour inspecter le message.
        from apps.verifications.services.processing import enqueue_verification_processing

        assert enqueue_verification_processing(verif_id) is True

        # Vérifie aussi une trace d'exception directe lors d'une erreur contrat moteur & crypto.
        captured_tracebacks: list[str] = []
        try:
            from apps.verifications.engine import validate_engine_result_contract

            validate_engine_result_contract(
                _ExplodingSentinelEngine().process_document(b"front", b"back")
            )
        except PermanentProcessingError:
            captured_tracebacks.append(traceback.format_exc())

        try:
            verif_row = Verification.objects.get(pk=verif_id)
            with override_settings(VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V2}):
                decrypt_declared_data(
                    verif_row.declared_data_encrypted,
                    int(verif_row.declared_data_key_version or 1),
                )
        except VerificationCryptoError:
            captured_tracebacks.append(traceback.format_exc())

        # Traitement worker qui échoue proprement (ENGINE_CONTRACT_MISMATCH) + efface declared_data.
        outcome = run_verification_processing(verif_id, engine=_ExplodingSentinelEngine())
        assert outcome.status == "failed"

        get_resp = client.get(
            f"/api/v1/verifications/{verif_id}",
            **_auth_headers(raw_key),
        )
        assert get_resp.status_code == 200

    # Assemble toutes les surfaces d'inspection : DB, AuditLog, logs, HTTP, Celery, tracebacks.
    surfaces = {
        "db_verification": json.dumps(
            list(Verification.objects.filter(pk=verif_id).values()),
            default=str,
        ),
        "db_audit": json.dumps(
            list(AuditLog.objects.filter(company_id=company.id).values()),
            default=str,
        ),
        "logs": caplog.text,
        "http_post": post_resp.content.decode("utf-8"),
        "http_get": get_resp.content.decode("utf-8"),
        "celery_messages": json.dumps(celery_dispatched, default=str),
        "exception_tracebacks": "\n".join(captured_tracebacks),
    }

    assert celery_dispatched, "Au moins un message Celery doit avoir été capturé."
    assert len(captured_tracebacks) == 2

    for sentinel in (sentinel_declared_name, sentinel_declared_doc, sentinel_extracted_val):
        for surface_name, blob in surfaces.items():
            assert sentinel not in blob, f"Fuite PII détectée dans {surface_name}."


@pytest.mark.django_db
def test_verdicts_are_strictly_isolated_by_company_and_environment(tmp_path: Path) -> None:
    """Vérifie l'isolation stricte (company, environment) sur la consultation des verdicts."""
    client = APIClient()
    company_a, _, key_a_sandbox = _create_tenant_and_key(
        "iso-a",
        environment=APIKeyEnvironment.SANDBOX,
    )
    _, _, key_b_sandbox = _create_tenant_and_key("iso-b", environment=APIKeyEnvironment.SANDBOX)
    owner_a = Membership.objects.get(company=company_a).user
    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        created_live = create_api_key(
            company=company_a,
            actor=owner_a,
            name="Cle Live",
            environment=APIKeyEnvironment.LIVE,
            scope_codes=["verifications:read"],
            ttl_days=30,
            post_lock_guard=_noop_guard,
        )
        key_a_live = created_live.raw_key

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
        ),
        patch("apps.verifications.services.verifications._enqueue_after_commit"),
    ):
        post_resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(SYNTHETIC_CNI_DECLARED_DATA),
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(key_a_sandbox),
        )
        verif_id = post_resp.json()["id"]
        run_verification_processing(
            uuid.UUID(verif_id),
            engine=SimulatedDocumentEngine(scenario=SCENARIO_PERFECT),
        )

        # Même entreprise + bon environnement -> 200 avec verdict.
        ok_resp = client.get(f"/api/v1/verifications/{verif_id}", **_auth_headers(key_a_sandbox))
        assert ok_resp.status_code == 200
        assert ok_resp.json()["comparison_result"] == VerificationComparisonResult.MATCH

        # Autre entreprise -> 404 uniforme.
        other_co_resp = client.get(
            f"/api/v1/verifications/{verif_id}",
            **_auth_headers(key_b_sandbox),
        )
        assert other_co_resp.status_code == 404

        # Même entreprise mais environnement live -> 404 uniforme.
        other_env_resp = client.get(
            f"/api/v1/verifications/{verif_id}",
            **_auth_headers(key_a_live),
        )
        assert other_env_resp.status_code == 404


@pytest.mark.django_db
def test_heic_and_heif_end_to_end_raw_bytes_and_content_type_forwarding(
    tmp_path: Path,
) -> None:
    """HEIC/HEIF sont stockés sans réencodage (SHA-256 intact) et transmis bruts au moteur."""
    pillow_heif.register_heif_opener()

    client = APIClient()
    company, _, raw_key = _create_tenant_and_key("heic-e2e")
    front_heic_bytes = _make_image_bytes("HEIF")
    back_heif_ba = bytearray(_make_image_bytes("HEIF"))
    back_heif_ba[8:12] = b"mif1"
    back_heif_bytes = bytes(back_heif_ba)

    captured: dict[str, object] = {}

    class _CapturingEngine(SimulatedDocumentEngine):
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
            captured["front_image"] = front_image
            captured["back_image"] = back_image
            captured["front_content_type"] = front_content_type
            captured["back_content_type"] = back_content_type
            return super().process_document(
                front_image,
                back_image,
                document_type,
                country,
                front_content_type=front_content_type,
                back_content_type=back_content_type,
            )

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
            VERIFICATION_DATA_ENCRYPTION_KEYS={1: _KEY_V1},
            VERIFICATION_DATA_ACTIVE_KEY_VERSION=1,
        ),
        patch("apps.verifications.services.verifications._enqueue_after_commit"),
    ):
        post_resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "declared_data": json.dumps(SYNTHETIC_CNI_DECLARED_DATA),
                # Noms volontairement génériques : détection stricte par magic bytes uniquement.
                "front": SimpleUploadedFile(
                    "upload_1.bin",
                    front_heic_bytes,
                    content_type="application/octet-stream",
                ),
                "back": SimpleUploadedFile(
                    "upload_2.bin",
                    back_heif_bytes,
                    content_type="application/octet-stream",
                ),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert post_resp.status_code == 201
        payload = post_resp.json()
        assert [doc["content_type"] for doc in payload["documents"]] == [
            "image/heic",
            "image/heif",
        ]

        verif_id = uuid.UUID(payload["id"])
        docs = {
            doc.document_side: doc
            for doc in VerificationDocument.objects.filter(verification_id=verif_id)
        }
        assert docs["front"].storage_key.endswith(".heic")
        assert docs["back"].storage_key.endswith(".heif")
        assert docs["front"].sha256 == hashlib.sha256(front_heic_bytes).hexdigest()
        assert docs["back"].sha256 == hashlib.sha256(back_heif_bytes).hexdigest()

        run_verification_processing(verif_id, engine=_CapturingEngine(scenario=SCENARIO_PERFECT))

        assert captured["front_image"] == front_heic_bytes
        assert captured["back_image"] == back_heif_bytes
        assert captured["front_content_type"] == "image/heic"
        assert captured["back_content_type"] == "image/heif"

        get_resp = client.get(f"/api/v1/verifications/{verif_id}", **_auth_headers(raw_key))
        assert get_resp.status_code == 200
        assert get_resp.json()["status"] == VerificationStatus.COMPLETED
        assert get_resp.json()["comparison_result"] == VerificationComparisonResult.MATCH
        assert Verification.objects.get(pk=verif_id, company=company).declared_data_encrypted == ""
