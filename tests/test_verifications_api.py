"""Tests PostgreSQL 16 des endpoints B2B /api/v1/verifications (Phase 3B)."""

import io
import logging
import uuid
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from django.core.cache import cache
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
from django.test.client import BOUNDARY, MULTIPART_CONTENT, encode_multipart
from django.utils import timezone
from PIL import Image
from rest_framework.test import APIClient, APIRequestFactory

from apps.api_keys.models import APIKey, APIKeyEnvironment, APIKeyStatus
from apps.api_keys.services.lifecycle import create_api_key
from apps.api_keys.services.seed import seed_api_key_scopes
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import Company, CompanyStatus, Membership, MembershipStatus
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import User
from apps.verifications.exceptions import PrivateStorageError
from apps.verifications.models import (
    Verification,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services.verifications import create_verification
from apps.verifications.views import VerificationListCreateView

_TEST_PEPPERS = {1: "phase3b-test-pepper-v1-non-prod"}


def _noop_guard(_company: Company, _actor: User) -> None:
    """Garde factice réservée aux appels de préparation de clé API dans les tests."""


def _make_image_bytes(
    fmt: str = "PNG",
    size: tuple[int, int] = (200, 140),
    color: tuple[int, int, int] = (20, 80, 140),
) -> bytes:
    """Génère en mémoire une image valide au format demandé."""
    buf = io.BytesIO()
    Image.new("RGB", size, color=color).save(buf, format=fmt)
    return buf.getvalue()


def _make_uploaded_image(
    name: str = "cni_front.png",
    *,
    fmt: str = "PNG",
    content_type: str = "image/png",
    color: tuple[int, int, int] = (20, 80, 140),
) -> SimpleUploadedFile:
    """Construit un fichier image uploadable pour les requêtes multipart de test."""
    return SimpleUploadedFile(name, _make_image_bytes(fmt, color=color), content_type=content_type)


def _list_files_under(root: Path) -> list[Path]:
    """Liste récursivement tous les fichiers réguliers présents sous root."""
    if not root.exists():
        return []
    return [path for path in root.rglob("*") if path.is_file()]


def _create_company_and_key(
    prefix: str,
    *,
    company_status: str = CompanyStatus.ACTIVE,
    environment: str = APIKeyEnvironment.SANDBOX,
    scopes: list[str] | None = None,
) -> tuple[Company, APIKey, str, User]:
    """Crée une entreprise, son propriétaire et une clé API B2B avec les scopes voulus."""
    seed_api_key_scopes()
    suffix = uuid.uuid4().hex[:8]
    creation_status = (
        CompanyStatus.ACTIVE if environment == APIKeyEnvironment.LIVE else CompanyStatus.SANDBOX
    )
    initial_status = (
        company_status
        if company_status in (CompanyStatus.SANDBOX, CompanyStatus.ACTIVE)
        else creation_status
    )
    company = Company.objects.create(
        name=f"Entreprise {prefix} {suffix}",
        slug=f"{prefix}-{suffix}",
        country_code="TG",
        status=initial_status,
    )
    roles = create_tenant_system_roles(company)
    owner = User.objects.create_user(
        email=f"{prefix}-{suffix}@example.com",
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

    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        created = create_api_key(
            company=company,
            actor=owner,
            name=f"Cle {prefix}",
            environment=environment,
            scope_codes=scopes or ["verifications:create", "verifications:read"],
            ttl_days=30,
            post_lock_guard=_noop_guard,
        )

    if company.status != company_status:
        Company.objects.filter(pk=company.pk).update(status=company_status)
        company.refresh_from_db()

    return company, created.api_key, created.raw_key, owner


def _auth_headers(raw_key: str) -> dict[str, str]:
    """Construit l'en-tête HTTP Authorization: Api-Key <secret>."""
    return {"HTTP_AUTHORIZATION": f"Api-Key {raw_key}"}


class _ForbidReadStream:
    """Flux WSGI de test échouant immédiatement si le serveur tente de lire le corps."""

    def __init__(self) -> None:
        self.read_called = False

    def read(self, size: int = -1) -> bytes:
        self.read_called = True
        raise AssertionError("Le corps de la requête ne doit jamais être lu.")


class _BoundedChunkedStream:
    """Flux WSGI sans Content-Length comptant précisément les octets consommés."""

    def __init__(self, payload: bytes) -> None:
        self._payload = payload
        self._offset = 0
        self.bytes_read = 0

    def read(self, size: int = -1) -> bytes:
        if self._offset >= len(self._payload):
            return b""
        if size is None or size < 0:
            end = len(self._payload)
        else:
            end = min(len(self._payload), self._offset + size)
        chunk = self._payload[self._offset : end]
        self._offset = end
        self.bytes_read += len(chunk)
        return chunk


@pytest.fixture(autouse=True)
def _clear_throttle_cache() -> None:
    """Réinitialise le cache Django entre tests pour isoler les compteurs de throttle."""
    cache.clear()


# ---------------------------------------------------------------------------
# 1. Authentification, scopes, cycle de vie des clés et statut entreprise
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_verifications_auth_scopes_lifecycle_and_company_status(tmp_path: Path) -> None:
    """Contrôle 401/403 pour absence d'auth, session seule, clé inactive, entreprise et scopes."""
    client = APIClient()
    company_active, _, key_read_only, owner = _create_company_and_key(
        "auth-ro",
        company_status=CompanyStatus.ACTIVE,
        scopes=["verifications:read"],
    )
    _, _, key_create_only, _ = _create_company_and_key(
        "auth-co",
        company_status=CompanyStatus.ACTIVE,
        scopes=["verifications:create"],
    )
    _, expired_key, raw_expired, _ = _create_company_and_key(
        "auth-exp",
        company_status=CompanyStatus.ACTIVE,
    )
    APIKey.objects.filter(pk=expired_key.pk).update(
        created_at=timezone.now() - timedelta(days=5),
        expires_at=timezone.now() - timedelta(minutes=1),
    )
    _, revoked_key, raw_revoked, _ = _create_company_and_key(
        "auth-rev",
        company_status=CompanyStatus.ACTIVE,
    )
    APIKey.objects.filter(pk=revoked_key.pk).update(
        status=APIKeyStatus.REVOKED,
        revoked_at=timezone.now(),
    )
    _, _, key_suspended, _ = _create_company_and_key(
        "auth-susp",
        company_status=CompanyStatus.SUSPENDED,
    )

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        # Absence d'en-tête Authorization -> 401 sans Set-Cookie et avec Cache-Control: no-store.
        resp_anon = client.get("/api/v1/verifications")
        assert resp_anon.status_code == 401
        assert resp_anon.json()["code"] == "AUTHENTICATION_REQUIRED"
        assert resp_anon["Cache-Control"] == "no-store"
        assert "Set-Cookie" not in resp_anon

        # Session Django sans Api-Key refusée (surface strictement disjointe).
        client.force_login(owner)
        resp_session = client.get("/api/v1/verifications")
        assert resp_session.status_code == 401
        client.logout()

        # Clé expirée et clé révoquée -> 401 uniforme.
        for bad_key in (raw_expired, raw_revoked):
            resp_bad = client.get("/api/v1/verifications", **_auth_headers(bad_key))
            assert resp_bad.status_code == 401
            assert resp_bad.json()["code"] == "INVALID_API_KEY"
            assert "Set-Cookie" not in resp_bad

        # Entreprise suspendue -> 403 COMPANY_SUSPENDED.
        resp_susp = client.get("/api/v1/verifications", **_auth_headers(key_suspended))
        assert resp_susp.status_code == 403
        assert resp_susp.json()["code"] == "COMPANY_SUSPENDED"

        # Scope manquant sur POST (verifications:read uniquement) -> 403.
        resp_post_forbidden = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(key_read_only),
        )
        assert resp_post_forbidden.status_code == 403
        assert resp_post_forbidden.json()["code"] == "MISSING_API_KEY_SCOPE"

        # Scope manquant sur GET liste et détail (verifications:create uniquement) -> 403.
        resp_list_forbidden = client.get("/api/v1/verifications", **_auth_headers(key_create_only))
        assert resp_list_forbidden.status_code == 403
        assert resp_list_forbidden.json()["code"] == "MISSING_API_KEY_SCOPE"

        resp_detail_forbidden = client.get(
            f"/api/v1/verifications/{uuid.uuid4()}",
            **_auth_headers(key_create_only),
        )
        assert resp_detail_forbidden.status_code == 403
        assert resp_detail_forbidden.json()["code"] == "MISSING_API_KEY_SCOPE"

        assert company_active.verifications.count() == 0


# ---------------------------------------------------------------------------
# 2. Auth, scope et throttle AVANT toute lecture du corps (ajustement #2)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_auth_scope_and_throttle_reject_before_reading_request_body(tmp_path: Path) -> None:
    """Clé invalide, scope manquant ou throttle rejettent avant toute lecture du flux."""
    _, _, key_read_only, _ = _create_company_and_key(
        "preparse-ro",
        scopes=["verifications:read"],
    )
    _, _, key_create, _ = _create_company_and_key(
        "preparse-cr",
        scopes=["verifications:create"],
    )
    factory = APIRequestFactory()
    view = VerificationListCreateView.as_view()

    def _dispatch_with_spy_stream(
        raw_key: str,
        content_length: int,
    ) -> tuple[Any, _ForbidReadStream]:
        spy_stream = _ForbidReadStream()
        request = factory.generic(
            "POST",
            "/api/v1/verifications",
            data=b"",
            content_type=f"multipart/form-data; boundary={BOUNDARY}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
            CONTENT_LENGTH=str(content_length),
        )
        # Remplace le flux WSGI pour garantir qu'aucun octet du corps ne soit lu.
        request._stream = spy_stream
        return view(request), spy_stream

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        # 1. Clé invalide + énorme Content-Length (500 Mo) -> 401 sans lecture du corps.
        resp_401, stream_401 = _dispatch_with_spy_stream(
            "sk_test_invalid12345_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            500 * 1024 * 1024,
        )
        assert resp_401.status_code == 401
        assert resp_401.data["code"] == "INVALID_API_KEY"
        assert stream_401.read_called is False

        # 2. Scope manquant + gros corps -> 403 sans lecture du corps.
        resp_403, stream_403 = _dispatch_with_spy_stream(key_read_only, 500 * 1024 * 1024)
        assert resp_403.status_code == 403
        assert resp_403.data["code"] == "MISSING_API_KEY_SCOPE"
        assert stream_403.read_called is False

        # 3. Throttle épuisé + gros corps -> 429 sans lecture du corps.
        client = APIClient()
        with override_settings(
            REST_FRAMEWORK={
                "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
                "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
                "DEFAULT_THROTTLE_RATES": {
                    "verifications_create": "1/min",
                    "verifications_read": "120/min",
                },
            }
        ):
            first_resp = client.post(
                "/api/v1/verifications",
                data={
                    "mode": VerificationMode.EXTRACTION,
                    "front": _make_uploaded_image("front.png"),
                    "back": _make_uploaded_image("back.png"),
                },
                format="multipart",
                **_auth_headers(key_create),
            )
            assert first_resp.status_code == 201

            resp_429, stream_429 = _dispatch_with_spy_stream(key_create, 500 * 1024 * 1024)
            assert resp_429.status_code == 429
            assert resp_429.data["code"] == "RATE_LIMIT_EXCEEDED"
            assert stream_429.read_called is False


# ---------------------------------------------------------------------------
# 3. POST /api/v1/verifications nominal, recto/verso requis, mode et selfie
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_post_verifications_nominal_requires_front_and_back_in_extraction_mode(
    tmp_path: Path,
) -> None:
    """POST crée une vérification pending avec front+back en mode extraction sans fuite interne."""
    client = APIClient()
    company, _, raw_key, _ = _create_company_and_key(
        "post-ok",
        environment=APIKeyEnvironment.SANDBOX,
    )
    # VerificationDocumentSide reste strictement limité à front et back (aucune valeur selfie).
    assert VerificationDocumentSide.values == ["front", "back"]

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "document_type": "national_id",
                "country": "tg",
                "external_reference": "  DOSSIER-2026-001  ",
                "front": _make_uploaded_image(
                    "mon_cni_recto.jpg",
                    fmt="JPEG",
                    content_type="image/jpeg",
                ),
                "back": _make_uploaded_image(
                    "mon_cni_verso.webp",
                    fmt="WEBP",
                    content_type="image/webp",
                ),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp.status_code == 201
        assert resp["Cache-Control"] == "no-store"
        assert "Set-Cookie" not in resp
        body = resp.json()
        assert body["status"] == VerificationStatus.PENDING
        assert body["environment"] == APIKeyEnvironment.SANDBOX
        assert body["mode"] == VerificationMode.EXTRACTION
        assert body["document_type"] == "national_id"
        assert body["country"] == "TG"
        assert body["external_reference"] == "DOSSIER-2026-001"
        assert [doc["document_side"] for doc in body["documents"]] == ["front", "back"]
        assert [doc["content_type"] for doc in body["documents"]] == ["image/jpeg", "image/webp"]
        # Jamais de storage_key, sha256 ni nom de fichier client dans la réponse.
        for doc_payload in body["documents"]:
            assert "storage_key" not in doc_payload
            assert "sha256" not in doc_payload
        assert "mon_cni_recto.jpg" not in str(body)
        assert "mon_cni_verso.webp" not in str(body)
        assert company.verifications.count() == 1
        assert VerificationDocument.objects.count() == 2
        assert len(_list_files_under(tmp_path)) == 2


@pytest.mark.django_db
def test_post_verifications_requires_both_front_and_back_and_rejects_duplicates(
    tmp_path: Path,
) -> None:
    """L'absence de front ou back renvoie 400 MISSING_DOCUMENT ; un doublon renvoie 400."""
    client = APIClient()
    company, _, raw_key, _ = _create_company_and_key("post-req-sides")
    secret_ref = "REF_CNI_PRIVE_12345"

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        # 1. front seul sans back -> 400 MISSING_DOCUMENT + AuditLog sans PII.
        resp_no_back = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "external_reference": secret_ref,
                "front": _make_uploaded_image("front.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_no_back.status_code == 400
        assert resp_no_back.json()["code"] == "MISSING_DOCUMENT"
        assert secret_ref not in resp_no_back.content.decode("utf-8")

        # 2. back seul sans front -> 400 MISSING_DOCUMENT + AuditLog sans PII.
        resp_no_front = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "external_reference": secret_ref,
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_no_front.status_code == 400
        assert resp_no_front.json()["code"] == "MISSING_DOCUMENT"

        # 3. Deux fichiers front (doublon) -> 400 TOO_MANY_FILES.
        encoded_dup_front = encode_multipart(
            BOUNDARY,
            {
                "mode": VerificationMode.EXTRACTION,
                "front": [
                    _make_uploaded_image("f1.png"),
                    _make_uploaded_image("f2.png"),
                ],
            },
        )
        resp_dup_front = client.generic(
            "POST",
            "/api/v1/verifications",
            data=encoded_dup_front,
            content_type=MULTIPART_CONTENT,
            **_auth_headers(raw_key),
        )
        assert resp_dup_front.status_code == 400
        assert resp_dup_front.json()["code"] == "TOO_MANY_FILES"

        # 4. Trois fichiers (front + 2 back) -> 400 TOO_MANY_FILES.
        encoded_three = encode_multipart(
            BOUNDARY,
            {
                "mode": VerificationMode.EXTRACTION,
                "front": _make_uploaded_image("f1.png"),
                "back": [
                    _make_uploaded_image("b1.png"),
                    _make_uploaded_image("b2.png"),
                ],
            },
        )
        resp_three = client.generic(
            "POST",
            "/api/v1/verifications",
            data=encoded_three,
            content_type=MULTIPART_CONTENT,
            **_auth_headers(raw_key),
        )
        assert resp_three.status_code == 400
        assert resp_three.json()["code"] == "TOO_MANY_FILES"

        assert _list_files_under(tmp_path) == []
        assert Verification.objects.filter(company=company).count() == 0
        assert VerificationDocument.objects.count() == 0

        # Vérifie que les rejets MISSING_DOCUMENT et TOO_MANY_FILES sont audités sans PII.
        rejected_logs = list(
            AuditLog.objects.filter(
                company_id=company.id,
                action=AuditAction.VERIFICATION_REJECTED,
            )
        )
        reasons = [entry.metadata.get("reason") for entry in rejected_logs]
        assert reasons.count("MISSING_DOCUMENT") == 2
        assert reasons.count("TOO_MANY_FILES") == 2
        for entry in rejected_logs:
            assert secret_ref not in str(entry.metadata)


@pytest.mark.django_db
def test_post_verifications_rejects_mode_verification_as_not_available(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """mode=verification sans declared_data renvoie 400 sans écrire sur disque."""
    client = APIClient()
    company, _, raw_key, _ = _create_company_and_key("post-mode-na")

    from apps.verifications.services import verifications as verif_service

    write_called = {"count": 0}

    def _spy_write(storage_key: str, content: bytes) -> Path:
        write_called["count"] += 1
        raise AssertionError("write_private_document ne doit jamais être appelé.")

    monkeypatch.setattr(verif_service, "write_private_document", _spy_write)

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        resp = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.VERIFICATION,
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp.status_code == 400
        assert resp.json()["code"] == "MISSING_REQUIRED_DECLARED_FIELDS"
        assert write_called["count"] == 0
        assert _list_files_under(tmp_path) == []
        assert Verification.objects.filter(company=company).count() == 0
        assert VerificationDocument.objects.count() == 0
        assert AuditLog.objects.filter(
            company_id=company.id,
            action=AuditAction.VERIFICATION_REJECTED,
            metadata__reason="MISSING_REQUIRED_DECLARED_FIELDS",
        ).exists()


@pytest.mark.django_db
def test_post_verifications_rejects_selfie_unknown_fields_and_invalid_content_type(
    tmp_path: Path,
) -> None:
    """Champs inconnus (selfie, face, photo, company_id...), declared_data en extraction et JSON."""
    client = APIClient()
    company, _, raw_key, _ = _create_company_and_key("post-unknown")

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        # Envoi de selfie/face/photo/extra avec front ET back valides -> 400 UNKNOWN_FIELDS.
        for extra_field in (
            {"selfie": _make_uploaded_image("selfie.png")},
            {"face": _make_uploaded_image("face.png")},
            {"photo": _make_uploaded_image("photo.png")},
            {"extra_doc": _make_uploaded_image("extra.png")},
            {"selfie": "texte_non_autorise"},
            {"company_id": str(uuid.uuid4())},
            {"environment": "live"},
            {"status": "completed"},
        ):
            resp = client.post(
                "/api/v1/verifications",
                data={
                    "mode": VerificationMode.EXTRACTION,
                    "front": _make_uploaded_image("front.png"),
                    "back": _make_uploaded_image("back.png"),
                    **extra_field,
                },
                format="multipart",
                **_auth_headers(raw_key),
            )
            assert resp.status_code == 400
            assert resp.json()["code"] == "UNKNOWN_FIELDS"

        # En mode extraction, declared_data est refusé (400 DECLARED_DATA_NOT_ALLOWED).
        resp_decl = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "front": _make_uploaded_image("front.png"),
                "back": _make_uploaded_image("back.png"),
                "declared_data": '{"last_name":"EXEMPLETEST"}',
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_decl.status_code == 400
        assert resp_decl.json()["code"] == "DECLARED_DATA_NOT_ALLOWED"

        # Content-Type JSON refusé (415).
        resp_json = client.post(
            "/api/v1/verifications",
            data={"mode": VerificationMode.EXTRACTION},
            format="json",
            **_auth_headers(raw_key),
        )
        assert resp_json.status_code == 415
        assert resp_json.json()["code"] == "UNSUPPORTED_MEDIA_TYPE"

        assert _list_files_under(tmp_path) == []
        assert Verification.objects.filter(company=company).count() == 0
        assert VerificationDocument.objects.count() == 0
        assert (
            AuditLog.objects.filter(
                company_id=company.id,
                action=AuditAction.VERIFICATION_REJECTED,
                metadata__reason="UNKNOWN_FIELDS",
            ).count()
            == 8
        )


@pytest.mark.django_db
def test_post_verifications_payload_limits_413_before_and_during_stream_without_disk(
    tmp_path: Path,
) -> None:
    """Rejet 413 via Content-Length, sans Content-Length (flux borné) et via UploadHandler."""
    _, _, raw_key, _ = _create_company_and_key("post-413")
    factory = APIRequestFactory()
    view = VerificationListCreateView.as_view()

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
        VERIFICATION_MAX_REQUEST_BYTES=4096,
        VERIFICATION_MAX_DOCUMENT_BYTES=2048,
        VERIFICATION_MAX_FILES_PER_REQUEST=2,
    ):
        # 1. Content-Length > limite -> 413 avant lecture du flux.
        spy_stream = _ForbidReadStream()
        req_header_413 = factory.generic(
            "POST",
            "/api/v1/verifications",
            data=b"",
            content_type=f"multipart/form-data; boundary={BOUNDARY}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
            CONTENT_LENGTH="999999",
        )
        req_header_413._stream = spy_stream
        resp_header_413 = view(req_header_413)
        assert resp_header_413.status_code == 413
        assert resp_header_413.data["code"] == "PAYLOAD_TOO_LARGE"
        assert spy_stream.read_called is False

        # 2. Absence de Content-Length (flux chunked de 200 Ko) -> arrêt borné et 413.
        oversized_raw = b"X" * (200 * 1024)
        chunked_stream = _BoundedChunkedStream(oversized_raw)
        req_chunked = factory.generic(
            "POST",
            "/api/v1/verifications",
            data=b"",
            content_type=f"multipart/form-data; boundary={BOUNDARY}",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
        )
        req_chunked.META.pop("CONTENT_LENGTH", None)
        req_chunked._stream = chunked_stream
        resp_chunked = view(req_chunked)
        assert resp_chunked.status_code == 413
        assert resp_chunked.data["code"] == "PAYLOAD_TOO_LARGE"
        assert chunked_stream.bytes_read <= 4096 + 64 * 1024
        assert chunked_stream.bytes_read < len(oversized_raw)

        # 3. Content-Length <= max_request_bytes mais fichier > max_document_bytes -> 413.
        oversized_file = SimpleUploadedFile("front.png", b"\x89PNG" + b"0" * 3000)
        client = APIClient()
        resp_file_413 = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "front": oversized_file,
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_file_413.status_code == 413
        assert resp_file_413.json()["code"] == "PAYLOAD_TOO_LARGE"

        # 4. Plus de 2 fichiers sur champs autorisés (front en double + back) -> 400 TOO_MANY_FILES.
        encoded_3_files = encode_multipart(
            BOUNDARY,
            {
                "mode": VerificationMode.EXTRACTION,
                "front": [
                    _make_uploaded_image("f1.png"),
                    _make_uploaded_image("f2.png"),
                ],
                "back": _make_uploaded_image("b1.png"),
            },
        )
        with override_settings(
            VERIFICATION_MAX_REQUEST_BYTES=512 * 1024,
            VERIFICATION_MAX_DOCUMENT_BYTES=256 * 1024,
        ):
            resp_too_many = client.generic(
                "POST",
                "/api/v1/verifications",
                data=encoded_3_files,
                content_type=MULTIPART_CONTENT,
                **_auth_headers(raw_key),
            )
        assert resp_too_many.status_code == 400
        assert resp_too_many.json()["code"] == "TOO_MANY_FILES"

        assert _list_files_under(tmp_path) == []
        assert Verification.objects.count() == 0


# ---------------------------------------------------------------------------
# 4. Validation des deux faces avant stockage et atomicité en cas d'échec I/O
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_validation_before_storage_and_atomicity_on_back_io_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """front et back sont validés avant toute écriture ; un échec I/O sur back nettoie front."""
    client = APIClient()
    company, _, raw_key, _ = _create_company_and_key("atomic")

    from apps.verifications.services import verifications as verif_service

    real_write = verif_service.write_private_document

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        # Cas A : front valide + back invalide -> 400 et 0 appel à write_private_document.
        validation_write_calls = {"count": 0}

        def _spy_write_no_call(storage_key: str, content: bytes) -> Path:
            validation_write_calls["count"] += 1
            return real_write(storage_key, content)

        monkeypatch.setattr(verif_service, "write_private_document", _spy_write_no_call)

        bad_back = SimpleUploadedFile(
            "back.jpg",
            b"NOT_AN_IMAGE_PAYLOAD",
            content_type="image/jpeg",
        )
        resp_invalid_back = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "front": _make_uploaded_image("front.png"),
                "back": bad_back,
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_invalid_back.status_code == 400
        assert resp_invalid_back.json()["code"] == "UNSUPPORTED_DOCUMENT_TYPE"
        # Aucune écriture disque n'a été tentée pour front puisque back a échoué à la validation.
        assert validation_write_calls["count"] == 0
        assert _list_files_under(tmp_path) == []
        assert Verification.objects.filter(company=company).count() == 0
        assert VerificationDocument.objects.count() == 0
        assert AuditLog.objects.filter(
            company_id=company.id,
            action=AuditAction.VERIFICATION_REJECTED,
            metadata__document_side="back",
        ).exists()

        # Cas B : échec I/O sur la 2e écriture disque (back) après écriture réelle de front.
        io_write_calls = {"count": 0}

        def _fail_on_second_write(storage_key: str, content: bytes) -> Path:
            io_write_calls["count"] += 1
            if io_write_calls["count"] == 2:
                # Vérifie que le fichier front existe bien sur disque avant l'échec de back.
                assert len(_list_files_under(tmp_path)) == 1
                raise PrivateStorageError("Erreur I/O simulée sur back.", code="STORAGE_IO_ERROR")
            return real_write(storage_key, content)

        monkeypatch.setattr(verif_service, "write_private_document", _fail_on_second_write)

        resp_io_fail = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "front": _make_uploaded_image("front2.png"),
                "back": _make_uploaded_image("back2.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_io_fail.status_code == 500
        assert resp_io_fail.json()["code"] == "STORAGE_IO_ERROR"
        assert io_write_calls["count"] == 2
        assert _list_files_under(tmp_path) == []
        assert Verification.objects.filter(company=company).count() == 0
        assert VerificationDocument.objects.count() == 0


# ---------------------------------------------------------------------------
# 5. external_reference et absence de fuite dans réponses, logs et AuditLog
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_external_reference_rules_and_zero_sensitive_leakage(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """external_reference interdit les non-imprimables / >128 chars et ne fuit jamais."""
    client = APIClient()
    company, _, raw_key, _ = _create_company_and_key("no-leak")
    secret_ref = "CNI_SENSIBLE_99887766"
    secret_filename = "../../CNI_KOFFI_776655.jpg"
    secret_payload = b"PAYLOAD_CNI_CONFIDENTIEL_554433"

    with (
        override_settings(
            PRIVATE_STORAGE_ROOT=tmp_path,
            API_KEY_PEPPERS=_TEST_PEPPERS,
            API_KEY_ACTIVE_PEPPER_VERSION=1,
        ),
        caplog.at_level(logging.DEBUG),
    ):
        # 1. Caractères non imprimables et longueur > 128 rejetés sans écho.
        bad_refs = (
            f"{secret_ref}\nINJECTED",
            f"{secret_ref}\x00",
            f"{secret_ref}\tTAB",
            "A" * 129,
        )
        for bad_ref in bad_refs:
            resp_ref = client.post(
                "/api/v1/verifications",
                data={
                    "mode": VerificationMode.EXTRACTION,
                    "external_reference": bad_ref,
                    "front": _make_uploaded_image("front.png"),
                    "back": _make_uploaded_image("back.png"),
                },
                format="multipart",
                **_auth_headers(raw_key),
            )
            assert resp_ref.status_code == 400
            assert resp_ref.json()["code"] == "INVALID_EXTERNAL_REFERENCE"
            assert secret_ref not in resp_ref.content.decode("utf-8")

        # 2. Fichier invalide contenant des données sensibles et nom de fichier sensible.
        resp_bad_file = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "external_reference": secret_ref,
                "front": SimpleUploadedFile(
                    secret_filename,
                    secret_payload,
                    content_type="image/jpeg",
                ),
                "back": _make_uploaded_image("back.png"),
            },
            format="multipart",
            **_auth_headers(raw_key),
        )
        assert resp_bad_file.status_code == 400
        assert resp_bad_file.json()["code"] == "UNSUPPORTED_DOCUMENT_TYPE"
        body_text = resp_bad_file.content.decode("utf-8")
        assert secret_ref not in body_text
        assert "CNI_KOFFI" not in body_text
        assert "PAYLOAD_CNI" not in body_text

    # Aucune fuite dans AuditLog ni dans les logs applicatifs.
    for entry in AuditLog.objects.filter(company_id=company.id):
        meta_str = str(entry.metadata)
        assert secret_ref not in meta_str
        assert "CNI_KOFFI" not in meta_str
        assert "PAYLOAD_CNI" not in meta_str

    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert secret_ref not in combined_logs
    assert "CNI_KOFFI" not in combined_logs
    assert "PAYLOAD_CNI" not in combined_logs


# ---------------------------------------------------------------------------
# 6. GET liste paginée, filtres et isolation stricte (404 uniforme)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_get_verifications_isolation_filters_pagination_and_uniform_404(tmp_path: Path) -> None:
    """GET liste/détail isole (company, environment), pagine, filtre et renvoie un 404 uniforme."""
    client = APIClient()
    company_a, key_a_sb_obj, key_a_sb, owner_a = _create_company_and_key(
        "iso-a",
        company_status=CompanyStatus.ACTIVE,
        environment=APIKeyEnvironment.SANDBOX,
    )
    with override_settings(API_KEY_PEPPERS=_TEST_PEPPERS, API_KEY_ACTIVE_PEPPER_VERSION=1):
        key_a_live_created = create_api_key(
            company=company_a,
            actor=owner_a,
            name="Cle live A",
            environment=APIKeyEnvironment.LIVE,
            scope_codes=["verifications:create", "verifications:read"],
            ttl_days=30,
            post_lock_guard=_noop_guard,
        )
    key_a_live = key_a_live_created.raw_key

    _, _, key_b_sb, _ = _create_company_and_key(
        "iso-b",
        company_status=CompanyStatus.ACTIVE,
        environment=APIKeyEnvironment.SANDBOX,
    )

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
    ):
        # Crée 2 dossiers en sandbox A, 1 en live A, 1 en sandbox B.
        resp_a1 = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "external_reference": "REF-ALPHA",
                "front": _make_uploaded_image("front_a1.png"),
                "back": _make_uploaded_image("back_a1.png"),
            },
            format="multipart",
            **_auth_headers(key_a_sb),
        )
        assert resp_a1.status_code == 201
        verif_a1_id = resp_a1.json()["id"]

        verif_a2 = create_verification(
            company=company_a,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=key_a_sb_obj.id,
            mode=VerificationMode.EXTRACTION,
            external_reference="REF-BETA",
        )
        Verification.objects.filter(pk=verif_a2.pk).update(
            status=VerificationStatus.COMPLETED,
            completed_at=timezone.now(),
        )

        resp_a_live = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "external_reference": "REF-LIVE",
                "front": _make_uploaded_image("front_live.png"),
                "back": _make_uploaded_image("back_live.png"),
            },
            format="multipart",
            **_auth_headers(key_a_live),
        )
        assert resp_a_live.status_code == 201
        verif_a_live_id = resp_a_live.json()["id"]

        resp_b = client.post(
            "/api/v1/verifications",
            data={
                "mode": VerificationMode.EXTRACTION,
                "external_reference": "REF-ALPHA",
                "front": _make_uploaded_image("front_b.png"),
                "back": _make_uploaded_image("back_b.png"),
            },
            format="multipart",
            **_auth_headers(key_b_sb),
        )
        assert resp_b.status_code == 201
        verif_b_id = resp_b.json()["id"]

        # GET détail autorisé (jamais storage_key ni sha256).
        resp_detail = client.get(
            f"/api/v1/verifications/{verif_a1_id}",
            **_auth_headers(key_a_sb),
        )
        assert resp_detail.status_code == 200
        assert resp_detail["Cache-Control"] == "no-store"
        assert "Set-Cookie" not in resp_detail
        detail_json = resp_detail.json()
        assert detail_json["id"] == verif_a1_id
        assert "storage_key" not in str(detail_json)
        assert "sha256" not in str(detail_json)

        # 404 strictement identique pour inexistant, autre entreprise et autre environnement.
        resp_404_missing = client.get(
            f"/api/v1/verifications/{uuid.uuid4()}",
            **_auth_headers(key_a_sb),
        )
        resp_404_cross_company = client.get(
            f"/api/v1/verifications/{verif_b_id}",
            **_auth_headers(key_a_sb),
        )
        resp_404_cross_env = client.get(
            f"/api/v1/verifications/{verif_a_live_id}",
            **_auth_headers(key_a_sb),
        )
        for resp_404 in (resp_404_missing, resp_404_cross_company, resp_404_cross_env):
            assert resp_404.status_code == 404
            assert resp_404.json() == {
                "code": "VERIFICATION_NOT_FOUND",
                "detail": "Vérification introuvable.",
            }

        # Liste filtrée par (company, environment) + pagination + filtres.
        resp_list = client.get(
            "/api/v1/verifications?page_size=1&page=1",
            **_auth_headers(key_a_sb),
        )
        assert resp_list.status_code == 200
        list_data = resp_list.json()
        assert list_data["count"] == 2
        assert len(list_data["results"]) == 1
        assert list_data["next"] is not None

        resp_status = client.get(
            "/api/v1/verifications?status=completed",
            **_auth_headers(key_a_sb),
        )
        assert resp_status.status_code == 200
        assert [row["id"] for row in resp_status.json()["results"]] == [str(verif_a2.id)]

        resp_ext = client.get(
            "/api/v1/verifications?external_reference=REF-ALPHA",
            **_auth_headers(key_a_sb),
        )
        assert resp_ext.status_code == 200
        assert [row["id"] for row in resp_ext.json()["results"]] == [verif_a1_id]

        resp_bad_status = client.get(
            "/api/v1/verifications?status=received",
            **_auth_headers(key_a_sb),
        )
        assert resp_bad_status.status_code == 400
        assert resp_bad_status.json()["code"] == "INVALID_STATUS_FILTER"


# ---------------------------------------------------------------------------
# 7. Throttling par clé API et documentation OpenAPI (drf-spectacular)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_per_api_key_throttling_and_openapi_schema(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Le throttle limite indépendamment par clé API et OpenAPI expose ApiKeyAuth sans warning."""
    client = APIClient()
    _, _, key_1, _ = _create_company_and_key("thr-1")
    _, _, key_2, _ = _create_company_and_key("thr-2")

    with override_settings(
        PRIVATE_STORAGE_ROOT=tmp_path,
        API_KEY_PEPPERS=_TEST_PEPPERS,
        API_KEY_ACTIVE_PEPPER_VERSION=1,
        REST_FRAMEWORK={
            "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
            "DEFAULT_RENDERER_CLASSES": ["rest_framework.renderers.JSONRenderer"],
            "DEFAULT_THROTTLE_RATES": {
                "verifications_create": "2/min",
                "verifications_read": "2/min",
            },
        },
    ):
        # 2 GET autorisés sur key_1, le 3e est bloqué en 429 avec Retry-After.
        assert client.get("/api/v1/verifications", **_auth_headers(key_1)).status_code == 200
        assert client.get("/api/v1/verifications", **_auth_headers(key_1)).status_code == 200
        resp_429 = client.get("/api/v1/verifications", **_auth_headers(key_1))
        assert resp_429.status_code == 429
        assert resp_429.json()["code"] == "RATE_LIMIT_EXCEEDED"
        assert "Retry-After" in resp_429
        assert resp_429["Cache-Control"] == "no-store"

        # key_2 conserve son propre compteur indépendant.
        assert client.get("/api/v1/verifications", **_auth_headers(key_2)).status_code == 200

    # Génération du schéma OpenAPI sans avertissement sur ApiKeyAuthentication.
    with caplog.at_level(logging.WARNING, logger="drf_spectacular"):
        schema_resp = client.get("/api/schema/", HTTP_ACCEPT="application/vnd.oai.openapi+json")
    assert schema_resp.status_code == 200
    schema = schema_resp.json()
    assert "ApiKeyAuth" in schema["components"]["securitySchemes"]
    assert "/api/v1/verifications" in schema["paths"]
    assert "/api/v1/verifications/{verification_id}" in schema["paths"]

    # Vérifie que POST /api/v1/verifications requiert front, back et expose extraction/verification.
    post_req = schema["paths"]["/api/v1/verifications"]["post"]["requestBody"]
    multipart_schema = post_req["content"]["multipart/form-data"]["schema"]
    if "$ref" in multipart_schema:
        ref_name = multipart_schema["$ref"].rsplit("/", 1)[-1]
        multipart_schema = schema["components"]["schemas"][ref_name]
    assert set(multipart_schema["required"]) >= {"mode", "front", "back"}
    assert "selfie" not in multipart_schema["properties"]
    assert "declared_data" in multipart_schema["properties"]
    mode_prop = multipart_schema["properties"]["mode"]
    if "$ref" in mode_prop:
        mode_ref = mode_prop["$ref"].rsplit("/", 1)[-1]
        mode_prop = schema["components"]["schemas"][mode_ref]
    elif "allOf" in mode_prop and "$ref" in mode_prop["allOf"][0]:
        mode_ref = mode_prop["allOf"][0]["$ref"].rsplit("/", 1)[-1]
        mode_prop = schema["components"]["schemas"][mode_ref]
    assert mode_prop["enum"] == ["extraction", "verification"]

    spectacular_warnings = "\n".join(record.getMessage() for record in caplog.records)
    assert "ApiKeyAuthentication" not in spectacular_warnings
