"""Tests PostgreSQL 16 Phase 3A : vérifications, stockage privé, validation et audit."""

import hashlib
import io
import logging
import os
import stat
import struct
import uuid
import zlib
from datetime import timedelta
from pathlib import Path

import pytest
from django.db import DatabaseError, IntegrityError, transaction
from django.db.models.deletion import ProtectedError
from django.test import override_settings
from django.utils import timezone
from PIL import Image

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditAction, AuditActorType, AuditLog, AuditOutcome
from apps.companies.models import Company
from apps.verifications.exceptions import (
    PrivateStorageError,
    VerificationNotFoundError,
    VerificationValidationError,
)
from apps.verifications.models import (
    Verification,
    VerificationDocument,
    VerificationDocumentSide,
    VerificationDocumentType,
    VerificationMode,
    VerificationStatus,
)
from apps.verifications.services.storage import (
    build_document_storage_key,
    delete_private_document,
    get_private_storage_root,
    read_private_document,
    resolve_private_storage_path,
    write_private_document,
)
from apps.verifications.services.validation import validate_document_input
from apps.verifications.services.verifications import (
    create_verification,
    get_verification_for_tenant,
    list_verifications_for_tenant,
    read_verification_document_bytes,
    store_verification_document,
)


def _create_company(prefix: str = "verif") -> Company:
    """Crée en base une Company avec un slug unique."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Company {prefix} {suffix}",
        slug=f"{prefix}-{suffix}",
    )


def _make_image_bytes(
    fmt: str = "PNG",
    size: tuple[int, int] = (200, 140),
    color: tuple[int, int, int] = (32, 96, 160),
) -> bytes:
    """Génère en mémoire une image valide au format JPEG, PNG, WEBP ou HEIF."""
    buf = io.BytesIO()
    img = Image.new("RGB", size, color=color)
    img.save(buf, format=fmt)
    return buf.getvalue()


def _make_heif_bytes(
    *,
    major_brand: bytes = b"heic",
    size: tuple[int, int] = (200, 140),
) -> bytes:
    """Génère une image HEIC/HEIF valide en mémoire avec le major_brand ISO BMFF souhaité."""
    raw = bytearray(_make_image_bytes("HEIF", size=size))
    assert raw[4:8] == b"ftyp"
    raw[8:12] = major_brand
    return bytes(raw)


def _make_png_with_extreme_header(width: int, height: int) -> bytes:
    """Fabrique un petit PNG dont l'en-tête IHDR déclare des dimensions extrêmes (bombe)."""

    def _chunk(chunk_type: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    idat = zlib.compress(b"\x00" * 16)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


class _BoundedSpyStream:
    """Flux binaire suivant les lectures et octets lus pour prouver la borne MAX+1."""

    def __init__(self, total_bytes: int, fill_byte: bytes = b"A") -> None:
        self._remaining = total_bytes
        self._fill = fill_byte
        self.read_calls: list[int] = []
        self.total_read = 0

    def seekable(self) -> bool:
        return False

    def read(self, size: int = -1) -> bytes:
        self.read_calls.append(size)
        if size < 0:
            to_read = self._remaining
        else:
            to_read = min(size, self._remaining)
        self._remaining -= to_read
        self.total_read += to_read
        return self._fill * to_read


def _list_files_under(root: Path) -> list[Path]:
    """Retourne récursivement tous les fichiers réguliers sous root."""
    if not root.exists():
        return []
    return [path for path in root.rglob("*") if path.is_file()]


# ---------------------------------------------------------------------------
# 1. Modèles PostgreSQL 16, contraintes, nommage d'index et PROTECT sur Company
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_verification_index_and_constraint_names_within_30_chars() -> None:
    """Tous les noms d'index/contraintes Verification(Document) restent <= 30 caractères."""
    for model in (Verification, VerificationDocument):
        for index in model._meta.indexes:
            assert len(index.name) <= 30, f"Index name too long: {index.name}"
        for constraint in model._meta.constraints:
            assert len(constraint.name) <= 30, f"Constraint name too long: {constraint.name}"


@pytest.mark.django_db
def test_verification_postgresql_check_constraints_and_company_protect() -> None:
    """PostgreSQL impose enums, pays ISO, expires_at > created_at et PROTECT sur Company."""
    company = _create_company("ck-verif")
    now = timezone.now()
    api_key_id = uuid.uuid4()

    valid = Verification.objects.create(
        company=company,
        environment=APIKeyEnvironment.SANDBOX,
        api_key_id=api_key_id,
        mode=VerificationMode.EXTRACTION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        status=VerificationStatus.PENDING,
        created_at=now,
        expires_at=now + timedelta(days=30),
    )
    assert valid.status == VerificationStatus.PENDING

    invalid_cases = [
        {"environment": "staging"},
        {"mode": "biometric"},
        {"document_type": "passport"},
        {"status": "received"},
        {"country": "tg"},
        {"country": "T1"},
        {"expires_at": now},
        {"expires_at": now - timedelta(seconds=1)},
    ]
    for overrides in invalid_cases:
        payload = {
            "company": company,
            "environment": APIKeyEnvironment.SANDBOX,
            "api_key_id": api_key_id,
            "mode": VerificationMode.VERIFICATION,
            "document_type": VerificationDocumentType.NATIONAL_ID,
            "country": "TG",
            "status": VerificationStatus.PENDING,
            "created_at": now,
            "expires_at": now + timedelta(days=30),
            **overrides,
        }
        with pytest.raises(IntegrityError):
            with transaction.atomic():
                Verification.objects.create(**payload)

    with pytest.raises(ProtectedError):
        company.delete()


@pytest.mark.django_db
def test_verification_document_postgresql_constraints_and_side_uniqueness() -> None:
    """PostgreSQL impose side, MIME, taille positive, SHA-256 hex et unicité (verif, side)."""
    company = _create_company("ck-doc")
    now = timezone.now()
    verification = Verification.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        api_key_id=uuid.uuid4(),
        mode=VerificationMode.VERIFICATION,
        created_at=now,
        expires_at=now + timedelta(days=30),
    )
    valid_sha = "a" * 64
    VerificationDocument.objects.create(
        verification=verification,
        document_side=VerificationDocumentSide.FRONT,
        storage_key=f"{company.id}/live/{verification.id}/{uuid.uuid4()}.png",
        content_type="image/png",
        size_bytes=1024,
        sha256=valid_sha,
    )

    # Un doublon (verification, document_side) déclenche uq_verif_doc_verif_side.
    with pytest.raises(IntegrityError) as dup_exc:
        with transaction.atomic():
            VerificationDocument.objects.create(
                verification=verification,
                document_side=VerificationDocumentSide.FRONT,
                storage_key=f"{company.id}/live/{verification.id}/{uuid.uuid4()}.png",
                content_type="image/png",
                size_bytes=1024,
                sha256=valid_sha,
            )
    assert "uq_verif_doc_verif_side" in str(dup_exc.value)

    invalid_doc_cases = [
        {"document_side": "selfie"},
        {"content_type": "application/pdf"},
        {"content_type": "image/avif"},
        {"size_bytes": 0},
        {"sha256": "A" * 64},
        {"sha256": "abc123"},
    ]
    for overrides in invalid_doc_cases:
        payload = {
            "verification": verification,
            "document_side": VerificationDocumentSide.BACK,
            "storage_key": f"{company.id}/live/{verification.id}/{uuid.uuid4()}.jpg",
            "content_type": "image/jpeg",
            "size_bytes": 512,
            "sha256": valid_sha,
            **overrides,
        }
        with pytest.raises(IntegrityError):
            with transaction.atomic():
                VerificationDocument.objects.create(**payload)

    # PostgreSQL ck_verif_doc_mime_valid accepte image/heic et image/heif (migration 0004).
    heic_verification = Verification.objects.create(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        api_key_id=uuid.uuid4(),
        mode=VerificationMode.VERIFICATION,
        created_at=now,
        expires_at=now + timedelta(days=30),
    )
    VerificationDocument.objects.create(
        verification=heic_verification,
        document_side=VerificationDocumentSide.FRONT,
        storage_key=f"{company.id}/live/{heic_verification.id}/{uuid.uuid4()}.heic",
        content_type="image/heic",
        size_bytes=1024,
        sha256=valid_sha,
    )
    VerificationDocument.objects.create(
        verification=heic_verification,
        document_side=VerificationDocumentSide.BACK,
        storage_key=f"{company.id}/live/{heic_verification.id}/{uuid.uuid4()}.heif",
        content_type="image/heif",
        size_bytes=1024,
        sha256=valid_sha,
    )


# ---------------------------------------------------------------------------
# 2. Isolation stricte par (company, environment)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_cross_company_and_cross_environment_isolation(tmp_path: Path) -> None:
    """Aucune vérification ni document n'est accessible inter-entreprises ou sandbox/live."""
    company_a = _create_company("iso-a")
    company_b = _create_company("iso-b")
    key_a_sandbox = uuid.uuid4()
    key_a_live = uuid.uuid4()
    key_b_sandbox = uuid.uuid4()
    png_bytes = _make_image_bytes("PNG")

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        verif_a_sandbox = create_verification(
            company=company_a,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=key_a_sandbox,
            mode=VerificationMode.EXTRACTION,
        )
        verif_a_live = create_verification(
            company=company_a,
            environment=APIKeyEnvironment.LIVE,
            api_key_id=key_a_live,
            mode=VerificationMode.VERIFICATION,
        )
        verif_b_sandbox = create_verification(
            company=company_b,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=key_b_sandbox,
            mode=VerificationMode.EXTRACTION,
        )

        doc_a_sandbox = store_verification_document(
            company=company_a,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=key_a_sandbox,
            verification_id=verif_a_sandbox.id,
            document_side=VerificationDocumentSide.FRONT,
            file_data=png_bytes,
        )

        # Les listes correspondent strictement à (company, environment).
        assert list(
            list_verifications_for_tenant(
                company=company_a, environment=APIKeyEnvironment.SANDBOX
            ).values_list("id", flat=True)
        ) == [verif_a_sandbox.id]
        assert list(
            list_verifications_for_tenant(
                company=company_a, environment=APIKeyEnvironment.LIVE
            ).values_list("id", flat=True)
        ) == [verif_a_live.id]
        assert list(
            list_verifications_for_tenant(
                company=company_b, environment=APIKeyEnvironment.SANDBOX
            ).values_list("id", flat=True)
        ) == [verif_b_sandbox.id]

        # Les opérations get / store / read inter-entreprises lèvent VerificationNotFoundError.
        with pytest.raises(VerificationNotFoundError):
            get_verification_for_tenant(
                company=company_b,
                environment=APIKeyEnvironment.SANDBOX,
                verification_id=verif_a_sandbox.id,
            )
        with pytest.raises(VerificationNotFoundError):
            store_verification_document(
                company=company_b,
                environment=APIKeyEnvironment.SANDBOX,
                api_key_id=key_b_sandbox,
                verification_id=verif_a_sandbox.id,
                document_side=VerificationDocumentSide.BACK,
                file_data=png_bytes,
            )
        with pytest.raises(VerificationNotFoundError):
            read_verification_document_bytes(
                company=company_b,
                environment=APIKeyEnvironment.SANDBOX,
                verification_id=verif_a_sandbox.id,
                document_id=doc_a_sandbox.id,
            )

        # Les opérations inter-environnements (même entreprise !) lèvent VerificationNotFoundError.
        with pytest.raises(VerificationNotFoundError):
            get_verification_for_tenant(
                company=company_a,
                environment=APIKeyEnvironment.LIVE,
                verification_id=verif_a_sandbox.id,
            )
        with pytest.raises(VerificationNotFoundError):
            store_verification_document(
                company=company_a,
                environment=APIKeyEnvironment.LIVE,
                api_key_id=key_a_live,
                verification_id=verif_a_sandbox.id,
                document_side=VerificationDocumentSide.BACK,
                file_data=png_bytes,
            )
        with pytest.raises(VerificationNotFoundError):
            read_verification_document_bytes(
                company=company_a,
                environment=APIKeyEnvironment.LIVE,
                verification_id=verif_a_sandbox.id,
                document_id=doc_a_sandbox.id,
            )

        # Le couple tenant + environnement autorisé lit les octets exacts non réencodés.
        assert (
            read_verification_document_bytes(
                company=company_a,
                environment=APIKeyEnvironment.SANDBOX,
                verification_id=verif_a_sandbox.id,
                document_id=doc_a_sandbox.id,
            )
            == png_bytes
        )


# ---------------------------------------------------------------------------
# 3. Validation de documents : formats, lecture bornée, polyglottes, bombes, corruption
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("pillow_format", "expected_mime"),
    [
        ("JPEG", "image/jpeg"),
        ("PNG", "image/png"),
        ("WEBP", "image/webp"),
    ],
)
def test_validate_document_accepts_valid_images_without_reencoding(
    pillow_format: str,
    expected_mime: str,
) -> None:
    """Des JPEG/PNG/WebP valides passent avec octets bruts préservés et SHA-256 valide."""
    raw = _make_image_bytes(pillow_format, size=(220, 150))
    validated = validate_document_input(io.BytesIO(raw))

    assert validated.content == raw
    assert validated.content_type == expected_mime
    assert validated.size_bytes == len(raw)
    assert validated.sha256 == hashlib.sha256(raw).hexdigest()
    assert (validated.width, validated.height) == (220, 150)


@pytest.mark.parametrize(
    ("major_brand", "expected_mime"),
    [
        (b"heic", "image/heic"),
        (b"mif1", "image/heif"),
    ],
)
def test_validate_document_accepts_heic_and_heif_without_reencoding(
    major_brand: bytes,
    expected_mime: str,
) -> None:
    """Des HEIC/HEIF valides passent avec octets bruts intacts, SHA-256 exact et dimensions."""
    raw = _make_heif_bytes(major_brand=major_brand, size=(220, 150))
    validated = validate_document_input(io.BytesIO(raw))

    assert validated.content == raw
    assert validated.content_type == expected_mime
    assert validated.size_bytes == len(raw)
    assert validated.sha256 == hashlib.sha256(raw).hexdigest()
    assert (validated.width, validated.height) == (220, 150)


def test_validate_document_rejects_heic_when_disallowed_or_avif_or_too_small() -> None:
    """AVIF est rejeté, HEIC respecte la liste blanche settings et les bornes de dimensions."""
    heic_bytes = _make_heif_bytes(major_brand=b"heic", size=(200, 140))

    # AVIF (major_brand avif ou conteneur mif1+avif sans heic) reste interdit.
    fake_avif = b"\x00\x00\x00\x18ftypavif\x00\x00\x00\x00mif1avif"
    fake_mif1_avif = b"\x00\x00\x00\x18ftypmif1\x00\x00\x00\x00mif1avif"
    for payload in (fake_avif, fake_mif1_avif):
        with pytest.raises(VerificationValidationError) as exc_info:
            validate_document_input(payload)
        assert exc_info.value.code == "UNSUPPORTED_DOCUMENT_TYPE"

    # Retrait dynamique de image/heic des settings -> rejet immédiat.
    with override_settings(VERIFICATION_ALLOWED_CONTENT_TYPES=("image/jpeg", "image/png")):
        with pytest.raises(VerificationValidationError) as mime_exc:
            validate_document_input(heic_bytes)
    assert mime_exc.value.code == "UNSUPPORTED_DOCUMENT_TYPE"

    # Dimensions inférieures au minimum (100 px) -> rejet IMAGE_DIMENSIONS_INVALID.
    too_small_heic = _make_heif_bytes(major_brand=b"heic", size=(64, 64))
    with pytest.raises(VerificationValidationError) as dim_exc:
        validate_document_input(too_small_heic)
    assert dim_exc.value.code == "IMAGE_DIMENSIONS_INVALID"


def test_validate_document_rejects_empty_and_oversized_with_bounded_read() -> None:
    """Les entrées vides échouent ; un flux trop grand lit au plus MAX + 1 octets et rejette."""
    with pytest.raises(VerificationValidationError) as empty_exc:
        validate_document_input(b"")
    assert empty_exc.value.code == "DOCUMENT_EMPTY"

    with pytest.raises(VerificationValidationError) as empty_stream_exc:
        validate_document_input(io.BytesIO(b""))
    assert empty_stream_exc.value.code == "DOCUMENT_EMPTY"

    max_bytes = 2048
    spy = _BoundedSpyStream(total_bytes=max_bytes * 10)
    with override_settings(VERIFICATION_MAX_DOCUMENT_BYTES=max_bytes):
        with pytest.raises(VerificationValidationError) as size_exc:
            validate_document_input(spy)

    assert size_exc.value.code == "DOCUMENT_TOO_LARGE"
    assert spy.total_read == max_bytes + 1
    assert spy.read_calls == [max_bytes + 1]


def test_validate_document_rejects_fake_type_and_disallowed_mime() -> None:
    """Les fichiers non-images déguisés et les types MIME interdits sont rejetés."""
    fake_payloads = [
        b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n",
        b"<html><body><script>alert(1)</script></body></html>",
        b"GIF89a" + b"\x00" * 64,
        b"plain text pretending to be document.jpg",
    ]
    for payload in fake_payloads:
        with pytest.raises(VerificationValidationError) as exc_info:
            validate_document_input(payload)
        assert exc_info.value.code == "UNSUPPORTED_DOCUMENT_TYPE"

    # La liste blanche des settings restreint dynamiquement les types MIME autorisés.
    jpeg_bytes = _make_image_bytes("JPEG")
    with override_settings(VERIFICATION_ALLOWED_CONTENT_TYPES=("image/png",)):
        with pytest.raises(VerificationValidationError) as mime_exc:
            validate_document_input(jpeg_bytes)
    assert mime_exc.value.code == "UNSUPPORTED_DOCUMENT_TYPE"


def test_validate_document_rejects_corrupted_and_truncated_images() -> None:
    """Les flux tronqués ou corrompus avec magic bytes valides sont rejetés."""
    valid_png = _make_image_bytes("PNG")
    valid_jpeg = _make_image_bytes("JPEG")
    valid_heic = _make_heif_bytes(major_brand=b"heic")

    corrupted_payloads = [
        valid_png[:32],  # PNG tronqué sans IEND
        b"\xff\xd8\xff\xe0" + b"\x00\x10" + b"JFIF\x00" + b"\x01" * 10,  # JPEG tronqué
        valid_jpeg[:-10],  # JPEG sans EOI
        valid_heic[:40],  # HEIC tronqué au milieu d'une boîte ISO BMFF
        valid_heic[:28],  # Boîte ftyp seule sans meta/mdat
    ]
    for payload in corrupted_payloads:
        with pytest.raises(VerificationValidationError) as exc_info:
            validate_document_input(payload)
        assert exc_info.value.code == "CORRUPTED_DOCUMENT"


def test_validate_document_rejects_polyglot_files() -> None:
    """Les fichiers polyglottes ajoutant HTML/ZIP/script après la fin d'image sont rejetés."""
    png_polyglot = _make_image_bytes("PNG") + b"PK\x03\x04<script>evil()</script>"
    jpeg_polyglot = _make_image_bytes("JPEG") + b"<html>polyglot</html>"
    webp_polyglot = _make_image_bytes("WEBP") + b"TRAILING_POLYGLOT_BYTES"
    heic_polyglot = _make_heif_bytes(major_brand=b"heic") + b"TRAILING_POLYGLOT_BYTES"
    heif_polyglot = _make_heif_bytes(major_brand=b"mif1") + b"<html>polyglot</html>"

    for payload in (png_polyglot, jpeg_polyglot, webp_polyglot, heic_polyglot, heif_polyglot):
        with pytest.raises(VerificationValidationError) as exc_info:
            validate_document_input(payload)
        assert exc_info.value.code == "POLYGLOT_DOCUMENT_REJECTED"


def test_validate_document_rejects_extreme_header_dimensions_and_decompression_bomb() -> None:
    """Dimensions d'en-tête extrêmes, DecompressionBombWarning et hors bornes échouent."""
    # 1. En-tête PNG IHDR extrême déclarant 100 000 x 100 000 (10 milliards de pixels).
    extreme_header_png = _make_png_with_extreme_header(100_000, 100_000)
    with pytest.raises(VerificationValidationError) as bomb_exc:
        validate_document_input(extreme_header_png)
    assert bomb_exc.value.code == "IMAGE_PIXEL_LIMIT_EXCEEDED"

    # 2. Zone DecompressionBombWarning : pixels entre 1x et 2x Image.MAX_IMAGE_PIXELS.
    # 200 x 200 = 40 000 pixels > 30 000 (seuil d'alerte) et < 60 000 (seuil d'erreur).
    medium_png = _make_image_bytes("PNG", size=(200, 200))
    with override_settings(VERIFICATION_MAX_IMAGE_PIXELS=30_000):
        with pytest.raises(VerificationValidationError) as warn_exc:
            validate_document_input(medium_png)
    assert warn_exc.value.code == "IMAGE_PIXEL_LIMIT_EXCEEDED"

    # 3. Dimension inférieure à min_dimension (< 100 px).
    too_small_png = _make_image_bytes("PNG", size=(64, 64))
    with pytest.raises(VerificationValidationError) as min_exc:
        validate_document_input(too_small_png)
    assert min_exc.value.code == "IMAGE_DIMENSIONS_INVALID"

    # 4. Dimension supérieure à max_dimension tout en restant sous max_pixels.
    wide_png = _make_image_bytes("PNG", size=(300, 120))
    with override_settings(VERIFICATION_MAX_IMAGE_DIMENSION=250):
        with pytest.raises(VerificationValidationError) as max_exc:
            validate_document_input(wide_png)
    assert max_exc.value.code == "IMAGE_DIMENSIONS_INVALID"


# ---------------------------------------------------------------------------
# 4. Sécurité du stockage privé : construction de chemin, anti-traversée, atomicité
# ---------------------------------------------------------------------------


def test_private_storage_path_construction_and_anti_traversal(tmp_path: Path) -> None:
    """La clé de stockage est générée côté serveur ; traversée et recouvrement échouent."""
    company_id = uuid.uuid4()
    verification_id = uuid.uuid4()
    document_id = uuid.uuid4()

    key = build_document_storage_key(
        company_id=company_id,
        environment=APIKeyEnvironment.SANDBOX,
        verification_id=verification_id,
        document_id=document_id,
        content_type="image/jpeg",
    )
    assert key == f"{company_id}/sandbox/{verification_id}/{document_id}.jpg"

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        resolved = resolve_private_storage_path(key)
        assert resolved.is_relative_to(tmp_path.resolve())

        traversal_attempts = [
            "../etc/passwd",
            "../../secret.png",
            f"{company_id}/../other/file.png",
            "/etc/passwd",
            "\\windows\\system32\\config",
            f"{company_id}\\sandbox\\file.png",
            f"{company_id}/sandbox/file\x00.png",
            "C:/evil/file.png",
            "",
            ".",
        ]
        for bad_key in traversal_attempts:
            with pytest.raises(PrivateStorageError) as exc_info:
                resolve_private_storage_path(bad_key)
            assert exc_info.value.code == "INVALID_STORAGE_PATH"

    # PRIVATE_STORAGE_ROOT ne doit jamais égaler ni recouper STATIC_ROOT ou MEDIA_ROOT.
    static_dir = tmp_path / "static"
    media_dir = tmp_path / "media"
    with override_settings(STATIC_ROOT=static_dir, PRIVATE_STORAGE_ROOT=static_dir):
        with pytest.raises(PrivateStorageError) as cfg_exc:
            get_private_storage_root()
        assert cfg_exc.value.code == "STORAGE_CONFIGURATION_ERROR"

    with override_settings(MEDIA_ROOT=media_dir, PRIVATE_STORAGE_ROOT=media_dir / "nested"):
        with pytest.raises(PrivateStorageError) as cfg_exc:
            get_private_storage_root()
        assert cfg_exc.value.code == "STORAGE_CONFIGURATION_ERROR"


def test_private_storage_atomic_write_permissions_and_cleanup_on_io_failure(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Les écritures imposent des droits stricts et zéro fichier temporaire si replace échoue."""
    key = build_document_storage_key(
        company_id=uuid.uuid4(),
        environment=APIKeyEnvironment.LIVE,
        verification_id=uuid.uuid4(),
        document_id=uuid.uuid4(),
        content_type="image/png",
    )
    payload = _make_image_bytes("PNG")

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        # 1. Simule une panne lors de os.replace -> aucune cible ni résidu .tmp_*.
        def _failing_replace(_src: object, _dst: object) -> None:
            raise OSError("Simulated atomic rename failure")

        monkeypatch.setattr(os, "replace", _failing_replace)
        with pytest.raises(PrivateStorageError) as io_exc:
            write_private_document(key, payload)
        assert io_exc.value.code == "STORAGE_IO_ERROR"
        assert _list_files_under(tmp_path) == []

        # 2. Restaure os.replace -> écriture atomique réussie en 0o600 / 0o700 sous POSIX.
        monkeypatch.undo()
        written_path = write_private_document(key, payload)
        assert written_path.is_file()
        assert read_private_document(key) == payload
        if os.name == "posix":
            assert stat.S_IMODE(written_path.stat().st_mode) == 0o600
            assert stat.S_IMODE(written_path.parent.stat().st_mode) == 0o700

        assert delete_private_document(key) is True
        assert delete_private_document(key) is False


# ---------------------------------------------------------------------------
# 5. Collision unique service, nettoyage fichier orphelin, rétention, AuditLog et logs
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_duplicate_side_collision_cleans_orphan_file_and_audits_rejection(tmp_path: Path) -> None:
    """Envoyer deux fois le même document_side renvoie 409, nettoie l'orphelin et audite."""
    company = _create_company("dup-side")
    api_key_id = uuid.uuid4()
    front_bytes_1 = _make_image_bytes("PNG", color=(10, 20, 30))
    front_bytes_2 = _make_image_bytes("PNG", color=(40, 50, 60))

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        verification = create_verification(
            company=company,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=api_key_id,
            mode=VerificationMode.VERIFICATION,
        )
        first_doc = store_verification_document(
            company=company,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=api_key_id,
            verification_id=verification.id,
            document_side=VerificationDocumentSide.FRONT,
            file_data=front_bytes_1,
        )

        with pytest.raises(VerificationValidationError) as dup_exc:
            store_verification_document(
                company=company,
                environment=APIKeyEnvironment.SANDBOX,
                api_key_id=api_key_id,
                verification_id=verification.id,
                document_side=VerificationDocumentSide.FRONT,
                file_data=front_bytes_2,
            )

        assert dup_exc.value.code == "DUPLICATE_DOCUMENT_SIDE"
        assert dup_exc.value.http_status == 409
        # Seul le premier fichier reste sur disque ; le second a été nettoyé.
        files_on_disk = _list_files_under(tmp_path)
        assert len(files_on_disk) == 1
        assert files_on_disk[0].read_bytes() == front_bytes_1
        assert VerificationDocument.objects.filter(verification=verification).count() == 1
        assert first_doc.sha256 == hashlib.sha256(front_bytes_1).hexdigest()

        rejected_log = AuditLog.objects.filter(
            company_id=company.id,
            action=AuditAction.VERIFICATION_REJECTED,
        ).latest("created_at")
        assert rejected_log.outcome == AuditOutcome.DENIED
        assert rejected_log.metadata["reason"] == "DUPLICATE_DOCUMENT_SIDE"


@pytest.mark.django_db
def test_db_failure_after_disk_write_removes_orphan_file(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Si la persistance DB échoue après écriture disque, le fichier privé est supprimé."""
    company = _create_company("orphan")
    api_key_id = uuid.uuid4()
    png_bytes = _make_image_bytes("PNG")

    with override_settings(PRIVATE_STORAGE_ROOT=tmp_path):
        verification = create_verification(
            company=company,
            environment=APIKeyEnvironment.LIVE,
            api_key_id=api_key_id,
            mode=VerificationMode.EXTRACTION,
        )

        def _simulate_db_crash(**_kwargs: object) -> VerificationDocument:
            raise DatabaseError("Simulated DB crash after disk write")

        monkeypatch.setattr(
            "apps.verifications.services.verifications._persist_document_record",
            _simulate_db_crash,
        )

        with pytest.raises(DatabaseError):
            store_verification_document(
                company=company,
                environment=APIKeyEnvironment.LIVE,
                api_key_id=api_key_id,
                verification_id=verification.id,
                document_side=VerificationDocumentSide.FRONT,
                file_data=png_bytes,
            )

        assert _list_files_under(tmp_path) == []
        assert VerificationDocument.objects.filter(verification=verification).count() == 0


@pytest.mark.django_db
def test_audit_logs_retention_config_and_zero_sensitive_data_leakage(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Les logs d'audit enregistrent le cycle de vie sans PII, storage_key ni octets image."""
    company = _create_company("audit")
    api_key_id = uuid.uuid4()
    sensitive_ext_ref = "TG-CNI-SECRET-99887766"
    sensitive_payload = b"SENSITIVE_CNI_FAKE_DOCUMENT_PAYLOAD_123456"
    valid_jpeg = _make_image_bytes("JPEG")
    fixed_now = timezone.now()

    with (
        override_settings(PRIVATE_STORAGE_ROOT=tmp_path, VERIFICATION_DOCUMENT_RETENTION_DAYS=45),
        caplog.at_level(logging.DEBUG),
    ):
        verification = create_verification(
            company=company,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=api_key_id,
            mode=VerificationMode.VERIFICATION,
            country="tg",
            external_reference=sensitive_ext_ref,
            request_meta={"request_id": "req-phase3a-01"},
            now=fixed_now,
        )
        assert verification.country == "TG"
        assert verification.expires_at == fixed_now + timedelta(days=45)

        stored_doc = store_verification_document(
            company=company,
            environment=APIKeyEnvironment.SANDBOX,
            api_key_id=api_key_id,
            verification_id=verification.id,
            document_side=VerificationDocumentSide.FRONT,
            file_data=valid_jpeg,
            request_meta={"request_id": "req-phase3a-02"},
        )

        # Une soumission rejetée (fichier invalide) émet aussi un verification.rejected assaini.
        with pytest.raises(VerificationValidationError):
            store_verification_document(
                company=company,
                environment=APIKeyEnvironment.SANDBOX,
                api_key_id=api_key_id,
                verification_id=verification.id,
                document_side=VerificationDocumentSide.BACK,
                file_data=sensitive_payload,
                request_meta={"request_id": "req-phase3a-03"},
            )

        # Une soumission rejetée avec un side non fiable ne fait pas fuiter cette valeur.
        with pytest.raises(VerificationValidationError) as side_exc:
            store_verification_document(
                company=company,
                environment=APIKeyEnvironment.SANDBOX,
                api_key_id=api_key_id,
                verification_id=verification.id,
                document_side="CNI_99887766_SELFIE",
                file_data=valid_jpeg,
                request_meta={"request_id": "req-phase3a-04"},
            )
        assert side_exc.value.code == "INVALID_DOCUMENT_SIDE"

    audit_entries = list(AuditLog.objects.filter(company_id=company.id).order_by("created_at"))
    actions = [entry.action for entry in audit_entries]
    assert actions == [
        AuditAction.VERIFICATION_CREATED,
        AuditAction.VERIFICATION_DOCUMENT_STORED,
        AuditAction.VERIFICATION_REJECTED,
        AuditAction.VERIFICATION_REJECTED,
    ]
    for entry in audit_entries:
        assert entry.actor_type == AuditActorType.API_KEY
        assert entry.actor_api_key_id == api_key_id
        serialized_meta = str(entry.metadata)
        assert sensitive_ext_ref not in serialized_meta
        assert stored_doc.storage_key not in serialized_meta
        assert "SENSITIVE_CNI" not in serialized_meta
        assert "CNI_99887766" not in serialized_meta
        assert "JFIF" not in serialized_meta

    combined_logs = "\n".join(record.getMessage() for record in caplog.records)
    assert sensitive_ext_ref not in combined_logs
    assert stored_doc.storage_key not in combined_logs
    assert "SENSITIVE_CNI" not in combined_logs
    assert "CNI_99887766" not in combined_logs
