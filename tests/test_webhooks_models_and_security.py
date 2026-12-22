"""Tests Phase 6 (Lot 1) : modèles PostgreSQL, chiffrement Fernet, RBAC et garde-fous prod."""

import os
import subprocess
import sys
import uuid

import pytest
from cryptography.fernet import Fernet
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError, transaction
from django.db.models import ProtectedError
from django.test import override_settings
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.companies.models import Company, CompanyStatus
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.webhooks.exceptions import WebhookCryptoError
from apps.webhooks.models import (
    WebhookDelivery,
    WebhookDeliveryStatus,
    WebhookEndpoint,
    WebhookEventType,
)
from apps.webhooks.services.crypto import (
    WEBHOOK_SECRET_PREFIX,
    decrypt_webhook_secret,
    encrypt_webhook_secret,
    generate_webhook_signing_secret,
)
from config.settings.validators import (
    parse_webhook_secret_encryption_keys,
    validate_production_webhook_crypto_settings,
    validate_production_webhook_settings,
)

_KEY_V1 = Fernet.generate_key().decode("ascii")
_KEY_V2 = Fernet.generate_key().decode("ascii")
_MFA_KEY = Fernet.generate_key().decode("ascii")
_VERIF_KEY = Fernet.generate_key().decode("ascii")


def _create_company(prefix: str) -> Company:
    """Crée une entreprise opérationnelle de test avec un slug unique."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Webhook Co {prefix}-{suffix}",
        slug=f"{prefix}-{suffix}",
        status=CompanyStatus.ACTIVE,
    )


def _create_endpoint(
    company: Company,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
) -> WebhookEndpoint:
    """Crée un WebhookEndpoint valide avec secret chiffré pour les tests de modèles."""
    raw_secret, secret_prefix = generate_webhook_signing_secret()
    encrypted, key_version = encrypt_webhook_secret(raw_secret)
    return WebhookEndpoint.objects.create(
        company=company,
        environment=environment,
        url="https://hooks.example.test/sikaid",
        subscribed_events=[WebhookEventType.VERIFICATION_COMPLETED],
        secret_encrypted=encrypted,
        secret_key_version=key_version,
        secret_prefix=secret_prefix,
    )


# ---------------------------------------------------------------------------
# 1. Modèles PostgreSQL 16, contraintes, soft-delete et PROTECT
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_webhook_index_and_constraint_names_within_30_chars() -> None:
    """Tous les noms d'index et de contraintes des modèles webhook restent <= 30 caractères."""
    for model in (WebhookEndpoint, WebhookDelivery):
        for index in model._meta.indexes:
            assert len(index.name) <= 30, f"Index name too long: {index.name}"
        for constraint in model._meta.constraints:
            assert len(constraint.name) <= 30, f"Constraint name too long: {constraint.name}"


@pytest.mark.django_db
def test_webhook_endpoint_constraints_soft_delete_and_company_protect() -> None:
    """PostgreSQL impose environnement, secret présent, soft-delete inactif et PROTECT."""
    company = _create_company("wh-ep")
    endpoint = _create_endpoint(company)

    # Un endpoint soft-deleted ne peut pas rester is_active=True (ck_wh_ep_deleted_inactive).
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            WebhookEndpoint.objects.filter(pk=endpoint.id).update(
                deleted_at=timezone.now(),
                is_active=True,
            )

    # Soft-delete valide : is_active=False et deleted_at renseigné.
    WebhookEndpoint.objects.filter(pk=endpoint.id).update(
        deleted_at=timezone.now(),
        is_active=False,
    )
    assert WebhookEndpoint.objects.for_company(company.id).not_deleted().count() == 0
    assert WebhookEndpoint.objects.for_company(company.id).count() == 1

    # Secret vide ou version 0 rejeté par ck_wh_ep_secret_present ; env invalide rejeté.
    for overrides in (
        {"environment": "staging"},
        {"secret_encrypted": ""},
        {"secret_key_version": 0},
    ):
        payload = {
            "company": company,
            "environment": APIKeyEnvironment.SANDBOX,
            "url": "https://hooks.example.test/invalid",
            "subscribed_events": [WebhookEventType.VERIFICATION_COMPLETED],
            "secret_encrypted": endpoint.secret_encrypted,
            "secret_key_version": 1,
            "secret_prefix": endpoint.secret_prefix,
            **overrides,
        }
        with pytest.raises(IntegrityError):
            with transaction.atomic():
                WebhookEndpoint.objects.create(**payload)

    with pytest.raises(ProtectedError):
        company.delete()


@pytest.mark.django_db
def test_webhook_delivery_constraints_idempotency_and_no_response_body_field() -> None:
    """PostgreSQL impose l'unicité (endpoint, event_id), les états et aucun corps de réponse."""
    # Vérifie contractuellement qu'aucun champ de corps de réponse client n'existe.
    delivery_field_names = {field.name for field in WebhookDelivery._meta.fields}
    assert "last_http_status" in delivery_field_names
    assert "last_error_code" in delivery_field_names
    assert "last_duration_ms" in delivery_field_names
    for forbidden in ("response_body", "last_response_body", "last_response_excerpt"):
        assert forbidden not in delivery_field_names

    company = _create_company("wh-deliv")
    endpoint = _create_endpoint(company)
    event_id = uuid.uuid4()

    delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=event_id,
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
    )
    assert delivery.status == WebhookDeliveryStatus.PENDING

    # Doublon (endpoint, event_id) bloqué par uq_wh_deliv_ep_event.
    with pytest.raises(IntegrityError) as dup_exc:
        with transaction.atomic():
            WebhookDelivery.objects.create(
                company=company,
                endpoint=endpoint,
                environment=APIKeyEnvironment.SANDBOX,
                event_id=event_id,
                event_type=WebhookEventType.VERIFICATION_COMPLETED,
                payload={},
            )
    assert "uq_wh_deliv_ep_event" in str(dup_exc.value)

    # La suppression physique d'un endpoint référencé est bloquée par PROTECT (historique préservé).
    with pytest.raises(ProtectedError):
        endpoint.delete()

    # Contraintes de plage HTTP et cohérence des états terminaux.
    invalid_cases = [
        {"environment": "staging"},
        {"event_type": "verification.unknown"},
        {"status": "retrying"},
        {"max_attempts": 0},
        {"last_http_status": 99},
        {"last_http_status": 600},
        {"status": WebhookDeliveryStatus.SUCCEEDED, "delivered_at": None},
        {"status": WebhookDeliveryStatus.FAILED, "failed_at": None},
    ]
    for overrides in invalid_cases:
        payload = {
            "company": company,
            "endpoint": endpoint,
            "environment": APIKeyEnvironment.SANDBOX,
            "event_id": uuid.uuid4(),
            "event_type": WebhookEventType.VERIFICATION_FAILED,
            "payload": {},
            **overrides,
        }
        with pytest.raises(IntegrityError):
            with transaction.atomic():
                WebhookDelivery.objects.create(**payload)


# ---------------------------------------------------------------------------
# 2. Chiffrement Fernet dédié et rotation de clé sans coupure
# ---------------------------------------------------------------------------


def test_webhook_secret_generation_encryption_and_key_rotation() -> None:
    """Le secret généré est chiffré avec clé versionnée et déchiffrable après rotation de clé."""
    raw_secret, secret_prefix = generate_webhook_signing_secret()
    assert raw_secret.startswith(WEBHOOK_SECRET_PREFIX)
    assert len(raw_secret) >= 40
    assert secret_prefix == raw_secret[:14]

    with override_settings(
        WEBHOOK_SECRET_ENCRYPTION_KEYS={1: _KEY_V1},
        WEBHOOK_SECRET_ACTIVE_KEY_VERSION=1,
    ):
        encrypted_v1, version_v1 = encrypt_webhook_secret(raw_secret)
        assert version_v1 == 1
        assert raw_secret not in encrypted_v1
        assert decrypt_webhook_secret(encrypted_v1, version_v1) == raw_secret

    # Rotation de clé Fernet v1 -> v2 : les anciens secrets v1 restent déchiffrables.
    with override_settings(
        WEBHOOK_SECRET_ENCRYPTION_KEYS={1: _KEY_V1, 2: _KEY_V2},
        WEBHOOK_SECRET_ACTIVE_KEY_VERSION=2,
    ):
        assert decrypt_webhook_secret(encrypted_v1, 1) == raw_secret
        raw_secret_2, _ = generate_webhook_signing_secret()
        encrypted_v2, version_v2 = encrypt_webhook_secret(raw_secret_2)
        assert version_v2 == 2
        assert decrypt_webhook_secret(encrypted_v2, 2) == raw_secret_2


def test_webhook_crypto_errors_never_leak_plaintext_secret() -> None:
    """Les erreurs de chiffrement/déchiffrement échouent sans jamais exposer le secret."""
    raw_secret, _ = generate_webhook_signing_secret()
    with override_settings(
        WEBHOOK_SECRET_ENCRYPTION_KEYS={1: _KEY_V1},
        WEBHOOK_SECRET_ACTIVE_KEY_VERSION=1,
    ):
        encrypted, _ = encrypt_webhook_secret(raw_secret)

    # Mauvaise clé pour la version 1.
    with override_settings(WEBHOOK_SECRET_ENCRYPTION_KEYS={1: _KEY_V2}):
        with pytest.raises(WebhookCryptoError) as exc_info:
            decrypt_webhook_secret(encrypted, 1)
    assert raw_secret not in str(exc_info.value)

    # Version introuvable.
    with override_settings(WEBHOOK_SECRET_ENCRYPTION_KEYS={1: _KEY_V1}):
        with pytest.raises(WebhookCryptoError):
            decrypt_webhook_secret(encrypted, 99)

    # Aucune clé configurée.
    with override_settings(WEBHOOK_SECRET_ENCRYPTION_KEYS={}):
        with pytest.raises(WebhookCryptoError):
            encrypt_webhook_secret(raw_secret)


# ---------------------------------------------------------------------------
# 3. Garde-fous de production : clés dédiées et interdiction HTTP / IP privées
# ---------------------------------------------------------------------------


def test_parse_webhook_secret_encryption_keys_rejects_invalid_structures() -> None:
    """Le parseur WEBHOOK_SECRET_ENCRYPTION_KEYS rejette toute structure invalide."""
    assert parse_webhook_secret_encryption_keys({"1": _KEY_V1}) == {1: _KEY_V1}
    for bad in (["not-a-dict"], {"0": _KEY_V1}, {"abc": _KEY_V1}, {"1": ""}):
        with pytest.raises(ImproperlyConfigured):
            parse_webhook_secret_encryption_keys(bad)


def test_production_webhook_crypto_validator_enforces_dedicated_strong_keys() -> None:
    """La production exige une clé Fernet valide distincte de MFA et VERIFICATION_DATA."""
    validate_production_webhook_crypto_settings(
        {1: _KEY_V1},
        1,
        mfa_encryption_key=_MFA_KEY,
        verification_data_encryption_keys={1: _VERIF_KEY},
    )

    with pytest.raises(ImproperlyConfigured):
        validate_production_webhook_crypto_settings({}, 1)

    with pytest.raises(ImproperlyConfigured):
        validate_production_webhook_crypto_settings({1: _KEY_V1}, 2)

    with pytest.raises(ImproperlyConfigured):
        validate_production_webhook_crypto_settings({1: _MFA_KEY}, 1, mfa_encryption_key=_MFA_KEY)

    with pytest.raises(ImproperlyConfigured):
        validate_production_webhook_crypto_settings(
            {1: _VERIF_KEY},
            1,
            mfa_encryption_key=_MFA_KEY,
            verification_data_encryption_keys={1: _VERIF_KEY},
        )


def test_production_settings_forbid_insecure_webhook_urls() -> None:
    """L'exception HTTP/IP privée est strictement impossible sous config.settings.prod."""
    validate_production_webhook_settings(allow_insecure_urls=False)
    with pytest.raises(ImproperlyConfigured):
        validate_production_webhook_settings(allow_insecure_urls=True)

    # Preuve au démarrage réel de config.settings.prod avec WEBHOOK_ALLOW_INSECURE_URLS=true.
    prod_env = {
        **os.environ,
        "DJANGO_SECRET_KEY": "p" * 50,
        "DJANGO_ALLOWED_HOSTS": "api.sikaid.tg",
        "MFA_ENCRYPTION_KEY": _MFA_KEY,
        "API_KEY_PEPPERS": '{"1":"' + ("k" * 40) + '"}',
        "API_KEY_ACTIVE_PEPPER_VERSION": "1",
        "VERIFICATION_DATA_ENCRYPTION_KEYS": f'{{"1":"{_VERIF_KEY}"}}',
        "VERIFICATION_DATA_ACTIVE_KEY_VERSION": "1",
        "VERIFICATION_SIMULATED_SCENARIO": "",
        "WEBHOOK_SECRET_ENCRYPTION_KEYS": f'{{"1":"{_KEY_V1}"}}',
        "WEBHOOK_SECRET_ACTIVE_KEY_VERSION": "1",
        "WEBHOOK_ALLOW_INSECURE_URLS": "true",
    }
    result = subprocess.run(
        [sys.executable, "-c", "import config.settings.prod"],
        env=prod_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "WEBHOOK_ALLOW_INSECURE_URLS" in result.stderr


# ---------------------------------------------------------------------------
# 4. Permissions RBAC tenant : Owner/Admin/Analyst vs Viewer sans accès
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_tenant_system_roles_assign_webhook_permissions_and_exclude_viewer() -> None:
    """Owner et Admin obtiennent read+manage, Analyst read uniquement, Viewer aucun accès."""
    company = _create_company("wh-rbac")
    roles = create_tenant_system_roles(company)

    perms_by_role = {
        code: set(
            role.role_permissions.select_related("permission").values_list(
                "permission__code", flat=True
            )
        )
        for code, role in roles.items()
    }
    assert {"webhooks.read", "webhooks.manage"}.issubset(perms_by_role["owner"])
    assert {"webhooks.read", "webhooks.manage"}.issubset(perms_by_role["admin"])
    assert "webhooks.read" in perms_by_role["analyst"]
    assert "webhooks.manage" not in perms_by_role["analyst"]
    assert "webhooks.read" not in perms_by_role["viewer"]
    assert "webhooks.manage" not in perms_by_role["viewer"]
