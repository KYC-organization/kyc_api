"""Tests PostgreSQL 16 pour apps.api_keys : modèles, contraintes, seed, cycle de vie."""

import logging
import threading
import uuid
from datetime import timedelta

import pyotp
import pytest
from django.core.exceptions import ImproperlyConfigured
from django.db import IntegrityError, connection, connections, transaction
from django.test import override_settings
from django.test.utils import CaptureQueriesContext
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.exceptions import (
    APIKeyAlreadyInactiveError,
    APIKeyAlreadyRotatedError,
    APIKeyGraceLimitExceededError,
    APIKeyLimitExceededError,
    APIKeyOperationForbiddenError,
    APIKeyPrefixGenerationError,
    ConflictingExpirationParametersError,
    InvalidAPIKeyParametersError,
)
from apps.api_keys.models import (
    APIKey,
    APIKeyEnvironment,
    APIKeyScope,
    APIKeyScopeAssignment,
    APIKeyStatus,
)
from apps.api_keys.services import (
    GeneratedAPIKey,
    compute_api_key_hash,
    create_api_key,
    expire_due_api_keys,
    generate_api_key_material,
    revoke_api_key,
    rotate_api_key,
    seed_api_key_scopes,
    verify_api_key_secret,
)
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import (
    Company,
    CompanyStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa import encrypt_totp_secret, generate_totp_secret


def _create_user(prefix: str = "apikey-user") -> User:
    """Crée en base un User avec un email normalisé unique."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@example.com",
        password="ValidTestPassword123!",
    )


def _create_company(
    prefix: str = "apikey-co",
    *,
    status: str = CompanyStatus.ACTIVE,
) -> Company:
    """Crée en base une Company avec le statut de cycle de vie demandé."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Company {prefix} {suffix}",
        slug=f"{prefix}-{suffix}",
        status=status,
    )


def _assign_role(
    company: Company,
    user: User,
    *,
    code: str,
    status: str = MembershipStatus.ACTIVE,
) -> Membership:
    """Crée un rôle tenant (si nécessaire) et rattache un Membership à l'utilisateur."""
    role, _ = Role.objects.get_or_create(
        company=company,
        code=code,
        defaults={
            "scope": RBACScope.TENANT,
            "name": code.capitalize(),
            "is_system": True,
            "is_protected": True,
        },
    )
    removed_at = timezone.now() if status == MembershipStatus.REMOVED else None
    return Membership.objects.create(
        user=user,
        company=company,
        role=role,
        status=status,
        removed_at=removed_at,
    )


# ---------------------------------------------------------------------------
# Seed et contraintes base de données §2.4
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_seed_api_key_scopes_is_idempotent() -> None:
    """Appeler seed_api_key_scopes plusieurs fois conserve exactement les 5 scopes canoniques."""
    seed_api_key_scopes()
    seed_api_key_scopes()
    codes = set(APIKeyScope.objects.filter(is_active=True).values_list("code", flat=True))
    assert codes == {
        "api_key:whoami",
        "verifications:create",
        "verifications:read",
        "webhooks:read",
        "usage:read",
    }


@pytest.mark.django_db
def test_api_key_database_constraints_enforced_in_postgresql() -> None:
    """Vérifie chaque contrainte CHECK et UNIQUE §2.4 sur APIKey et APIKeyScopeAssignment."""
    company = _create_company("ck")
    user = _create_user("ck")
    now = timezone.now()

    sandbox_key = APIKey.objects.create(
        company=company,
        created_by=user,
        name="Sandbox Boundary",
        environment=APIKeyEnvironment.SANDBOX,
        prefix=f"sk_test_{uuid.uuid4().hex[:12]}",
        key_hash="a" * 64,
        pepper_version=1,
        default_ttl_days=90,
        expires_at=now + timedelta(days=90),
        created_at=now,
    )
    live_key = APIKey.objects.create(
        company=company,
        created_by=user,
        name="Live Boundary",
        environment=APIKeyEnvironment.LIVE,
        prefix=f"sk_live_{uuid.uuid4().hex[:12]}",
        key_hash="b" * 64,
        pepper_version=1,
        default_ttl_days=365,
        expires_at=now + timedelta(days=365),
        created_at=now,
    )
    assert sandbox_key.id != live_key.id

    # uq_api_key_prefix
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.create(
                company=company,
                name="Dup Prefix",
                environment=APIKeyEnvironment.SANDBOX,
                prefix=sandbox_key.prefix,
                key_hash="c" * 64,
                pepper_version=1,
                default_ttl_days=30,
                expires_at=now + timedelta(days=30),
                created_at=now,
            )

    # uq_api_key_hash
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.create(
                company=company,
                name="Dup Hash",
                environment=APIKeyEnvironment.SANDBOX,
                prefix=f"sk_test_{uuid.uuid4().hex[:12]}",
                key_hash=sandbox_key.key_hash,
                pepper_version=1,
                default_ttl_days=30,
                expires_at=now + timedelta(days=30),
                created_at=now,
            )

    # ck_api_key_environment_valid
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(environment="staging")

    # ck_api_key_status_valid
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(status="disabled")

    # ck_api_key_expires_after_created
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(expires_at=now)

    # ck_api_key_max_lifetime_from_created (sandbox > 90 j, live > 365 j)
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(
                expires_at=now + timedelta(days=90, seconds=1)
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=live_key.pk).update(
                expires_at=now + timedelta(days=365, seconds=1)
            )

    # ck_api_key_default_ttl_by_environment
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(default_ttl_days=91)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=live_key.pk).update(default_ttl_days=366)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(default_ttl_days=0)

    # ck_api_key_revocation_consistency
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(
                status=APIKeyStatus.REVOKED,
                revoked_at=None,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(
                status=APIKeyStatus.ACTIVE,
                revoked_at=now,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(
                status=APIKeyStatus.EXPIRED,
                revoked_by=user,
            )

    # ck_api_key_pepper_version_positive
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKey.objects.filter(pk=sandbox_key.pk).update(pepper_version=0)

    # uq_api_key_scope
    scope = APIKeyScope.objects.get(code="api_key:whoami")
    APIKeyScopeAssignment.objects.create(api_key=sandbox_key, scope=scope)
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            APIKeyScopeAssignment.objects.create(api_key=sandbox_key, scope=scope)


# ---------------------------------------------------------------------------
# Crypto, mappage de préfixes, retries de collision et rotation de version de pepper
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_prefix_mapping_collision_retry_and_pepper_version_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Vérifie préfixes sk_test_/sk_live_, boucle bornée à 5 retries et rotation de pepper."""
    company = _create_company("crypto", status=CompanyStatus.ACTIVE)
    actor = _create_user("crypto")

    sandbox_mat = generate_api_key_material(APIKeyEnvironment.SANDBOX)
    live_mat = generate_api_key_material(APIKeyEnvironment.LIVE)
    assert sandbox_mat.prefix.startswith("sk_test_")
    assert sandbox_mat.raw_key.startswith(f"{sandbox_mat.prefix}_")
    assert len(sandbox_mat.prefix) == len("sk_test_") + 12
    sandbox_secret = sandbox_mat.raw_key.removeprefix(f"{sandbox_mat.prefix}_")
    assert len(sandbox_secret) >= 43
    assert live_mat.prefix.startswith("sk_live_")
    assert "[REDACTED]" in repr(sandbox_mat)
    assert sandbox_mat.raw_key not in repr(sandbox_mat)

    # Passage pepper v1 -> v2 sans casser la vérification des clés v1 existantes.
    peppers = {
        1: "test-pepper-version-1-secret-value",
        2: "test-pepper-version-2-secret-value",
    }
    with override_settings(API_KEY_PEPPERS=peppers, API_KEY_ACTIVE_PEPPER_VERSION=1):
        res_v1 = create_api_key(
            company=company,
            actor=actor,
            name="Key V1",
            environment=APIKeyEnvironment.SANDBOX,
            scope_codes=["api_key:whoami"],
        )
    assert res_v1.api_key.pepper_version == 1

    with override_settings(API_KEY_PEPPERS=peppers, API_KEY_ACTIVE_PEPPER_VERSION=2):
        res_v2 = create_api_key(
            company=company,
            actor=actor,
            name="Key V2",
            environment=APIKeyEnvironment.LIVE,
            scope_codes=["api_key:whoami"],
        )
        assert res_v2.api_key.pepper_version == 2
        assert res_v1.api_key.key_hash == compute_api_key_hash(res_v1.raw_key, pepper_version=1)
        assert verify_api_key_secret(
            res_v1.raw_key,
            expected_hash=res_v1.api_key.key_hash,
            pepper_version=res_v1.api_key.pepper_version,
        )
        assert verify_api_key_secret(
            res_v2.raw_key,
            expected_hash=res_v2.api_key.key_hash,
            pepper_version=res_v2.api_key.pepper_version,
        )
        assert not verify_api_key_secret(
            res_v1.raw_key,
            expected_hash=res_v1.api_key.key_hash,
            pepper_version=2,
        )

    # Retry borné sur collision : 2 collisions puis succès.
    colliding = GeneratedAPIKey(prefix=res_v1.api_key.prefix, raw_key="sk_test_dup_secret")
    unique = generate_api_key_material(APIKeyEnvironment.SANDBOX)
    attempts = iter([colliding, colliding, unique])
    monkeypatch.setattr(
        "apps.api_keys.services.lifecycle.generate_api_key_material",
        lambda env: next(attempts),
    )
    retried = create_api_key(
        company=company,
        actor=actor,
        name="Retried Key",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
    )
    assert retried.api_key.prefix == unique.prefix

    # Épuisement des 5 tentatives de collision -> APIKeyPrefixGenerationError.
    monkeypatch.setattr(
        "apps.api_keys.services.lifecycle.generate_api_key_material",
        lambda env: colliding,
    )
    with pytest.raises(APIKeyPrefixGenerationError):
        create_api_key(
            company=company,
            actor=actor,
            name="Always Colliding",
            environment=APIKeyEnvironment.SANDBOX,
            scope_codes=["api_key:whoami"],
        )


# ---------------------------------------------------------------------------
# Création, matrice d'expiration et règles de statut d'entreprise
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_create_api_key_ttl_limits_conflicts_and_company_status_rules() -> None:
    """Applique bornes TTL 90/365, conflits 400 et matrice de statuts Company."""
    actor = _create_user("create")
    now = timezone.now()

    active_co = _create_company("active", status=CompanyStatus.ACTIVE)
    sandbox_co = _create_company("sandbox", status=CompanyStatus.SANDBOX)
    pending_co = _create_company("pending", status=CompanyStatus.PENDING_VALIDATION)
    suspended_co = _create_company("suspended", status=CompanyStatus.SUSPENDED)
    closed_co = _create_company("closed", status=CompanyStatus.CLOSED)

    # TTL par défaut : 90 j en sandbox, 365 j en live.
    sbx_res = create_api_key(
        company=sandbox_co,
        actor=actor,
        name="Sandbox Default",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami", "verifications:read"],
        now=now,
    )
    assert sbx_res.api_key.prefix.startswith("sk_test_")
    assert sbx_res.api_key.default_ttl_days == 90
    assert sbx_res.api_key.expires_at == now + timedelta(days=90)

    live_res = create_api_key(
        company=active_co,
        actor=actor,
        name="Live Default",
        environment=APIKeyEnvironment.LIVE,
        scope_codes=["verifications:create"],
        now=now,
    )
    assert live_res.api_key.prefix.startswith("sk_live_")
    assert live_res.api_key.default_ttl_days == 365
    assert live_res.api_key.expires_at == now + timedelta(days=365)

    # ttl_days + expires_at simultanés -> 400 CONFLICTING_EXPIRATION_PARAMETERS.
    with pytest.raises(ConflictingExpirationParametersError) as exc_info:
        create_api_key(
            company=active_co,
            actor=actor,
            name="Conflict",
            environment=APIKeyEnvironment.SANDBOX,
            scope_codes=["api_key:whoami"],
            ttl_days=30,
            expires_at=now + timedelta(days=30),
            now=now,
        )
    assert exc_info.value.status_code == 400
    assert exc_info.value.code == "CONFLICTING_EXPIRATION_PARAMETERS"

    # Les TTL hors bornes sont rejetés.
    with pytest.raises(InvalidAPIKeyParametersError):
        create_api_key(
            company=active_co,
            actor=actor,
            name="Too Long Sandbox",
            environment=APIKeyEnvironment.SANDBOX,
            scope_codes=["api_key:whoami"],
            ttl_days=91,
            now=now,
        )
    with pytest.raises(InvalidAPIKeyParametersError):
        create_api_key(
            company=active_co,
            actor=actor,
            name="Too Long Live",
            environment=APIKeyEnvironment.LIVE,
            scope_codes=["api_key:whoami"],
            ttl_days=366,
            now=now,
        )

    # Restrictions liées au statut de l'entreprise.
    with pytest.raises(APIKeyOperationForbiddenError) as exc:
        create_api_key(
            company=sandbox_co,
            actor=actor,
            name="Forbidden Live",
            environment=APIKeyEnvironment.LIVE,
            scope_codes=["api_key:whoami"],
        )
    assert exc.value.code == "LIVE_KEYS_FORBIDDEN_IN_SANDBOX"

    for blocked_co, expected_code in (
        (pending_co, "COMPANY_PENDING_VALIDATION"),
        (suspended_co, "COMPANY_SUSPENDED"),
        (closed_co, "COMPANY_CLOSED"),
    ):
        with pytest.raises(APIKeyOperationForbiddenError) as blocked_exc:
            create_api_key(
                company=blocked_co,
                actor=actor,
                name="Blocked",
                environment=APIKeyEnvironment.SANDBOX,
                scope_codes=["api_key:whoami"],
            )
        assert blocked_exc.value.status_code == 403
        assert blocked_exc.value.code == expected_code


# ---------------------------------------------------------------------------
# Rotation (grâce 0 juste après création, grâce 1..168, matrice d'expiration)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_rotate_api_key_grace_zero_immediately_after_creation_and_grace_window() -> None:
    """Teste grace=0 juste après création (expires_at intact), grace 1..168 et matrice."""
    company = _create_company("rot", status=CompanyStatus.ACTIVE)
    actor = _create_user("rot")
    now = timezone.now()

    created = create_api_key(
        company=company,
        actor=actor,
        name="Primary Key",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami", "verifications:create"],
        ttl_days=45,
        now=now,
    )
    original_expires = created.api_key.expires_at

    # Grâce 0 à l'horodatage EXACT de création : révoque sans toucher à expires_at.
    rot_zero = rotate_api_key(
        company=company,
        actor=actor,
        api_key=created.api_key,
        grace_period_hours=0,
        now=now,
    )
    rot_zero.old_key.refresh_from_db()
    assert rot_zero.old_key.status == APIKeyStatus.REVOKED
    assert rot_zero.old_key.revoked_at == now
    assert rot_zero.old_key.revoked_by_id == actor.id
    assert rot_zero.old_key.expires_at == original_expires
    assert rot_zero.new_key.rotated_from_id == rot_zero.old_key.id
    assert rot_zero.new_key.default_ttl_days == 45
    assert rot_zero.new_key.expires_at == now + timedelta(days=45)
    assert sorted(
        rot_zero.new_key.scope_assignments.values_list("scope__code", flat=True)
    ) == ["api_key:whoami", "verifications:create"]

    # Tourner une clé déjà révoquée -> 409 API_KEY_ALREADY_INACTIVE.
    with pytest.raises(APIKeyAlreadyInactiveError) as inactive_exc:
        rotate_api_key(company=company, actor=actor, api_key=rot_zero.old_key, now=now)
    assert inactive_exc.value.status_code == 409
    assert inactive_exc.value.code == "API_KEY_ALREADY_INACTIVE"

    # Conflit new_ttl_days + new_expires_at -> 400 CONFLICTING_EXPIRATION_PARAMETERS.
    with pytest.raises(ConflictingExpirationParametersError) as conflict_exc:
        rotate_api_key(
            company=company,
            actor=actor,
            api_key=rot_zero.new_key,
            new_ttl_days=30,
            new_expires_at=now + timedelta(days=30),
            now=now,
        )
    assert conflict_exc.value.status_code == 400
    assert conflict_exc.value.code == "CONFLICTING_EXPIRATION_PARAMETERS"

    # Grâce 168 h + new_expires_at explicite conserve default_ttl_days=45.
    custom_exp = now + timedelta(days=20)
    rot_grace = rotate_api_key(
        company=company,
        actor=actor,
        api_key=rot_zero.new_key,
        grace_period_hours=168,
        new_expires_at=custom_exp,
        now=now,
    )
    rot_grace.old_key.refresh_from_db()
    assert rot_grace.old_key.status == APIKeyStatus.ACTIVE
    assert rot_grace.old_key.revoked_at is None
    assert rot_grace.old_key.expires_at == now + timedelta(hours=168)
    assert rot_grace.new_key.default_ttl_days == 45
    assert rot_grace.new_key.expires_at == custom_exp

    # Bornes de grâce : -1 et 169 rejetés.
    for invalid_grace in (-1, 169, True):
        with pytest.raises(InvalidAPIKeyParametersError):
            rotate_api_key(
                company=company,
                actor=actor,
                api_key=rot_grace.new_key,
                grace_period_hours=invalid_grace,
                now=now,
            )

    # new_ttl_days met à jour la politique default_ttl_days pour les futures rotations.
    rot_new_policy = rotate_api_key(
        company=company,
        actor=actor,
        api_key=rot_grace.new_key,
        grace_period_hours=1,
        new_ttl_days=60,
        now=now,
    )
    assert rot_new_policy.new_key.default_ttl_days == 60
    assert rot_new_policy.new_key.expires_at == now + timedelta(days=60)
    assert rot_new_policy.old_key.expires_at == now + timedelta(hours=1)


# ---------------------------------------------------------------------------
# Révocation (y compris révocation d'urgence réservée à l'Owner en état suspendu)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_revoke_api_key_company_status_and_suspended_owner_only() -> None:
    """Applique la révocation en active, suspended (Owner seul), closed et déjà inactive."""
    owner = _create_user("owner")
    admin = _create_user("admin")
    company = _create_company("rev", status=CompanyStatus.ACTIVE)
    _assign_role(company, owner, code="owner")
    _assign_role(company, admin, code="admin")

    now = timezone.now()
    key_1 = create_api_key(
        company=company,
        actor=owner,
        name="Key 1",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        now=now,
    ).api_key
    key_2 = create_api_key(
        company=company,
        actor=owner,
        name="Key 2",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        now=now,
    ).api_key

    # Suspension entreprise : Admin ne peut pas révoquer, Owner peut révoquer en urgence.
    company.status = CompanyStatus.SUSPENDED
    company.save(update_fields=["status"])

    with pytest.raises(APIKeyOperationForbiddenError) as admin_exc:
        revoke_api_key(company=company, actor=admin, api_key=key_1, now=now)
    assert admin_exc.value.status_code == 403
    assert admin_exc.value.code == "OWNER_REQUIRED_FOR_SUSPENDED_REVOKE"

    revoked = revoke_api_key(company=company, actor=owner, api_key=key_1, now=now)
    assert revoked.status == APIKeyStatus.REVOKED
    assert revoked.revoked_at == now
    assert revoked.revoked_by_id == owner.id

    # Révoquer à nouveau -> 409 API_KEY_ALREADY_INACTIVE.
    with pytest.raises(APIKeyAlreadyInactiveError) as dup_exc:
        revoke_api_key(company=company, actor=owner, api_key=key_1, now=now)
    assert dup_exc.value.status_code == 409
    assert dup_exc.value.code == "API_KEY_ALREADY_INACTIVE"

    # Une entreprise clôturée refuse la révocation même pour l'Owner.
    company.status = CompanyStatus.CLOSED
    company.save(update_fields=["status"])
    with pytest.raises(APIKeyOperationForbiddenError) as closed_exc:
        revoke_api_key(company=company, actor=owner, api_key=key_2, now=now)
    assert closed_exc.value.status_code == 403
    assert closed_exc.value.code == "COMPANY_CLOSED"


# ---------------------------------------------------------------------------
# Confidentialité : la clé brute n'est jamais stockée ni logguée
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_raw_api_key_never_leaks_to_logs_audit_logs_or_database(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Vérifie que la clé brute n'apparaît jamais en logs, AuditLog, repr() ou colonnes DB."""
    company = _create_company("leak", status=CompanyStatus.ACTIVE)
    actor = _create_user("leak")
    now = timezone.now()

    with caplog.at_level(logging.DEBUG):
        created = create_api_key(
            company=company,
            actor=actor,
            name="Confidential Key",
            environment=APIKeyEnvironment.LIVE,
            scope_codes=["api_key:whoami"],
            now=now,
        )
        rotated = rotate_api_key(
            company=company,
            actor=actor,
            api_key=created.api_key,
            grace_period_hours=24,
            now=now,
        )
        revoke_api_key(company=company, actor=actor, api_key=rotated.new_key, now=now)

    for prefix, raw_secret in (
        (created.api_key.prefix, created.raw_key),
        (rotated.new_key.prefix, rotated.raw_key),
    ):
        secret_suffix = raw_secret.removeprefix(f"{prefix}_")
        assert secret_suffix not in caplog.text
        assert secret_suffix not in repr(created)
        assert secret_suffix not in repr(rotated)
        for audit in AuditLog.objects.all():
            assert secret_suffix not in str(audit.metadata)
        for key_row in APIKey.objects.all():
            assert secret_suffix not in key_row.prefix
            assert secret_suffix not in key_row.key_hash
            assert secret_suffix not in key_row.name


# ---------------------------------------------------------------------------
# Tests réels de concurrence PostgreSQL 16 (transaction=True)
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_concurrent_rotate_and_revoke_only_one_wins() -> None:
    """rotate(grace=0) et revoke concurrents sur la même clé : un réussit, l'autre a 409."""
    company = _create_company("conc-rr", status=CompanyStatus.ACTIVE)
    actor = _create_user("conc-rr")
    now = timezone.now()
    key = create_api_key(
        company=company,
        actor=actor,
        name="Race Key",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        now=now,
    ).api_key

    barrier = threading.Barrier(2)
    outcomes: list[str] = []
    lock = threading.Lock()

    def run_rotate() -> None:
        try:
            barrier.wait(timeout=5)
            rotate_api_key(
                company=company,
                actor=actor,
                api_key=key,
                grace_period_hours=0,
                now=now + timedelta(seconds=1),
            )
            with lock:
                outcomes.append("rotate_ok")
        except APIKeyAlreadyInactiveError:
            with lock:
                outcomes.append("rotate_409")
        finally:
            connections.close_all()

    def run_revoke() -> None:
        try:
            barrier.wait(timeout=5)
            revoke_api_key(
                company=company,
                actor=actor,
                api_key=key,
                now=now + timedelta(seconds=1),
            )
            with lock:
                outcomes.append("revoke_ok")
        except APIKeyAlreadyInactiveError:
            with lock:
                outcomes.append("revoke_409")
        finally:
            connections.close_all()

    t1 = threading.Thread(target=run_rotate)
    t2 = threading.Thread(target=run_revoke)
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)

    assert len(outcomes) == 2
    assert set(outcomes) in ({"rotate_ok", "revoke_409"}, {"revoke_ok", "rotate_409"})
    key.refresh_from_db()
    assert key.status == APIKeyStatus.REVOKED


@pytest.mark.django_db(transaction=True)
def test_concurrent_batch_expire_skip_locked_processes_each_due_key_once() -> None:
    """Les workers expire_due_api_keys sautent les verrous et expirent chaque clé une fois."""
    company = _create_company("conc-exp", status=CompanyStatus.ACTIVE)
    actor = _create_user("conc-exp")
    past = timezone.now() - timedelta(days=2)
    with override_settings(API_KEY_MAX_ACTIVE_PER_ENV=10):
        due_keys = [
            create_api_key(
                company=company,
                actor=actor,
                name=f"Due Key {idx}",
                environment=APIKeyEnvironment.SANDBOX,
                scope_codes=["api_key:whoami"],
                ttl_days=1,
                now=past,
            ).api_key
            for idx in range(4)
        ]
    future_key = create_api_key(
        company=company,
        actor=actor,
        name="Future Key",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        ttl_days=30,
    ).api_key

    barrier = threading.Barrier(2)
    counts: list[int] = []
    lock = threading.Lock()
    run_now = timezone.now()

    def run_batch() -> None:
        try:
            barrier.wait(timeout=5)
            expired_count = expire_due_api_keys(now=run_now, batch_size=10)
            with lock:
                counts.append(expired_count)
        finally:
            connections.close_all()

    t1 = threading.Thread(target=run_batch)
    t2 = threading.Thread(target=run_batch)
    t1.start()
    t2.start()
    t1.join(timeout=15)
    t2.join(timeout=15)

    assert sum(counts) == len(due_keys)
    assert APIKey.objects.filter(
        pk__in=[k.pk for k in due_keys],
        status=APIKeyStatus.EXPIRED,
        revoked_at__isnull=True,
        revoked_by__isnull=True,
    ).count() == len(due_keys)
    future_key.refresh_from_db()
    assert future_key.status == APIKeyStatus.ACTIVE
    assert AuditLog.objects.filter(
        company_id=company.id,
        action=AuditAction.API_KEY_EXPIRED,
    ).count() == len(due_keys)


@pytest.mark.django_db
def test_api_key_scopes_survive_after_transactional_flush() -> None:
    """Les lignes APIKeyScope seedées persistent après le flush des tests transaction=True."""
    assert APIKeyScope.objects.filter(is_active=True).count() == 5


@pytest.mark.django_db
def test_dynamic_expiration_and_post_lock_guard_extension_point() -> None:
    """Vérifie expires_at <= now -> 409 avant le batch et l'arrêt propre via post_lock_guard."""
    company = _create_company("dyn", status=CompanyStatus.ACTIVE)
    actor = _create_user("dyn")
    created_at = timezone.now() - timedelta(days=2)

    expired_still_active = create_api_key(
        company=company,
        actor=actor,
        name="Already Past Expiry",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        ttl_days=1,
        now=created_at,
    ).api_key

    now = timezone.now()
    with pytest.raises(APIKeyAlreadyInactiveError):
        rotate_api_key(company=company, actor=actor, api_key=expired_still_active, now=now)
    with pytest.raises(APIKeyAlreadyInactiveError):
        revoke_api_key(company=company, actor=actor, api_key=expired_still_active, now=now)

    guard_calls: list[tuple[uuid.UUID, uuid.UUID]] = []

    def deny_guard(locked_company: Company, locked_user: User) -> None:
        guard_calls.append((locked_company.id, locked_user.id))
        raise APIKeyOperationForbiddenError("Blocked by guard", code="GUARD_DENIED")

    with pytest.raises(APIKeyOperationForbiddenError) as guard_exc:
        create_api_key(
            company=company,
            actor=actor,
            name="Should Not Persist",
            environment=APIKeyEnvironment.SANDBOX,
            scope_codes=["api_key:whoami"],
            post_lock_guard=deny_guard,
        )
    assert guard_exc.value.code == "GUARD_DENIED"
    assert guard_calls == [(company.id, actor.id)]
    assert not APIKey.objects.filter(company=company, name="Should Not Persist").exists()


# ---------------------------------------------------------------------------
# Quota par environnement (API_KEY_MAX_ACTIVE_PER_ENV=3) et rotation en grâce
# ---------------------------------------------------------------------------


def _create_owner_api_client(
    prefix: str,
    *,
    company_status: str = CompanyStatus.ACTIVE,
) -> tuple[Company, User, APIClient]:
    """Crée une entreprise, un Owner avec MFA vérifiée et un APIClient authentifié."""
    company = _create_company(prefix, status=company_status)
    roles = create_tenant_system_roles(company)
    owner = _create_user(f"owner-{prefix}")
    owner.is_email_verified = True
    owner.save(update_fields=["is_email_verified"])
    Membership.objects.create(
        user=owner,
        company=company,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    totp_secret = generate_totp_secret()
    UserMFA.objects.create(
        user=owner,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(totp_secret),
        confirmed_at=timezone.now(),
    )
    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": owner.email, "password": "ValidTestPassword123!"},
        format="json",
    )
    assert login_resp.status_code == 200
    verify_resp = client.post(
        "/api/v1/auth/mfa/verify",
        {"code": pyotp.TOTP(totp_secret).now()},
        format="json",
    )
    assert verify_resp.status_code == 200
    return company, owner, client


def _create_three_keys(company: Company, actor: User, *, environment: str) -> list[APIKey]:
    """Crée 3 clés API actives principales dans un environnement donné."""
    return [
        create_api_key(
            company=company,
            actor=actor,
            name=f"{environment} Key {idx}",
            environment=environment,
            scope_codes=["api_key:whoami"],
        ).api_key
        for idx in range(3)
    ]


@pytest.mark.django_db
def test_api_key_quota_3_per_env_independent_and_lock_order() -> None:
    """Vérifie le plafond 3 sandbox + 3 live indépendants et le verrou select_for_update."""
    company = _create_company("quota-env", status=CompanyStatus.ACTIVE)
    actor = _create_user("quota-env")
    _create_three_keys(company, actor, environment=APIKeyEnvironment.SANDBOX)

    # Le quota sandbox=3 n'empêche pas la création de 3 clés live indépendantes.
    _create_three_keys(company, actor, environment=APIKeyEnvironment.LIVE)

    with CaptureQueriesContext(connection) as ctx:
        with pytest.raises(APIKeyLimitExceededError) as sbx_exc:
            create_api_key(
                company=company,
                actor=actor,
                name="Sandbox 4th",
                environment=APIKeyEnvironment.SANDBOX,
                scope_codes=["api_key:whoami"],
            )
    assert sbx_exc.value.status_code == 409
    assert sbx_exc.value.code == "API_KEY_LIMIT_EXCEEDED"
    # Le verrou transactionnel sur Company précède bien le comptage du quota.
    assert any("FOR UPDATE" in q["sql"] and "companies_company" in q["sql"] for q in ctx)

    with pytest.raises(APIKeyLimitExceededError):
        create_api_key(
            company=company,
            actor=actor,
            name="Live 4th",
            environment=APIKeyEnvironment.LIVE,
            scope_codes=["api_key:whoami"],
        )


@pytest.mark.django_db
def test_api_key_quota_frees_slot_on_revocation_and_expiration() -> None:
    """Une clé révoquée ou expirée libère immédiatement son emplacement sur le quota."""
    company = _create_company("quota-free", status=CompanyStatus.ACTIVE)
    actor = _create_user("quota-free")
    base_now = timezone.now()

    k1 = create_api_key(
        company=company,
        actor=actor,
        name="Revocable",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        now=base_now,
    ).api_key
    create_api_key(
        company=company,
        actor=actor,
        name="Short Expiry",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        ttl_days=1,
        now=base_now,
    )
    create_api_key(
        company=company,
        actor=actor,
        name="Long Key",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        now=base_now,
    )

    # La révocation libère aussitôt 1 emplacement.
    revoke_api_key(company=company, actor=actor, api_key=k1, now=base_now)
    k4 = create_api_key(
        company=company,
        actor=actor,
        name="After Revoke",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        now=base_now,
    ).api_key
    assert k4.status == APIKeyStatus.ACTIVE

    # À t + 2 jours, Short Expiry a expires_at <= now (même avant le batch Celery) -> slot libéré.
    later = base_now + timedelta(days=2)
    k5 = create_api_key(
        company=company,
        actor=actor,
        name="After Expiry",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
        now=later,
    ).api_key
    assert k5.status == APIKeyStatus.ACTIVE


@pytest.mark.django_db
def test_api_key_http_409_no_secret_leak_and_multi_tenant_isolation() -> None:
    """POST /api-keys rejette la 4e clé en 409 sans fuite ; un autre tenant reste à 0/3."""
    company_a, owner_a, client_a = _create_owner_api_client("http-quota-a")
    company_b, _, client_b = _create_owner_api_client("http-quota-b")
    _create_three_keys(company_a, owner_a, environment=APIKeyEnvironment.SANDBOX)

    audit_before = AuditLog.objects.filter(company_id=company_a.id).count()
    resp_409 = client_a.post(
        f"/api/v1/companies/{company_a.id}/api-keys",
        {
            "name": "Blocked 4th",
            "environment": "sandbox",
            "scopes": ["api_key:whoami"],
        },
        format="json",
    )
    assert resp_409.status_code == 409
    assert resp_409["Cache-Control"] == "no-store"
    assert resp_409["Pragma"] == "no-cache"
    assert resp_409.json()["code"] == "API_KEY_LIMIT_EXCEEDED"
    assert "raw_key" not in resp_409.json()
    assert APIKey.objects.filter(company=company_a, environment="sandbox").count() == 3
    assert AuditLog.objects.filter(company_id=company_a.id).count() == audit_before

    # L'entreprise B est strictement isolée et peut créer ses propres clés sandbox.
    resp_b = client_b.post(
        f"/api/v1/companies/{company_b.id}/api-keys",
        {
            "name": "Tenant B Key 1",
            "environment": "sandbox",
            "scopes": ["api_key:whoami"],
        },
        format="json",
    )
    assert resp_b.status_code == 201
    assert resp_b.json()["raw_key"].startswith("sk_test_")


@pytest.mark.django_db
def test_rotation_allowed_at_quota_with_grace_and_blocks_grace_key_rerotation() -> None:
    """À 3/3, rotate avec grâce réussit (201) sans bloquer, mais re-tourner la grâce renvoie 409."""
    company, owner, client = _create_owner_api_client("rot-quota")
    keys = _create_three_keys(company, owner, environment=APIKeyEnvironment.SANDBOX)
    target = keys[0]

    # À 3/3, la rotation avec période de grâce de 24 h doit impérativement réussir.
    rot_resp = client.post(
        f"/api/v1/companies/{company.id}/api-keys/{target.id}/rotate",
        {"grace_period_hours": 24, "new_ttl_days": 30},
        format="json",
    )
    assert rot_resp.status_code == 201
    assert rot_resp["Cache-Control"] == "no-store"
    assert rot_resp.json()["rotated_from_id"] == str(target.id)
    assert rot_resp.json()["raw_key"].startswith("sk_test_")

    # L'entreprise a maintenant 4 lignes actives en base (3 principales + 1 en grâce),
    # mais le quota principal reste à 3/3 : la création d'une nouvelle clé reste refusée en 409.
    create_after_rot = client.post(
        f"/api/v1/companies/{company.id}/api-keys",
        {"name": "Still Blocked", "environment": "sandbox", "scopes": ["api_key:whoami"]},
        format="json",
    )
    assert create_after_rot.status_code == 409
    assert create_after_rot.json()["code"] == "API_KEY_LIMIT_EXCEEDED"

    # Anti-abus : impossible de re-tourner l'ancienne clé déjà remplacée et en grâce.
    rerotate_grace = client.post(
        f"/api/v1/companies/{company.id}/api-keys/{target.id}/rotate",
        {"grace_period_hours": 24},
        format="json",
    )
    assert rerotate_grace.status_code == 409
    assert rerotate_grace.json()["code"] == "API_KEY_ALREADY_ROTATED"

    with pytest.raises(APIKeyAlreadyRotatedError):
        rotate_api_key(company=company, actor=owner, api_key=target, grace_period_hours=12)


@pytest.mark.django_db
def test_api_key_quota_respects_custom_setting_and_rejects_invalid_value() -> None:
    """API_KEY_MAX_ACTIVE_PER_ENV est configurable dynamiquement et refuse < 1."""
    company = _create_company("quota-cfg", status=CompanyStatus.ACTIVE)
    actor = _create_user("quota-cfg")

    with override_settings(API_KEY_MAX_ACTIVE_PER_ENV=1):
        create_api_key(
            company=company,
            actor=actor,
            name="Only One",
            environment=APIKeyEnvironment.SANDBOX,
            scope_codes=["api_key:whoami"],
        )
        with pytest.raises(APIKeyLimitExceededError):
            create_api_key(
                company=company,
                actor=actor,
                name="Second Blocked",
                environment=APIKeyEnvironment.SANDBOX,
                scope_codes=["api_key:whoami"],
            )

    with override_settings(API_KEY_MAX_ACTIVE_PER_ENV=0):
        with pytest.raises(ImproperlyConfigured):
            create_api_key(
                company=company,
                actor=actor,
                name="Invalid Quota",
                environment=APIKeyEnvironment.SANDBOX,
                scope_codes=["api_key:whoami"],
            )


@pytest.mark.django_db
def test_chained_rotation_caps_active_grace_keys_but_allows_zero_grace() -> None:
    """Empilement en chaîne bloqué au-delà de 3 clés en grâce, mais grace_period_hours=0 admis."""
    company, owner, client = _create_owner_api_client("chain-rot")
    k1 = create_api_key(
        company=company,
        actor=owner,
        name="Chain Key",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["api_key:whoami"],
    ).api_key
    live_key = create_api_key(
        company=company,
        actor=owner,
        name="Live Key",
        environment=APIKeyEnvironment.LIVE,
        scope_codes=["api_key:whoami"],
    ).api_key

    # 3 rotations en chaîne avec grâce créent 3 clés actives en grâce (K1, K1_v2, K1_v3).
    current_id = str(k1.id)
    for _ in range(3):
        resp = client.post(
            f"/api/v1/companies/{company.id}/api-keys/{current_id}/rotate",
            {"grace_period_hours": 24},
            format="json",
        )
        assert resp.status_code == 201
        current_id = resp.json()["id"]

    # La 4e rotation avec grace_period_hours > 0 doit être rejetée en 409 Conflict.
    blocked_resp = client.post(
        f"/api/v1/companies/{company.id}/api-keys/{current_id}/rotate",
        {"grace_period_hours": 24},
        format="json",
    )
    assert blocked_resp.status_code == 409
    assert blocked_resp["Cache-Control"] == "no-store"
    assert blocked_resp.json()["code"] == "API_KEY_GRACE_LIMIT_EXCEEDED"
    assert "raw_key" not in blocked_resp.json()

    # L'environnement live reste indépendant et peut toujours tourner avec période de grâce.
    live_rot = client.post(
        f"/api/v1/companies/{company.id}/api-keys/{live_key.id}/rotate",
        {"grace_period_hours": 24},
        format="json",
    )
    assert live_rot.status_code == 201

    # En revanche, la rotation d'urgence (grace_period_hours=0) en sandbox reste TOUJOURS admise.
    emergency_resp = client.post(
        f"/api/v1/companies/{company.id}/api-keys/{current_id}/rotate",
        {"grace_period_hours": 0},
        format="json",
    )
    assert emergency_resp.status_code == 201
    k1_v5_id = emergency_resp.json()["id"]
    assert APIKey.objects.get(pk=current_id).status == APIKeyStatus.REVOKED

    # Si l'une des 3 clés en grâce est révoquée (ou expire), la rotation redevient possible.
    revoke_api_key(company=company, actor=owner, api_key=k1)
    with pytest.raises(APIKeyGraceLimitExceededError):
        # Avec les 2 restantes en grâce, une rotation passe, puis la suivante atteint de nouveau 3.
        k1_v5 = APIKey.objects.get(pk=k1_v5_id)
        k1_v6 = rotate_api_key(
            company=company,
            actor=owner,
            api_key=k1_v5,
            grace_period_hours=24,
        ).new_key
        rotate_api_key(
            company=company,
            actor=owner,
            api_key=k1_v6,
            grace_period_hours=24,
        )
