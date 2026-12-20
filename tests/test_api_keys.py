"""PostgreSQL 16 tests for apps.api_keys models, constraints, seed, lifecycle, and concurrency."""

import logging
import threading
import uuid
from datetime import timedelta

import pytest
from django.db import IntegrityError, connections, transaction
from django.test import override_settings
from django.utils import timezone

from apps.api_keys.exceptions import (
    APIKeyAlreadyInactiveError,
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
from apps.users.models import User


def _create_user(prefix: str = "apikey-user") -> User:
    """Create a persisted User with a unique normalized email."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@example.com",
        password="ValidTestPassword123!",
    )


def _create_company(
    prefix: str = "apikey-co",
    *,
    status: str = CompanyStatus.ACTIVE,
) -> Company:
    """Create a persisted Company with the requested lifecycle status."""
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
    """Create a tenant role (if needed) and attach a Membership for the user."""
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
# Seed & §2.4 Database Constraints
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_seed_api_key_scopes_is_idempotent() -> None:
    """Calling seed_api_key_scopes repeatedly keeps the exact 4 canonical Phase 2 scopes."""
    seed_api_key_scopes()
    seed_api_key_scopes()
    codes = set(APIKeyScope.objects.filter(is_active=True).values_list("code", flat=True))
    assert codes == {
        "api_key:whoami",
        "verifications:create",
        "verifications:read",
        "webhooks:read",
    }


@pytest.mark.django_db
def test_api_key_database_constraints_enforced_in_postgresql() -> None:
    """Verify every §2.4 CHECK and UNIQUE constraint on APIKey and APIKeyScopeAssignment."""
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

    # ck_api_key_max_lifetime_from_created (sandbox > 90d, live > 365d)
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
# Crypto, Prefix Mapping, Collision Retries & Pepper Version Rotation
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_prefix_mapping_collision_retry_and_pepper_version_rotation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verify sk_test_/sk_live_ prefixes, bounded 5-retry collision loop, and pepper rotation."""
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

    # Pepper version v1 -> v2 without breaking existing v1 key verification.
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

    # Bounded collision retry: 2 collisions then success.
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

    # Exhaust all 5 collision attempts -> APIKeyPrefixGenerationError.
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
# Creation, Expiration Matrix & Company Status Rules
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_create_api_key_ttl_limits_conflicts_and_company_status_rules() -> None:
    """Enforce TTL 90/365 bounds, conflicting parameters 400, and Company status matrix."""
    actor = _create_user("create")
    now = timezone.now()

    active_co = _create_company("active", status=CompanyStatus.ACTIVE)
    sandbox_co = _create_company("sandbox", status=CompanyStatus.SANDBOX)
    pending_co = _create_company("pending", status=CompanyStatus.PENDING_VALIDATION)
    suspended_co = _create_company("suspended", status=CompanyStatus.SUSPENDED)
    closed_co = _create_company("closed", status=CompanyStatus.CLOSED)

    # Default TTLs: 90d sandbox, 365d live.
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

    # Simultaneous ttl_days + expires_at -> 400 CONFLICTING_EXPIRATION_PARAMETERS.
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

    # Out-of-range TTLs rejected.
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

    # Company status restrictions.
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
# Rotation (Grace 0 immediately after creation, Grace 1..168, Expiration Matrix)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_rotate_api_key_grace_zero_immediately_after_creation_and_grace_window() -> None:
    """Test grace=0 right after creation (old expires_at unchanged), grace 1..168, and matrix."""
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

    # Grace 0 at the EXACT creation timestamp: must revoke without touching expires_at.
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

    # Rotating an already revoked key -> 409 API_KEY_ALREADY_INACTIVE.
    with pytest.raises(APIKeyAlreadyInactiveError) as inactive_exc:
        rotate_api_key(company=company, actor=actor, api_key=rot_zero.old_key, now=now)
    assert inactive_exc.value.status_code == 409
    assert inactive_exc.value.code == "API_KEY_ALREADY_INACTIVE"

    # Conflicting new_ttl_days + new_expires_at -> 400 CONFLICTING_EXPIRATION_PARAMETERS.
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

    # Grace 168h + explicit new_expires_at keeps default_ttl_days=45.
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

    # Grace bounds: -1 and 169 rejected.
    for invalid_grace in (-1, 169, True):
        with pytest.raises(InvalidAPIKeyParametersError):
            rotate_api_key(
                company=company,
                actor=actor,
                api_key=rot_grace.new_key,
                grace_period_hours=invalid_grace,
                now=now,
            )

    # new_ttl_days updates default_ttl_days policy for future rotations.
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
# Revocation (including Owner-only emergency revoke in suspended)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_revoke_api_key_company_status_and_suspended_owner_only() -> None:
    """Enforce revoke rules across active, suspended (Owner-only), closed, and already inactive."""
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

    # Suspend company: Admin cannot revoke, Owner can perform emergency revoke.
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

    # Revoking again -> 409 API_KEY_ALREADY_INACTIVE.
    with pytest.raises(APIKeyAlreadyInactiveError) as dup_exc:
        revoke_api_key(company=company, actor=owner, api_key=key_1, now=now)
    assert dup_exc.value.status_code == 409
    assert dup_exc.value.code == "API_KEY_ALREADY_INACTIVE"

    # Closed company refuses revocation even for Owner.
    company.status = CompanyStatus.CLOSED
    company.save(update_fields=["status"])
    with pytest.raises(APIKeyOperationForbiddenError) as closed_exc:
        revoke_api_key(company=company, actor=owner, api_key=key_2, now=now)
    assert closed_exc.value.status_code == 403
    assert closed_exc.value.code == "COMPANY_CLOSED"


# ---------------------------------------------------------------------------
# Confidentiality: Raw Key Never Stored or Logged
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_raw_api_key_never_leaks_to_logs_audit_logs_or_database(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Assert raw API key never appears in logs, AuditLog rows, repr(), or APIKey columns."""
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
# Real PostgreSQL 16 Concurrency Tests (transaction=True)
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_concurrent_rotate_and_revoke_only_one_wins() -> None:
    """Concurrent rotate(grace=0) and revoke on the same key: one succeeds, one gets 409."""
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
    """Concurrent expire_due_api_keys workers skip locked rows and expire each key exactly once."""
    company = _create_company("conc-exp", status=CompanyStatus.ACTIVE)
    actor = _create_user("conc-exp")
    past = timezone.now() - timedelta(days=2)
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
    """Seeded APIKeyScope rows remain present after preceding transaction=True tests flush."""
    assert APIKeyScope.objects.filter(is_active=True).count() == 4


@pytest.mark.django_db
def test_dynamic_expiration_and_post_lock_guard_extension_point() -> None:
    """Verify expires_at <= now raises 409 before batch runs and post_lock_guard aborts cleanly."""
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
