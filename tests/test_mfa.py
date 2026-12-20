"""PostgreSQL 16 + Redis tests for Étape 6B: MFA, pre-auth challenges, lockout, anti-replay."""

import json
import logging
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch

import pyotp
import pytest
import redis
from django.conf import settings
from django.core import mail
from django.core.cache import cache
from django.db import IntegrityError, close_old_connections, connection, transaction
from django.utils import timezone
from rest_framework.test import APIClient

from apps.audit_logs.models import AuditAction, AuditLog, AuditOutcome
from apps.companies.models import (
    Company,
    CompanyStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.users.models import (
    ConsumedMFAChallenge,
    MFAChallengePurpose,
    MFAStatus,
    RecoveryCode,
    User,
    UserMFA,
)
from apps.users.services.mfa import MFA_LOCKOUT_DURATION, consume_mfa_challenge
from apps.users.services.mfa_crypto import (
    MFA_TOTP_INTERVAL_SECONDS,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_totp_secret,
)
from apps.users.services.preauth import (
    build_preauth_redis_key,
    get_preauth_redis_client,
    hash_preauth_token,
)
from apps.users.tasks import purge_expired_consumed_mfa_challenges


def _create_user(prefix: str, *, password: str = "ValidPassword!123") -> User:
    """Create an active verified user with a unique email."""
    user = User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password=password,
        is_email_verified=True,
    )
    return user


def _create_owner_in_active_company(user: User) -> Company:
    """Assign user as active Owner of an active company so mandatory MFA applies."""
    suffix = uuid.uuid4().hex[:8]
    company = Company.objects.create(
        name=f"SikaID MFA Co {suffix}",
        slug=f"mfa-co-{suffix}",
        status=CompanyStatus.ACTIVE,
    )
    owner_role = Role.objects.create(
        company=company,
        scope=RBACScope.TENANT,
        name="Owner",
        code="owner",
        is_system=True,
        is_protected=True,
    )
    Membership.objects.create(
        user=user,
        company=company,
        role=owner_role,
        status=MembershipStatus.ACTIVE,
    )
    return company


def _totp_code_for_offset(secret: str, *, step_offset: int = 0) -> str:
    """Generate a valid 6-digit TOTP code shifted by step_offset 30-second intervals."""
    now_ts = int(timezone.now().timestamp())
    target_ts = ((now_ts // MFA_TOTP_INTERVAL_SECONDS) + step_offset) * MFA_TOTP_INTERVAL_SECONDS
    return pyotp.TOTP(secret, interval=MFA_TOTP_INTERVAL_SECONDS).at(target_ts)


def _enable_totp_for_user(user: User) -> str:
    """Provision an enabled UserMFA with Fernet-encrypted secret and return plaintext secret."""
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )
    return secret


# ---------------------------------------------------------------------------
# 1. consume_mfa_challenge(): concurrency & targeted IntegrityError (§3.4.A)
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_consume_mfa_challenge_concurrent_double_insert_one_true_one_false() -> None:
    """Concurrent double consume returns one True, one False, and keeps transactions intact."""
    user = _create_user("concurrent-consume")
    challenge_hash = uuid.uuid4().hex + uuid.uuid4().hex
    now = timezone.now()
    expires_at = now + timedelta(minutes=5)
    barrier = threading.Barrier(2)

    def _worker() -> tuple[bool, int]:
        close_old_connections()
        try:
            with transaction.atomic():
                barrier.wait(timeout=10)
                consumed = consume_mfa_challenge(
                    challenge_hash=challenge_hash,
                    user=user,
                    purpose=MFAChallengePurpose.MFA_VERIFY,
                    consumed_at=now,
                    expires_at=expires_at,
                )
                # Verify the PostgreSQL transaction is NOT poisoned even when consumed is False.
                with connection.cursor() as cursor:
                    cursor.execute("SELECT 1")
                    probe = cursor.fetchone()[0]
                return consumed, probe
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda _: _worker(), range(2)))

    consumed_flags = sorted(item[0] for item in results)
    assert consumed_flags == [False, True]
    assert all(item[1] == 1 for item in results)
    assert ConsumedMFAChallenge.objects.filter(challenge_hash=challenge_hash).count() == 1


@pytest.mark.django_db(transaction=True)
def test_consume_mfa_challenge_integrity_errors_for_check_not_null_and_fk() -> None:
    """CHECK/NOT NULL raise IntegrityError even on duplicate hash; invalid FK raises on new hash."""
    user = _create_user("consume-integrity")
    existing_hash = uuid.uuid4().hex + uuid.uuid4().hex
    now = timezone.now()
    expires_at = now + timedelta(minutes=5)

    assert (
        consume_mfa_challenge(
            challenge_hash=existing_hash,
            user=user,
            purpose=MFAChallengePurpose.MFA_VERIFY,
            consumed_at=now,
            expires_at=expires_at,
        )
        is True
    )
    # Normal duplicate returns False cleanly.
    assert (
        consume_mfa_challenge(
            challenge_hash=existing_hash,
            user=user,
            purpose=MFAChallengePurpose.MFA_VERIFY,
            consumed_at=now,
            expires_at=expires_at,
        )
        is False
    )

    # Duplicate hash + CHECK violation (expires_at <= consumed_at) -> IntegrityError.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            consume_mfa_challenge(
                challenge_hash=existing_hash,
                user=user,
                purpose=MFAChallengePurpose.MFA_VERIFY,
                consumed_at=now,
                expires_at=now,
            )

    # Duplicate hash + CHECK violation (invalid purpose) -> IntegrityError.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            consume_mfa_challenge(
                challenge_hash=existing_hash,
                user=user,
                purpose="invalid_purpose",
                consumed_at=now,
                expires_at=expires_at,
            )

    # Duplicate hash + NOT NULL violation (purpose=None) -> IntegrityError.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            consume_mfa_challenge(
                challenge_hash=existing_hash,
                user=user,
                purpose=None,  # type: ignore[arg-type]
                consumed_at=now,
                expires_at=expires_at,
            )

    # New hash + invalid FK user_id -> IntegrityError.
    new_hash = uuid.uuid4().hex + uuid.uuid4().hex
    ghost_user = User(id=uuid.uuid4(), email="ghost@sikaid.tg")
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            consume_mfa_challenge(
                challenge_hash=new_hash,
                user=ghost_user,
                purpose=MFAChallengePurpose.MFA_VERIFY,
                consumed_at=now,
                expires_at=expires_at,
            )


# ---------------------------------------------------------------------------
# 2. Pre-auth logout concurrency, CSRF, fail-closed Redis & surface isolation
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_concurrent_preauth_logout_returns_two_204_one_row_and_one_audit_log() -> None:
    """Concurrent double pre-auth logout produces two 204s, one ConsumedMFAChallenge, one Audit."""
    cache.clear()
    user = _create_user("concurrent-preauth-logout")
    _enable_totp_for_user(user)

    login_client = APIClient()
    login_resp = login_client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "ValidPassword!123"},
        format="json",
    )
    assert login_resp.status_code == 200
    raw_token = login_resp.cookies[settings.PREAUTH_COOKIE_NAME].value
    challenge_hash = hash_preauth_token(raw_token)
    barrier = threading.Barrier(2)

    def _call_logout() -> int:
        close_old_connections()
        try:
            worker_client = APIClient()
            worker_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
            barrier.wait(timeout=10)
            resp = worker_client.post("/api/v1/auth/logout")
            return resp.status_code
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(lambda _: _call_logout(), range(2)))

    assert statuses == [204, 204]
    assert ConsumedMFAChallenge.objects.filter(challenge_hash=challenge_hash).count() == 1
    assert (
        AuditLog.objects.filter(
            action=AuditAction.AUTH_PREAUTH_LOGOUT,
            actor_user_id=user.id,
        ).count()
        == 1
    )
    assert get_preauth_redis_client().get(build_preauth_redis_key(challenge_hash)) is None


@pytest.mark.django_db
def test_preauth_csrf_enforcement_expired_fail_closed_503_and_surface_isolation() -> None:
    """Pre-auth enforces CSRF, returns 401 PREAUTH_EXPIRED, fails closed 503, and stays isolated."""
    cache.clear()
    owner = _create_user("preauth-isolation")
    _create_owner_in_active_company(owner)

    csrf_client = APIClient(enforce_csrf_checks=True)
    csrf_token = csrf_client.get("/api/v1/auth/csrf").json()["csrfToken"]
    login_resp = csrf_client.post(
        "/api/v1/auth/login",
        {"email": owner.email, "password": "ValidPassword!123"},
        format="json",
        HTTP_X_CSRFTOKEN=csrf_token,
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["next_step"] == "mfa_enrollment_required"
    raw_token = login_resp.cookies[settings.PREAUTH_COOKIE_NAME].value

    # Missing CSRF header on pre-auth mfa/enroll -> 403 Forbidden.
    no_csrf_resp = csrf_client.post("/api/v1/auth/mfa/enroll")
    assert no_csrf_resp.status_code == 403

    # Wrong purpose: mfa_enrollment cookie cannot access mfa/verify -> 401 PREAUTH_INVALID.
    wrong_purpose_client = APIClient()
    wrong_purpose_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    wrong_purpose_resp = wrong_purpose_client.post(
        "/api/v1/auth/mfa/verify",
        {"code": "123456"},
        format="json",
    )
    assert wrong_purpose_resp.status_code == 401
    assert wrong_purpose_resp.json()["code"] == "PREAUTH_INVALID"

    # Surface isolation: pre-auth cookie cannot access session-only mfa/disable.
    disable_client = APIClient()
    disable_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    disable_resp = disable_client.post(
        "/api/v1/auth/mfa/disable",
        {"current_password": "ValidPassword!123", "code": "123456"},
        format="json",
    )
    assert disable_resp.status_code in (401, 403)

    # Redis outage on read -> fail-closed 503 SERVICE_UNAVAILABLE.
    outage_client = APIClient()
    outage_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    with patch("redis.Redis.get", side_effect=redis.ConnectionError("redis down")):
        outage_resp = outage_client.post("/api/v1/auth/mfa/enroll")
    assert outage_resp.status_code == 503
    assert outage_resp.json()["code"] == "SERVICE_UNAVAILABLE"

    # Expired / missing Redis key -> 401 PREAUTH_EXPIRED and cookie cleared.
    get_preauth_redis_client().delete(build_preauth_redis_key(hash_preauth_token(raw_token)))
    expired_client = APIClient()
    expired_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    expired_resp = expired_client.post("/api/v1/auth/mfa/enroll")
    assert expired_resp.status_code == 401
    assert expired_resp.json()["code"] == "PREAUTH_EXPIRED"
    assert expired_resp.cookies[settings.PREAUTH_COOKIE_NAME].value == ""


# ---------------------------------------------------------------------------
# 3. Complete mandatory enrollment flow, replay rejection even on Redis error
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_mandatory_mfa_enrollment_confirm_verify_recovery_and_zero_secret_leaks(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Full enrollment -> confirm -> verify (TOTP & recovery) with zero secrets in logs/Audit."""
    cache.clear()
    owner = _create_user("full-enroll-owner")
    _create_owner_in_active_company(owner)

    with caplog.at_level(logging.DEBUG):
        client = APIClient()
        login_resp = client.post(
            "/api/v1/auth/login",
            {"email": owner.email, "password": "ValidPassword!123"},
            format="json",
        )
        assert login_resp.status_code == 200
        assert login_resp.json()["next_step"] == "mfa_enrollment_required"
        assert settings.SESSION_COOKIE_NAME not in login_resp.cookies
        preauth_token = login_resp.cookies[settings.PREAUTH_COOKIE_NAME].value

        # Step 1: mfa/enroll creates Fernet-encrypted pending secret and does NOT consume challenge.
        enroll_resp = client.post("/api/v1/auth/mfa/enroll")
        assert enroll_resp.status_code == 200
        assert enroll_resp["Cache-Control"] == "no-store"
        totp_secret = enroll_resp.json()["secret"]
        provisioning_uri = enroll_resp.json()["provisioning_uri"]
        assert provisioning_uri.startswith("otpauth://totp/")
        assert ConsumedMFAChallenge.objects.count() == 0

        user_mfa = UserMFA.objects.get(user=owner)
        assert user_mfa.status == MFAStatus.PENDING
        assert totp_secret not in user_mfa.secret_encrypted
        assert decrypt_totp_secret(user_mfa.secret_encrypted) == totp_secret

        # Step 2: mfa/confirm with valid TOTP activates MFA, consumes challenge, opens session.
        # Use step_offset=-1 so we still have step_offset=0 and +1 for subsequent TOTP verify.
        confirm_code = _totp_code_for_offset(totp_secret, step_offset=-1)
        confirm_resp = client.post(
            "/api/v1/auth/mfa/confirm",
            {"code": confirm_code},
            format="json",
        )
        assert confirm_resp.status_code == 200
        assert confirm_resp["Cache-Control"] == "no-store"
        assert confirm_resp.json()["next_step"] == "authenticated"
        recovery_codes = confirm_resp.json()["recovery_codes"]
        assert len(recovery_codes) == 10
        assert len(set(recovery_codes)) == 10
        assert settings.SESSION_COOKIE_NAME in confirm_resp.cookies
        assert confirm_resp.cookies[settings.PREAUTH_COOKIE_NAME].value == ""
        assert isinstance(client.session["mfa_verified_at"], int)

        user_mfa.refresh_from_db()
        assert user_mfa.status == MFAStatus.ENABLED
        assert user_mfa.confirmed_at is not None
        assert user_mfa.last_used_timestep is not None
        assert RecoveryCode.objects.filter(user=owner, used_at__isnull=True).count() == 10
        for rc_obj in RecoveryCode.objects.filter(user=owner):
            assert all(raw not in rc_obj.code_hash for raw in recovery_codes)

        # Re-enrolling once enabled is rejected with 409 MFA_ALREADY_ENABLED.
        re_enroll_resp = client.post("/api/v1/auth/mfa/enroll")
        assert re_enroll_resp.status_code == 409
        assert re_enroll_resp.json()["code"] == "MFA_ALREADY_ENABLED"

        # Step 3: Fresh login triggers mfa_verify; replay of same TOTP timestep is rejected.
        verify_client = APIClient()
        v_login = verify_client.post(
            "/api/v1/auth/login",
            {"email": owner.email, "password": "ValidPassword!123"},
            format="json",
        )
        assert v_login.status_code == 200
        assert v_login.json()["next_step"] == "mfa_verification_required"

        replay_totp_resp = verify_client.post(
            "/api/v1/auth/mfa/verify",
            {"code": confirm_code},
            format="json",
        )
        assert replay_totp_resp.status_code == 401
        assert replay_totp_resp.json()["code"] == "INVALID_MFA_CODE"

        # Next strictly greater timestep succeeds and opens session with mfa_verified_at.
        next_totp_code = _totp_code_for_offset(totp_secret, step_offset=0)
        verify_ok = verify_client.post(
            "/api/v1/auth/mfa/verify",
            {"code": next_totp_code},
            format="json",
        )
        assert verify_ok.status_code == 200
        assert verify_ok.json()["next_step"] == "authenticated"
        assert isinstance(verify_client.session["mfa_verified_at"], int)

        # Step 4: Recovery code login works once and rejects reuse.
        rec_client = APIClient()
        rec_login = rec_client.post(
            "/api/v1/auth/login",
            {"email": owner.email, "password": "ValidPassword!123"},
            format="json",
        )
        assert rec_login.status_code == 200
        used_recovery = recovery_codes[0]
        rec_ok = rec_client.post(
            "/api/v1/auth/mfa/verify",
            {"recovery_code": used_recovery},
            format="json",
        )
        assert rec_ok.status_code == 200
        assert RecoveryCode.objects.filter(user=owner, used_at__isnull=False).count() == 1

        rec_replay_client = APIClient()
        rec_replay_client.post(
            "/api/v1/auth/login",
            {"email": owner.email, "password": "ValidPassword!123"},
            format="json",
        )
        rec_replay = rec_replay_client.post(
            "/api/v1/auth/mfa/verify",
            {"recovery_code": used_recovery},
            format="json",
        )
        assert rec_replay.status_code == 401
        assert rec_replay.json()["code"] == "INVALID_MFA_CODE"

    # Verify zero TOTP secret, URI, recovery codes, or raw pre-auth tokens in logs or AuditLog.
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "outcome", "metadata")))
    sensitive_values = [totp_secret, provisioning_uri, preauth_token, *recovery_codes]
    for secret_value in sensitive_values:
        assert secret_value not in caplog.text
        assert secret_value not in audit_blob


@pytest.mark.django_db
def test_replay_rejected_deterministically_even_when_redis_delete_fails() -> None:
    """Even if redis.delete() raises RedisError, PostgreSQL ConsumedMFAChallenge blocks replay."""
    cache.clear()
    user = _create_user("redis-delete-fail")
    secret = _enable_totp_for_user(user)

    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "ValidPassword!123"},
        format="json",
    )
    raw_token = login_resp.cookies[settings.PREAUTH_COOKIE_NAME].value
    redis_key = build_preauth_redis_key(hash_preauth_token(raw_token))

    code = _totp_code_for_offset(secret, step_offset=0)
    with patch("redis.Redis.delete", side_effect=redis.RedisError("delete timeout")):
        first_resp = client.post(
            "/api/v1/auth/mfa/verify",
            {"code": code},
            format="json",
        )
    assert first_resp.status_code == 200
    # Key still exists in Redis because redis.delete() failed.
    assert get_preauth_redis_client().get(redis_key) is not None

    # Replaying the exact cookie with a fresh client MUST fail with 401 PREAUTH_ALREADY_USED.
    replay_client = APIClient()
    replay_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    next_code = _totp_code_for_offset(secret, step_offset=1)
    replay_resp = replay_client.post(
        "/api/v1/auth/mfa/verify",
        {"code": next_code},
        format="json",
    )
    assert replay_resp.status_code == 401
    assert replay_resp.json()["code"] == "PREAUTH_ALREADY_USED"


# ---------------------------------------------------------------------------
# 4. Lockout policy (§3.4.B): 5 failures -> 429, no extension, reset on expiry
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_mfa_lockout_policy_five_failures_no_extension_and_reset_after_expiry() -> None:
    """PG lockout: 4x 401 (no consume), 5th -> 429 + consume, no extend, reset post-expiry."""
    cache.clear()
    user = _create_user("lockout-user")
    secret = _enable_totp_for_user(user)

    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "ValidPassword!123"},
        format="json",
    )
    raw_token = login_resp.cookies[settings.PREAUTH_COOKIE_NAME].value
    challenge_hash = hash_preauth_token(raw_token)

    # Attempts 1..4 -> 401 INVALID_MFA_CODE, challenge NOT consumed in PostgreSQL.
    for attempt in range(1, 5):
        resp = client.post("/api/v1/auth/mfa/verify", {"code": "000000"}, format="json")
        assert resp.status_code == 401
        assert resp.json()["code"] == "INVALID_MFA_CODE"
        user_mfa = UserMFA.objects.get(user=user)
        assert user_mfa.failed_attempts == attempt
        assert user_mfa.locked_until is None
        assert not ConsumedMFAChallenge.objects.filter(challenge_hash=challenge_hash).exists()

    # Even if attacker gets a fresh Redis challenge (attempts=0 in Redis), PG counter is 4.
    fresh_client = APIClient()
    fresh_login = fresh_client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "ValidPassword!123"},
        format="json",
    )
    fresh_token = fresh_login.cookies[settings.PREAUTH_COOKIE_NAME].value
    fresh_hash = hash_preauth_token(fresh_token)

    # 5th failure -> 429 MFA_LOCKED + locked_until (+15 min) + challenge burned + AuditLog.
    fifth_resp = fresh_client.post("/api/v1/auth/mfa/verify", {"code": "000000"}, format="json")
    assert fifth_resp.status_code == 429
    assert fifth_resp.json()["code"] == "MFA_LOCKED"
    assert fifth_resp.json()["retry_after"] > 0
    assert fifth_resp.cookies[settings.PREAUTH_COOKIE_NAME].value == ""

    user_mfa = UserMFA.objects.get(user=user)
    assert user_mfa.failed_attempts == 5
    assert user_mfa.locked_until is not None
    original_locked_until = user_mfa.locked_until
    assert original_locked_until >= timezone.now() + MFA_LOCKOUT_DURATION - timedelta(seconds=10)
    assert ConsumedMFAChallenge.objects.filter(challenge_hash=fresh_hash).exists()
    assert AuditLog.objects.filter(
        action=AuditAction.MFA_LOCKED,
        actor_user_id=user.id,
        outcome=AuditOutcome.DENIED,
    ).exists()

    # Attempt during active lockout -> 429 WITHOUT modifying failed_attempts or locked_until.
    locked_client = APIClient()
    locked_client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "ValidPassword!123"},
        format="json",
    )
    during_lockout = locked_client.post(
        "/api/v1/auth/mfa/verify",
        {"code": _totp_code_for_offset(secret, step_offset=0)},
        format="json",
    )
    assert during_lockout.status_code == 429
    assert during_lockout.json()["code"] == "MFA_LOCKED"
    user_mfa.refresh_from_db()
    assert user_mfa.failed_attempts == 5
    assert user_mfa.locked_until == original_locked_until

    # After lockout expires -> reset to 0 BEFORE evaluating attempt (1 bad code => 401, count=1).
    user_mfa.locked_until = timezone.now() - timedelta(seconds=1)
    user_mfa.save(update_fields=["locked_until"])

    post_expiry_bad = locked_client.post(
        "/api/v1/auth/mfa/verify",
        {"code": "000000"},
        format="json",
    )
    assert post_expiry_bad.status_code == 401
    assert post_expiry_bad.json()["code"] == "INVALID_MFA_CODE"
    user_mfa.refresh_from_db()
    assert user_mfa.failed_attempts == 1
    assert user_mfa.locked_until is None

    # Valid code now succeeds and resets failed_attempts to 0.
    post_expiry_ok = locked_client.post(
        "/api/v1/auth/mfa/verify",
        {"code": _totp_code_for_offset(secret, step_offset=0)},
        format="json",
    )
    assert post_expiry_ok.status_code == 200
    user_mfa.refresh_from_db()
    assert user_mfa.failed_attempts == 0
    assert user_mfa.locked_until is None


# ---------------------------------------------------------------------------
# 5. Voluntary activation (session_nonce rotation) & mfa/disable (§3.4.C, §3.6)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_voluntary_mfa_confirm_rotates_session_nonce_and_invalidates_other_devices() -> None:
    """Voluntary session mfa/confirm rotates session_nonce, keeping current device only."""
    cache.clear()
    user = _create_user("voluntary-user")
    original_nonce = user.session_nonce

    device_a = APIClient()
    device_b = APIClient()
    assert (
        device_a.post(
            "/api/v1/auth/login",
            {"email": user.email, "password": "ValidPassword!123"},
            format="json",
        ).status_code
        == 200
    )
    assert (
        device_b.post(
            "/api/v1/auth/login",
            {"email": user.email, "password": "ValidPassword!123"},
            format="json",
        ).status_code
        == 200
    )
    old_session_key_a = device_a.session.session_key

    enroll_resp = device_a.post("/api/v1/auth/mfa/enroll")
    assert enroll_resp.status_code == 200
    secret = enroll_resp.json()["secret"]

    confirm_resp = device_a.post(
        "/api/v1/auth/mfa/confirm",
        {"code": _totp_code_for_offset(secret, step_offset=-1)},
        format="json",
    )
    assert confirm_resp.status_code == 200
    assert len(confirm_resp.json()["recovery_codes"]) == 10

    user.refresh_from_db()
    assert user.session_nonce != original_nonce
    assert device_a.session.session_key != old_session_key_a
    assert isinstance(device_a.session["mfa_verified_at"], int)

    # Device B's session is now invalid (session_nonce rotated -> AnonymousUser -> 401/403).
    device_b_attempt = device_b.post("/api/v1/auth/mfa/enroll")
    assert device_b_attempt.status_code in (401, 403)

    # Device A remains authenticated (hits 409 MFA_ALREADY_ENABLED instead of 401/403).
    device_a_still_valid = device_a.post("/api/v1/auth/mfa/enroll")
    assert device_a_still_valid.status_code == 409


@pytest.mark.django_db
def test_mfa_disable_forbidden_when_mandatory_and_succeeds_for_voluntary_user(
    django_capture_on_commit_callbacks,
) -> None:
    """mfa/disable returns 403 when mandatory; disables, rotates nonce, logs out & emails else."""
    cache.clear()
    mail.outbox.clear()

    # Mandatory user -> 403 MFA_MANDATORY_CANNOT_DISABLE.
    owner = _create_user("mandatory-disable")
    _create_owner_in_active_company(owner)
    owner_secret = _enable_totp_for_user(owner)

    owner_client = APIClient()
    owner_client.post(
        "/api/v1/auth/login",
        {"email": owner.email, "password": "ValidPassword!123"},
        format="json",
    )
    assert (
        owner_client.post(
            "/api/v1/auth/mfa/verify",
            {"code": _totp_code_for_offset(owner_secret, step_offset=-1)},
            format="json",
        ).status_code
        == 200
    )

    forbidden = owner_client.post(
        "/api/v1/auth/mfa/disable",
        {
            "current_password": "ValidPassword!123",
            "code": _totp_code_for_offset(owner_secret, step_offset=0),
        },
        format="json",
    )
    assert forbidden.status_code == 403
    assert forbidden.json()["code"] == "MFA_MANDATORY_CANNOT_DISABLE"
    assert UserMFA.objects.get(user=owner).status == MFAStatus.ENABLED

    # Voluntary user -> requires valid password + TOTP/recovery code, disables MFA & sends alert.
    voluntary = _create_user("voluntary-disable")
    vol_client = APIClient()
    vol_client.post(
        "/api/v1/auth/login",
        {"email": voluntary.email, "password": "ValidPassword!123"},
        format="json",
    )
    vol_secret = vol_client.post("/api/v1/auth/mfa/enroll").json()["secret"]
    confirm = vol_client.post(
        "/api/v1/auth/mfa/confirm",
        {"code": _totp_code_for_offset(vol_secret, step_offset=-1)},
        format="json",
    )
    assert confirm.status_code == 200
    voluntary.refresh_from_db()
    nonce_before_disable = voluntary.session_nonce

    # Wrong password -> 401 INVALID_CREDENTIALS.
    bad_pw = vol_client.post(
        "/api/v1/auth/mfa/disable",
        {
            "current_password": "WrongPassword!999",
            "code": _totp_code_for_offset(vol_secret, step_offset=0),
        },
        format="json",
    )
    assert bad_pw.status_code == 401
    assert bad_pw.json()["code"] == "INVALID_CREDENTIALS"

    # Valid password + valid TOTP -> 204, disabled, secret wiped, codes invalidated, nonce rotated.
    with django_capture_on_commit_callbacks(execute=True) as callbacks:
        ok_disable = vol_client.post(
            "/api/v1/auth/mfa/disable",
            {
                "current_password": "ValidPassword!123",
                "code": _totp_code_for_offset(vol_secret, step_offset=0),
            },
            format="json",
        )
    assert ok_disable.status_code == 204
    assert len(callbacks) == 1
    voluntary.refresh_from_db()
    assert voluntary.session_nonce != nonce_before_disable

    vol_mfa = UserMFA.objects.get(user=voluntary)
    assert vol_mfa.status == MFAStatus.DISABLED
    assert vol_mfa.secret_encrypted == ""
    assert RecoveryCode.objects.filter(user=voluntary, used_at__isnull=True).count() == 0
    assert AuditLog.objects.filter(
        action=AuditAction.MFA_DISABLED,
        actor_user_id=voluntary.id,
        outcome=AuditOutcome.SUCCESS,
    ).exists()
    assert len(mail.outbox) == 1
    assert voluntary.email in mail.outbox[0].to


# ---------------------------------------------------------------------------
# 6. Celery Beat purge task (1-hour safety margin)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_purge_expired_consumed_mfa_challenges_respects_one_hour_safety_margin() -> None:
    """Purge deletes only rows expired more than 1 hour ago, preserving recent/future rows."""
    user = _create_user("purge-task")
    now = timezone.now()

    old_row = ConsumedMFAChallenge.objects.create(
        challenge_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        user=user,
        purpose=MFAChallengePurpose.MFA_VERIFY,
        consumed_at=now - timedelta(hours=3),
        expires_at=now - timedelta(hours=2),
    )
    within_margin_row = ConsumedMFAChallenge.objects.create(
        challenge_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        user=user,
        purpose=MFAChallengePurpose.MFA_VERIFY,
        consumed_at=now - timedelta(minutes=40),
        expires_at=now - timedelta(minutes=30),
    )
    future_row = ConsumedMFAChallenge.objects.create(
        challenge_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        user=user,
        purpose=MFAChallengePurpose.MFA_ENROLLMENT,
        consumed_at=now - timedelta(minutes=1),
        expires_at=now + timedelta(minutes=9),
    )

    deleted = purge_expired_consumed_mfa_challenges(batch_size=10)
    assert deleted == 1
    assert not ConsumedMFAChallenge.objects.filter(pk=old_row.pk).exists()
    assert ConsumedMFAChallenge.objects.filter(pk=within_margin_row.pk).exists()
    assert ConsumedMFAChallenge.objects.filter(pk=future_row.pk).exists()
