"""Tests PostgreSQL 16 + Redis (Étape 6B) : MFA, challenges pré-auth, lockout, anti-rejeu."""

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
    """Crée un utilisateur actif et vérifié avec un email unique."""
    user = User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password=password,
        is_email_verified=True,
    )
    return user


def _create_owner_in_active_company(user: User) -> Company:
    """Assigne l'utilisateur comme Owner actif d'une entreprise active (MFA obligatoire)."""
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
    """Génère un code TOTP valide à 6 chiffres décalé de step_offset pas de 30 secondes."""
    now_ts = int(timezone.now().timestamp())
    target_ts = ((now_ts // MFA_TOTP_INTERVAL_SECONDS) + step_offset) * MFA_TOTP_INTERVAL_SECONDS
    return pyotp.TOTP(secret, interval=MFA_TOTP_INTERVAL_SECONDS).at(target_ts)


def _enable_totp_for_user(user: User) -> str:
    """Provisionne un UserMFA actif chiffré Fernet et retourne le secret en clair."""
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )
    return secret


# ---------------------------------------------------------------------------
# 1. consume_mfa_challenge() : concurrence et IntegrityError ciblé (§3.4.A)
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_consume_mfa_challenge_concurrent_double_insert_one_true_one_false() -> None:
    """Une double consommation concurrente renvoie True/False sans corrompre la transaction."""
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
                # Vérifie que la transaction PG n'est PAS avortée même si consumed vaut False.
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
    """CHECK/NOT NULL lèvent IntegrityError même sur doublon ; FK invalide lève sur nouveau hash."""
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
    # Un doublon normal retourne False proprement.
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

    # Doublon de hash + violation CHECK (expires_at <= consumed_at) -> IntegrityError.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            consume_mfa_challenge(
                challenge_hash=existing_hash,
                user=user,
                purpose=MFAChallengePurpose.MFA_VERIFY,
                consumed_at=now,
                expires_at=now,
            )

    # Doublon de hash + violation CHECK (purpose invalide) -> IntegrityError.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            consume_mfa_challenge(
                challenge_hash=existing_hash,
                user=user,
                purpose="invalid_purpose",
                consumed_at=now,
                expires_at=expires_at,
            )

    # Doublon de hash + violation NOT NULL (purpose=None) -> IntegrityError.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            consume_mfa_challenge(
                challenge_hash=existing_hash,
                user=user,
                purpose=None,  # type: ignore[arg-type]
                consumed_at=now,
                expires_at=expires_at,
            )

    # Nouveau hash + FK user_id invalide -> IntegrityError.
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
# 2. Concurrence de logout pré-auth, CSRF, Redis fail-closed et isolation de surface
# ---------------------------------------------------------------------------


@pytest.mark.django_db(transaction=True)
def test_concurrent_preauth_logout_returns_two_204_one_row_and_one_audit_log() -> None:
    """Un double logout pré-auth concurrent renvoie deux 204, 1 challenge consommé et 1 audit."""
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
    """Le pré-auth impose CSRF, renvoie 401 PREAUTH_EXPIRED, échoue en 503 et reste isolé."""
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

    # En-tête CSRF manquant sur mfa/enroll pré-auth -> 403 Forbidden.
    no_csrf_resp = csrf_client.post("/api/v1/auth/mfa/enroll")
    assert no_csrf_resp.status_code == 403

    # Mauvais purpose : un cookie mfa_enrollment ne peut appeler mfa/verify -> 401.
    wrong_purpose_client = APIClient()
    wrong_purpose_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    wrong_purpose_resp = wrong_purpose_client.post(
        "/api/v1/auth/mfa/verify",
        {"code": "123456"},
        format="json",
    )
    assert wrong_purpose_resp.status_code == 401
    assert wrong_purpose_resp.json()["code"] == "PREAUTH_INVALID"

    # Isolation de surface : un cookie pré-auth ne peut appeler mfa/disable (session).
    disable_client = APIClient()
    disable_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    disable_resp = disable_client.post(
        "/api/v1/auth/mfa/disable",
        {"current_password": "ValidPassword!123", "code": "123456"},
        format="json",
    )
    assert disable_resp.status_code in (401, 403)

    # Panne Redis en lecture -> fail-closed 503 SERVICE_UNAVAILABLE.
    outage_client = APIClient()
    outage_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    with patch("redis.Redis.get", side_effect=redis.ConnectionError("redis down")):
        outage_resp = outage_client.post("/api/v1/auth/mfa/enroll")
    assert outage_resp.status_code == 503
    assert outage_resp.json()["code"] == "SERVICE_UNAVAILABLE"

    # Clé Redis expirée ou absente -> 401 PREAUTH_EXPIRED et suppression du cookie.
    get_preauth_redis_client().delete(build_preauth_redis_key(hash_preauth_token(raw_token)))
    expired_client = APIClient()
    expired_client.cookies[settings.PREAUTH_COOKIE_NAME] = raw_token
    expired_resp = expired_client.post("/api/v1/auth/mfa/enroll")
    assert expired_resp.status_code == 401
    assert expired_resp.json()["code"] == "PREAUTH_EXPIRED"
    assert expired_resp.cookies[settings.PREAUTH_COOKIE_NAME].value == ""


# ---------------------------------------------------------------------------
# 3. Parcours complet d'enrôlement obligatoire et rejet de rejeu même si Redis échoue
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_mandatory_mfa_enrollment_confirm_verify_recovery_and_zero_secret_leaks(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Enrôlement -> confirm -> verify (TOTP et secours) sans aucun secret dans logs/Audit."""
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

        # Étape 1 : mfa/enroll crée un secret pending chiffré Fernet sans consommer le challenge.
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

        # Étape 2 : mfa/confirm avec TOTP valide active la MFA, consomme le challenge et connecte.
        # Utilise step_offset=-1 pour garder step_offset=0 et +1 pour les vérifications suivantes.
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

        # Un ré-enrôlement une fois la MFA active est rejeté avec 409 MFA_ALREADY_ENABLED.
        re_enroll_resp = client.post("/api/v1/auth/mfa/enroll")
        assert re_enroll_resp.status_code == 409
        assert re_enroll_resp.json()["code"] == "MFA_ALREADY_ENABLED"

        # Étape 3 : nouvelle connexion -> mfa_verify ; rejeu du même pas TOTP rejeté.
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

        # Le pas strictement supérieur réussit et ouvre la session avec mfa_verified_at.
        next_totp_code = _totp_code_for_offset(totp_secret, step_offset=0)
        verify_ok = verify_client.post(
            "/api/v1/auth/mfa/verify",
            {"code": next_totp_code},
            format="json",
        )
        assert verify_ok.status_code == 200
        assert verify_ok.json()["next_step"] == "authenticated"
        assert isinstance(verify_client.session["mfa_verified_at"], int)

        # Étape 4 : la connexion par code de secours fonctionne une fois puis rejette le rejeu.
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

    # Vérifie l'absence totale de secret TOTP, URI, codes de secours ou jeton pré-auth.
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "outcome", "metadata")))
    sensitive_values = [totp_secret, provisioning_uri, preauth_token, *recovery_codes]
    for secret_value in sensitive_values:
        assert secret_value not in caplog.text
        assert secret_value not in audit_blob


@pytest.mark.django_db
def test_replay_rejected_deterministically_even_when_redis_delete_fails() -> None:
    """Même si redis.delete() lève RedisError, ConsumedMFAChallenge en PG bloque le rejeu."""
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
    # La clé existe toujours dans Redis car redis.delete() a échoué.
    assert get_preauth_redis_client().get(redis_key) is not None

    # Rejouer le même cookie sur un client neuf DOIT échouer en 401 PREAUTH_ALREADY_USED.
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
# 4. Politique de verrouillage (§3.4.B) : 5 échecs -> 429, pas d'extension, reset après
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_mfa_lockout_policy_five_failures_no_extension_and_reset_after_expiry() -> None:
    """Verrouillage PG : 4x 401 sans conso, 5e -> 429 + conso, pas d'extension, reset."""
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

    # Tentatives 1..4 -> 401 INVALID_MFA_CODE, challenge NON consommé dans PostgreSQL.
    for attempt in range(1, 5):
        resp = client.post("/api/v1/auth/mfa/verify", {"code": "000000"}, format="json")
        assert resp.status_code == 401
        assert resp.json()["code"] == "INVALID_MFA_CODE"
        user_mfa = UserMFA.objects.get(user=user)
        assert user_mfa.failed_attempts == attempt
        assert user_mfa.locked_until is None
        assert not ConsumedMFAChallenge.objects.filter(challenge_hash=challenge_hash).exists()

    # Même si l'attaquant obtient un nouveau challenge Redis, le compteur PG vaut déjà 4.
    fresh_client = APIClient()
    fresh_login = fresh_client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "ValidPassword!123"},
        format="json",
    )
    fresh_token = fresh_login.cookies[settings.PREAUTH_COOKIE_NAME].value
    fresh_hash = hash_preauth_token(fresh_token)

    # 5e échec -> 429 MFA_LOCKED + locked_until (+15 min) + challenge brûlé + AuditLog.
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

    # Tentative durant le verrouillage -> 429 SANS modifier failed_attempts ni locked_until.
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

    # Après expiration du lockout -> reset à 0 AVANT évaluation (1 mauvais code => 401, nb=1).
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

    # Un code valide réussit désormais et réinitialise failed_attempts à 0.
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
# 5. Activation volontaire (rotation session_nonce) et mfa/disable (§3.4.C, §3.6)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_voluntary_mfa_confirm_rotates_session_nonce_and_invalidates_other_devices() -> None:
    """Un mfa/confirm volontaire tourne session_nonce en ne gardant que l'appareil courant."""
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

    # La session de l'appareil B est invalide (session_nonce tourné -> AnonymousUser).
    device_b_attempt = device_b.post("/api/v1/auth/mfa/enroll")
    assert device_b_attempt.status_code in (401, 403)

    # L'appareil A reste authentifié (reçoit 409 MFA_ALREADY_ENABLED au lieu de 401/403).
    device_a_still_valid = device_a.post("/api/v1/auth/mfa/enroll")
    assert device_a_still_valid.status_code == 409


@pytest.mark.django_db
def test_mfa_disable_forbidden_when_mandatory_and_succeeds_for_voluntary_user(
    django_capture_on_commit_callbacks,
) -> None:
    """mfa/disable renvoie 403 si obligatoire ; sinon désactive, tourne le nonce et notifie."""
    cache.clear()
    mail.outbox.clear()

    # Utilisateur à MFA obligatoire -> 403 MFA_MANDATORY_CANNOT_DISABLE.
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

    # Utilisateur volontaire -> mot de passe + TOTP/secours valides, désactive MFA et alerte.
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

    # Mauvais mot de passe -> 401 INVALID_CREDENTIALS.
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

    # Mot de passe + TOTP valides -> 204, désactivé, secret effacé, codes invalidés, nonce.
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
# 6. Tâche Celery Beat de purge (marge de sécurité d'1 heure)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_purge_expired_consumed_mfa_challenges_respects_one_hour_safety_margin() -> None:
    """La purge ne supprime que les lignes expirées depuis plus d'1 heure."""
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
