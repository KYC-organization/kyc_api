"""Tests PostgreSQL 16 + Redis (Étape 7A) : inscription, email, reset mot de passe, onboarding."""

import json
import logging
import re
import uuid
from datetime import timedelta
from unittest.mock import patch

import pyotp
import pytest
import redis
from django.conf import settings
from django.core import mail
from django.core.cache import cache
from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    CompanyStatus,
    Membership,
    MembershipStatus,
    PlatformPermission,
    RBACScope,
    Role,
    RolePermission,
)
from apps.companies.services.tenant_roles import (
    ANALYST_PERMISSION_CODES,
    VIEWER_PERMISSION_CODES,
)
from apps.users.models import (
    EmailVerificationToken,
    MFAChallengePurpose,
    MFAStatus,
    PasswordResetToken,
    User,
    UserMFA,
)
from apps.users.services.mfa_crypto import (
    MFA_TOTP_INTERVAL_SECONDS,
    encrypt_totp_secret,
    generate_totp_secret,
)
from apps.users.services.preauth import (
    build_preauth_redis_key,
    get_preauth_redis_client,
    hash_preauth_token,
)

ONBOARDING_PAYLOAD = {
    "company_name": "Sika Finance Togo",
    "country_code": "TG",
    "legal_name": "Sika Finance Togo SA",
    "registration_number": "TG-LOM-2026-B-0042",
    "tax_id": "NIF-1000424242",
    "registered_address": "Boulevard du 13 Janvier, Lomé",
    "business_sector": "Fintech",
    "contact_email": "compliance@sikafinance.tg",
    "contact_phone": "+22890001122",
}


def _extract_token_from_email(body: str) -> str:
    """Extrait la ligne contenant le jeton URL-safe d'un email de vérification ou reset."""
    match = re.search(r"\n\n([A-Za-z0-9_-]{32,})\n", body)
    assert match is not None, f"Token not found in email body: {body!r}"
    return match.group(1)


def _totp_code(secret: str, *, step_offset: int = 0) -> str:
    """Génère un code TOTP valide à 6 chiffres au décalage de 30 secondes demandé."""
    now_ts = int(timezone.now().timestamp())
    ts = ((now_ts // MFA_TOTP_INTERVAL_SECONDS) + step_offset) * MFA_TOTP_INTERVAL_SECONDS
    return pyotp.TOTP(secret, interval=MFA_TOTP_INTERVAL_SECONDS).at(ts)


def _create_verified_user(prefix: str, *, password: str = "StrongPass!2026") -> User:
    """Crée en base un utilisateur actif dont l'email est vérifié."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password=password,
        is_email_verified=True,
    )


# ---------------------------------------------------------------------------
# 1. Inscription, hachage Argon2id, vérification email et anti-énumération
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_register_argon2id_verify_email_anti_enumeration_and_zero_secret_leaks(
    django_capture_on_commit_callbacks,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """L'inscription valide le mot de passe, hache en Argon2id, vérifie et anti-énumère."""
    cache.clear()
    mail.outbox.clear()
    client = APIClient()
    # Valeurs fixes sans ressemblance entre l'email/nom et le mot de passe pour rester
    # déterministe face à UserAttributeSimilarityValidator (un hex aléatoire dépassait 0.7).
    email = "founder-register-01@sikaid.tg"
    strong_password = "V3ry!C0mpl3x#9847_Pass"

    # Un mot de passe faible est rejeté avec 400 INVALID_PASSWORD.
    weak_resp = client.post(
        "/api/v1/auth/register",
        {"email": email, "password": "123"},
        format="json",
    )
    assert weak_resp.status_code == 400
    assert weak_resp.json()["code"] == "INVALID_PASSWORD"
    assert not User.objects.filter(email=email).exists()

    # Une inscription valide en Argon2id crée un compte non vérifié et un jeton SHA-256 24h.
    with (
        caplog.at_level(logging.DEBUG),
        override_settings(
            PASSWORD_HASHERS=["django.contrib.auth.hashers.Argon2PasswordHasher"]
        ),
        django_capture_on_commit_callbacks(execute=True) as callbacks,
    ):
        reg_resp = client.post(
            "/api/v1/auth/register",
            {
                "email": f"  {email.upper()}  ",
                "password": strong_password,
                "first_name": "Kofi",
                "last_name": "Mensah",
            },
            format="json",
        )
    assert reg_resp.status_code == 202
    assert reg_resp["Cache-Control"] == "no-store"
    assert len(callbacks) == 1
    assert len(mail.outbox) == 1

    user = User.objects.get(email=email)
    assert user.is_email_verified is False
    assert user.password.startswith("argon2$argon2id$")

    raw_token = _extract_token_from_email(mail.outbox[0].body)
    token_row = EmailVerificationToken.objects.get(user=user)
    assert token_row.token_hash != raw_token
    assert len(token_row.token_hash) == 64
    assert token_row.expires_at >= timezone.now() + timedelta(hours=23, minutes=55)

    # Anti-énumération : réinscrire le même email renvoie le même 202 sans envoyer d'email.
    mail.outbox.clear()
    with django_capture_on_commit_callbacks(execute=True) as dup_callbacks:
        dup_resp = client.post(
            "/api/v1/auth/register",
            {"email": email, "password": "AnotherStrongPassword!2026"},
            format="json",
        )
    assert dup_resp.status_code == 202
    assert dup_resp.json() == reg_resp.json()
    assert len(dup_callbacks) == 0
    assert len(mail.outbox) == 0
    user.refresh_from_db()
    with override_settings(
        PASSWORD_HASHERS=["django.contrib.auth.hashers.Argon2PasswordHasher"]
    ):
        assert user.check_password(strong_password)

    # La vérification d'email réussit une fois puis rejette tout rejeu en 400.
    verify_resp = client.post(
        "/api/v1/auth/verify-email",
        {"token": raw_token},
        format="json",
    )
    assert verify_resp.status_code == 200
    user.refresh_from_db()
    assert user.is_email_verified is True

    replay_resp = client.post(
        "/api/v1/auth/verify-email",
        {"token": raw_token},
        format="json",
    )
    assert replay_resp.status_code == 400
    assert replay_resp.json()["code"] == "INVALID_OR_EXPIRED_TOKEN"

    # Un jeton de vérification expiré est rejeté en 400.
    expired_user = User.objects.create_user(
        email="expired-register-01@sikaid.tg",
        password=strong_password,
        is_email_verified=False,
    )
    expired_raw = "expired-verification-token-" + uuid.uuid4().hex
    from apps.users.services.account import hash_account_token

    EmailVerificationToken.objects.create(
        user=expired_user,
        token_hash=hash_account_token(expired_raw),
        expires_at=timezone.now() - timedelta(minutes=1),
    )
    expired_resp = client.post(
        "/api/v1/auth/verify-email",
        {"token": expired_raw},
        format="json",
    )
    assert expired_resp.status_code == 400
    assert expired_resp.json()["code"] == "INVALID_OR_EXPIRED_TOKEN"

    # Aucun mot de passe, jeton brut ni email brut dans les logs ou AuditLog.
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "outcome", "metadata")))
    for sensitive in (strong_password, raw_token, email):
        assert sensitive not in caplog.text
        assert sensitive not in audit_blob


@pytest.mark.django_db
def test_register_throttling_enforced_by_email_and_ip() -> None:
    """L'endpoint d'inscription limite les tentatives répétées par email normalisé et par IP."""
    cache.clear()
    client = APIClient()
    target_email = f"throttle-reg-{uuid.uuid4().hex[:8]}@sikaid.tg"

    # Limite par email normalisé (10/min sur IP distinctes avec variantes casse/espaces).
    email_statuses: list[int] = []
    for idx in range(11):
        variant = f"  {target_email.lower()} " if idx % 2 == 0 else target_email.upper()
        resp = client.post(
            "/api/v1/auth/register",
            {"email": variant, "password": "StrongPass!2026#A"},
            format="json",
            REMOTE_ADDR=f"10.10.0.{idx + 1}",
        )
        email_statuses.append(resp.status_code)
    assert email_statuses[:10] == [202] * 10
    assert email_statuses[10] == 429

    # Limite par IP (20/min sur des emails distincts depuis une même IP cliente).
    cache.clear()
    ip_statuses: list[int] = []
    for idx in range(21):
        resp = client.post(
            "/api/v1/auth/register",
            {
                "email": f"ip-reg-{idx}-{uuid.uuid4().hex[:6]}@sikaid.tg",
                "password": "StrongPass!2026#A",
            },
            format="json",
            REMOTE_ADDR="10.20.0.42",
        )
        ip_statuses.append(resp.status_code)
    assert ip_statuses[:20] == [202] * 20
    assert ip_statuses[20] == 429


# ---------------------------------------------------------------------------
# 2. Réinitialisation de mot de passe (§3.6) : anti-énumération, TTL 30 min, nonce
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_password_reset_anti_enumeration_expiry_and_session_nonce_invalidation(
    django_capture_on_commit_callbacks,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Le reset masque les emails inconnus, impose un TTL 30 min et invalide les sessions."""
    cache.clear()
    mail.outbox.clear()
    user = _create_verified_user("pw-reset", password="OldPassword!2026")
    original_nonce = user.session_nonce

    # Ouvre une session Django active sur l'appareil A avant la réinitialisation.
    device_a = APIClient()
    assert (
        device_a.post(
            "/api/v1/auth/login",
            {"email": user.email, "password": "OldPassword!2026"},
            format="json",
        ).status_code
        == 200
    )

    anon_client = APIClient()
    # Email inconnu -> 202 identique, aucun email envoyé, jamais d'email brut en AuditLog.
    unknown_email = f"unknown-{uuid.uuid4().hex[:8]}@sikaid.tg"
    with django_capture_on_commit_callbacks(execute=True) as unknown_cbs:
        unknown_resp = anon_client.post(
            "/api/v1/auth/password-reset/request",
            {"email": unknown_email},
            format="json",
        )
    assert unknown_resp.status_code == 202
    assert len(unknown_cbs) == 0
    assert len(mail.outbox) == 0

    # Email existant -> 202 identique, jeton SHA-256 30 min + email via Celery on_commit.
    new_password = "NewSikaPassword!2026#Reset"
    with (
        caplog.at_level(logging.DEBUG),
        django_capture_on_commit_callbacks(execute=True) as known_cbs,
    ):
        known_resp = anon_client.post(
            "/api/v1/auth/password-reset/request",
            {"email": user.email},
            format="json",
        )
    assert known_resp.status_code == 202
    assert known_resp.json() == unknown_resp.json()
    assert len(known_cbs) == 1
    assert len(mail.outbox) == 1

    raw_reset_token = _extract_token_from_email(mail.outbox[0].body)
    token_obj = PasswordResetToken.objects.get(user=user, revoked_at__isnull=True)
    assert token_obj.token_hash != raw_reset_token
    assert timedelta(minutes=29) <= (token_obj.expires_at - timezone.now()) <= timedelta(minutes=31)

    # La confirmation tourne session_nonce et invalide la session de l'appareil A.
    with caplog.at_level(logging.DEBUG):
        confirm_resp = anon_client.post(
            "/api/v1/auth/password-reset/confirm",
            {"token": raw_reset_token, "new_password": new_password},
            format="json",
        )
    assert confirm_resp.status_code == 200

    user.refresh_from_db()
    assert user.session_nonce != original_nonce
    assert user.password_changed_at is not None
    assert user.check_password(new_password)

    # L'ancienne session de l'appareil A est immédiatement rejetée sur les endpoints privés.
    stale_attempt = device_a.post(
        "/api/v1/onboarding/applications",
        ONBOARDING_PAYLOAD,
        format="json",
    )
    assert stale_attempt.status_code in (401, 403)

    # Rejouer le jeton de réinitialisation échoue en 400.
    replay = anon_client.post(
        "/api/v1/auth/password-reset/confirm",
        {"token": raw_reset_token, "new_password": "AnotherNewPassword!2026"},
        format="json",
    )
    assert replay.status_code == 400
    assert replay.json()["code"] == "INVALID_OR_EXPIRED_TOKEN"

    # Aucun mot de passe, jeton de reset ni email inconnu en clair dans logs ou AuditLog.
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "outcome", "metadata")))
    for sensitive in (new_password, raw_reset_token, unknown_email):
        assert sensitive not in caplog.text
        assert sensitive not in audit_blob


# ---------------------------------------------------------------------------
# 3. Onboarding (§7.1) : garde email, atomicité, 4 rôles système, 3 cas MFA et panne Redis
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_onboarding_rejects_unverified_email_and_rolls_back_atomically_on_failure() -> None:
    """Un email non vérifié renvoie 403 ; une erreur en transaction ne crée aucun objet."""
    cache.clear()
    unverified = User.objects.create_user(
        email=f"unverified-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password="StrongPass!2026",
        is_email_verified=False,
    )
    client = APIClient()
    assert (
        client.post(
            "/api/v1/auth/login",
            {"email": unverified.email, "password": "StrongPass!2026"},
            format="json",
        ).status_code
        == 200
    )

    denied = client.post("/api/v1/onboarding/applications", ONBOARDING_PAYLOAD, format="json")
    assert denied.status_code == 403
    assert denied.json()["code"] == "EMAIL_NOT_VERIFIED"
    assert Company.objects.count() == 0

    # Vérifie l'atomicité : une panne simulée sur CompanyApplication annule toute la création.
    unverified.is_email_verified = True
    unverified.save(update_fields=["is_email_verified"])
    nonce_before = unverified.session_nonce

    with (
        patch.object(CompanyApplication.objects, "create", side_effect=RuntimeError("db boom")),
        pytest.raises(RuntimeError, match="db boom"),
    ):
        client.post("/api/v1/onboarding/applications", ONBOARDING_PAYLOAD, format="json")

    assert Company.objects.count() == 0
    assert Role.objects.filter(scope=RBACScope.TENANT).count() == 0
    assert Membership.objects.count() == 0
    assert CompanyApplication.objects.count() == 0
    assert AuditLog.objects.filter(action=AuditAction.COMPANY_ONBOARDING_SUBMITTED).count() == 0
    unverified.refresh_from_db()
    assert unverified.session_nonce == nonce_before


@pytest.mark.django_db
def test_onboarding_case_1_mfa_enabled_and_verified_in_session_and_four_system_roles() -> None:
    """Cas 1 : préserve la session, renvoie awaiting_validation, crée 4 rôles et slugs uniques."""
    cache.clear()
    user = _create_verified_user("case1-founder")
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )

    client = APIClient()
    assert (
        client.post(
            "/api/v1/auth/login",
            {"email": user.email, "password": "StrongPass!2026"},
            format="json",
        ).status_code
        == 200
    )
    assert (
        client.post(
            "/api/v1/auth/mfa/verify",
            {"code": _totp_code(secret, step_offset=0)},
            format="json",
        ).status_code
        == 200
    )
    nonce_before = user.session_nonce
    session_key_before = client.session.session_key

    resp = client.post(
        "/api/v1/onboarding/applications",
        {**ONBOARDING_PAYLOAD, "slug": "attacker-forced-slug"},
        format="json",
    )
    assert resp.status_code == 201
    assert resp["Cache-Control"] == "no-store"
    body = resp.json()
    assert body["status"] == CompanyStatus.PENDING_VALIDATION
    assert body["next_step"] == "awaiting_validation"
    assert body["mfa_challenge_started"] is False
    assert settings.PREAUTH_COOKIE_NAME not in resp.cookies

    # La session et session_nonce restent intacts dans le Cas 1.
    user.refresh_from_db()
    assert user.session_nonce == nonce_before
    assert client.session.session_key == session_key_before

    company = Company.objects.get(pk=body["company_id"])
    assert company.slug == "sika-finance-togo"  # Généré côté serveur, slug client ignoré.
    application = CompanyApplication.objects.get(pk=body["application_id"])
    assert application.application_type == CompanyApplicationType.ONBOARDING
    assert application.status == CompanyApplicationStatus.SUBMITTED
    assert application.submitted_by == user

    # Vérifie les 4 rôles système tenant et leurs affectations exactes de RolePermission.
    roles = {role.code: role for role in Role.objects.filter(company=company)}
    assert set(roles.keys()) == {"owner", "admin", "analyst", "viewer"}
    assert all(
        r.is_system and r.is_protected and r.scope == RBACScope.TENANT
        for r in roles.values()
    )

    all_tenant_codes = set(
        PlatformPermission.objects.filter(scope=RBACScope.TENANT, is_active=True).values_list(
            "code", flat=True
        )
    )
    non_owner_codes = set(
        PlatformPermission.objects.filter(
            scope=RBACScope.TENANT,
            is_active=True,
            is_owner_exclusive=False,
        ).values_list("code", flat=True)
    )

    def _role_perm_codes(role: Role) -> set[str]:
        return set(
            RolePermission.objects.filter(role=role, scope=RBACScope.TENANT).values_list(
                "permission__code", flat=True
            )
        )

    assert _role_perm_codes(roles["owner"]) == all_tenant_codes
    assert _role_perm_codes(roles["admin"]) == non_owner_codes
    assert _role_perm_codes(roles["analyst"]) == set(ANALYST_PERMISSION_CODES)
    assert _role_perm_codes(roles["viewer"]) == set(VIEWER_PERMISSION_CODES)

    membership = Membership.objects.get(user=user, company=company)
    assert membership.role == roles["owner"]
    assert membership.status == MembershipStatus.ACTIVE

    # Une seconde entreprise homonyme reçoit un slug serveur unique et distinct.
    second_resp = client.post("/api/v1/onboarding/applications", ONBOARDING_PAYLOAD, format="json")
    assert second_resp.status_code == 201
    second_company = Company.objects.get(pk=second_resp.json()["company_id"])
    assert second_company.slug != company.slug
    assert second_company.slug.startswith("sika-finance-togo-")


@pytest.mark.django_db
def test_onboarding_case_2_defense_in_depth_nominal_and_redis_outage(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Cas 2 : has_enabled_mfa=True sans mfa_verified_at -> mfa_verify ou fallback relogin."""
    cache.clear()
    user = _create_verified_user("case2-nominal")
    client = APIClient()
    # Connexion AVANT activation de la MFA -> session sans mfa_verified_at.
    assert (
        client.post(
            "/api/v1/auth/login",
            {"email": user.email, "password": "StrongPass!2026"},
            format="json",
        ).status_code
        == 200
    )
    assert "mfa_verified_at" not in client.session

    # Simule un état anormal où UserMFA est actif sans mfa_verified_at dans la session.
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )
    nonce_before = user.session_nonce

    # Cas 2 nominal -> 201, mfa_verification_required, session purgée, cookie 300 s.
    resp = client.post("/api/v1/onboarding/applications", ONBOARDING_PAYLOAD, format="json")
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == CompanyStatus.PENDING_VALIDATION
    assert body["next_step"] == "mfa_verification_required"
    assert body["mfa_challenge_started"] is True
    assert resp.cookies[settings.SESSION_COOKIE_NAME].value == ""
    raw_preauth = resp.cookies[settings.PREAUTH_COOKIE_NAME].value
    assert raw_preauth

    user.refresh_from_db()
    assert user.session_nonce != nonce_before

    redis_key = build_preauth_redis_key(hash_preauth_token(raw_preauth))
    redis_raw = get_preauth_redis_client().get(redis_key)
    assert redis_raw is not None
    redis_data = json.loads(redis_raw)
    assert redis_data["purpose"] == MFAChallengePurpose.MFA_VERIFY
    assert redis_data["session_nonce"] == str(user.session_nonce)
    assert redis_data["expires_at"] - redis_data["created_at"] == 300

    # L'utilisateur termine mfa/verify directement avec le cookie sikaid_preauth émis.
    verify_resp = client.post(
        "/api/v1/auth/mfa/verify",
        {"code": _totp_code(secret, step_offset=0)},
        format="json",
    )
    assert verify_resp.status_code == 200
    assert isinstance(client.session["mfa_verified_at"], int)

    # Cas 2 panne Redis -> 201 relogin_for_mfa_verification, sans cookie, WARNING loggué.
    user2 = _create_verified_user("case2-outage")
    client2 = APIClient()
    client2.post(
        "/api/v1/auth/login",
        {"email": user2.email, "password": "StrongPass!2026"},
        format="json",
    )
    UserMFA.objects.create(
        user=user2,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(generate_totp_secret()),
        confirmed_at=timezone.now(),
    )
    with (
        caplog.at_level(logging.WARNING),
        patch("redis.Redis.set", side_effect=redis.ConnectionError("redis down")),
    ):
        outage_resp = client2.post(
            "/api/v1/onboarding/applications",
            ONBOARDING_PAYLOAD,
            format="json",
        )
    assert outage_resp.status_code == 201
    outage_body = outage_resp.json()
    assert outage_body["next_step"] == "relogin_for_mfa_verification"
    assert outage_body["mfa_challenge_started"] is False
    assert settings.PREAUTH_COOKIE_NAME not in outage_resp.cookies
    assert outage_resp.cookies[settings.SESSION_COOKIE_NAME].value == ""
    assert Company.objects.filter(pk=outage_body["company_id"]).exists()
    assert "relogin_for_mfa_verification" in caplog.text


@pytest.mark.django_db
def test_onboarding_case_3_no_mfa_nominal_and_redis_outage(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Cas 3 : has_enabled_mfa=False -> mfa_enrollment (600s) ou relogin_for_mfa_enrollment."""
    cache.clear()
    user = _create_verified_user("case3-nominal")
    client = APIClient()
    assert (
        client.post(
            "/api/v1/auth/login",
            {"email": user.email, "password": "StrongPass!2026"},
            format="json",
        ).status_code
        == 200
    )
    nonce_before = user.session_nonce

    resp = client.post("/api/v1/onboarding/applications", ONBOARDING_PAYLOAD, format="json")
    assert resp.status_code == 201
    body = resp.json()
    assert body["status"] == CompanyStatus.PENDING_VALIDATION
    assert body["next_step"] == "mfa_enrollment_required"
    assert body["mfa_challenge_started"] is True
    assert resp.cookies[settings.SESSION_COOKIE_NAME].value == ""
    raw_preauth = resp.cookies[settings.PREAUTH_COOKIE_NAME].value
    assert raw_preauth

    user.refresh_from_db()
    assert user.session_nonce != nonce_before

    redis_key = build_preauth_redis_key(hash_preauth_token(raw_preauth))
    redis_raw = get_preauth_redis_client().get(redis_key)
    assert redis_raw is not None
    redis_data = json.loads(redis_raw)
    assert redis_data["purpose"] == MFAChallengePurpose.MFA_ENROLLMENT
    assert redis_data["session_nonce"] == str(user.session_nonce)
    assert redis_data["expires_at"] - redis_data["created_at"] == 600

    # L'utilisateur termine immédiatement mfa/enroll -> mfa/confirm avec le cookie émis.
    enroll_resp = client.post("/api/v1/auth/mfa/enroll")
    assert enroll_resp.status_code == 200
    confirm_resp = client.post(
        "/api/v1/auth/mfa/confirm",
        {"code": _totp_code(enroll_resp.json()["secret"], step_offset=0)},
        format="json",
    )
    assert confirm_resp.status_code == 200
    assert isinstance(client.session["mfa_verified_at"], int)

    # Cas 3 panne Redis -> 201 relogin_for_mfa_enrollment, sans cookie, WARNING, puis reprise.
    user2 = _create_verified_user("case3-outage")
    client2 = APIClient()
    client2.post(
        "/api/v1/auth/login",
        {"email": user2.email, "password": "StrongPass!2026"},
        format="json",
    )
    with (
        caplog.at_level(logging.WARNING),
        patch("redis.Redis.set", side_effect=redis.ConnectionError("redis down")),
    ):
        outage_resp = client2.post(
            "/api/v1/onboarding/applications",
            ONBOARDING_PAYLOAD,
            format="json",
        )
    assert outage_resp.status_code == 201
    outage_body = outage_resp.json()
    assert outage_body["next_step"] == "relogin_for_mfa_enrollment"
    assert outage_body["mfa_challenge_started"] is False
    assert settings.PREAUTH_COOKIE_NAME not in outage_resp.cookies
    assert outage_resp.cookies[settings.SESSION_COOKIE_NAME].value == ""
    assert Company.objects.filter(pk=outage_body["company_id"]).exists()
    assert "relogin_for_mfa_enrollment" in caplog.text

    # Reprise au retour de Redis : une nouvelle connexion renvoie mfa_enrollment_required.
    relogin = client2.post(
        "/api/v1/auth/login",
        {"email": user2.email, "password": "StrongPass!2026"},
        format="json",
    )
    assert relogin.status_code == 200
    assert relogin.json()["next_step"] == "mfa_enrollment_required"
