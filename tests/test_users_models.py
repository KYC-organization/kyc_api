"""Tests unitaires et contraintes PostgreSQL des modèles apps.users et du hash session."""

import hashlib
import uuid
from datetime import timedelta

import pytest
from django.db import IntegrityError, connection, transaction
from django.test import override_settings
from django.utils import timezone

from apps.users.models import (
    ConsumedMFAChallenge,
    EmailVerificationToken,
    MFAChallengePurpose,
    MFAStatus,
    PasswordResetToken,
    RecoveryCode,
    User,
    UserMFA,
)
from apps.users.services.sessions import is_session_hash_valid

pytestmark = pytest.mark.django_db


def _sha256_hex(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def test_user_model_schema_has_uuid_pk_and_no_username_column() -> None:
    """User utilise un PK UUID, email en USERNAME_FIELD et omet username du schéma SQL."""
    assert User.USERNAME_FIELD == "email"
    assert User.REQUIRED_FIELDS == []
    field_names = {field.name for field in User._meta.get_fields()}
    assert "username" not in field_names

    user = User.objects.create_user(email="schema@example.com", password="Password!123")
    assert isinstance(user.id, uuid.UUID)
    assert isinstance(user.session_nonce, uuid.UUID)


def test_user_email_is_normalized_and_enforced_lowercase_at_db_level() -> None:
    """Les emails sont normalisés en minuscules au save et protégés par CHECK PostgreSQL."""
    user = User.objects.create_user(
        email="  Alice.Doe@Example.COM  ",
        password="Password!123",
    )
    assert user.email == "alice.doe@example.com"

    with pytest.raises(IntegrityError), transaction.atomic():
        User.objects.create_user(email="ALICE.DOE@EXAMPLE.COM", password="Password!123")

    # Contourne Model.save() via QuerySet.update() pour vérifier ck_user_email_lowercase.
    with pytest.raises(IntegrityError), transaction.atomic():
        User.objects.filter(pk=user.pk).update(email="UPPER@EXAMPLE.COM")


def test_user_manager_create_user_and_create_superuser_separation() -> None:
    """UserManager valide les entrées et sépare superuser technique et staff interne."""
    with pytest.raises(ValueError, match="email"):
        User.objects.create_user(email="   ", password="Password!123")

    regular = User.objects.create_user(email="user@example.com", password="Password!123")
    assert regular.check_password("Password!123") is True
    assert regular.is_staff is False
    assert regular.is_superuser is False
    assert regular.is_internal_staff is False
    assert regular.is_email_verified is False

    superuser = User.objects.create_superuser(email="ops@example.com", password="Password!123")
    assert superuser.is_staff is True
    assert superuser.is_superuser is True
    assert superuser.is_internal_staff is False

    with pytest.raises(ValueError, match="is_staff"):
        User.objects.create_superuser(
            email="bad-staff@example.com",
            password="Password!123",
            is_staff=False,
        )

    with pytest.raises(ValueError, match="is_superuser"):
        User.objects.create_superuser(
            email="bad-super@example.com",
            password="Password!123",
            is_superuser=False,
        )


def test_session_auth_hash_is_bound_to_session_nonce_and_password() -> None:
    """La rotation de session_nonce ou du mot de passe invalide les anciens hash session."""
    user = User.objects.create_user(email="session@example.com", password="Password!123")
    initial_hash = user.get_session_auth_hash()

    assert is_session_hash_valid(user, initial_hash) is True
    assert is_session_hash_valid(user, None) is False
    assert is_session_hash_valid(user, "") is False
    assert is_session_hash_valid(user, "0" * len(initial_hash)) is False

    user.session_nonce = uuid.uuid4()
    user.save(update_fields=["session_nonce"])
    rotated_hash = user.get_session_auth_hash()

    assert rotated_hash != initial_hash
    assert is_session_hash_valid(user, initial_hash) is False
    assert is_session_hash_valid(user, rotated_hash) is True

    user.set_password("NewPassword!456")
    user.save(update_fields=["password"])
    assert is_session_hash_valid(user, rotated_hash) is False
    assert is_session_hash_valid(user, user.get_session_auth_hash()) is True


def test_session_auth_hash_supports_secret_key_fallbacks_rotation() -> None:
    """Les hash signés par un ancien SECRET_KEY restent valides via SECRET_KEY_FALLBACKS."""
    user = User.objects.create_user(email="fallback@example.com", password="Password!123")
    old_secret = "old-secret-key-for-rotation-testing-32chars"
    new_secret = "new-secret-key-for-rotation-testing-32chars"

    with override_settings(SECRET_KEY=old_secret, SECRET_KEY_FALLBACKS=[]):
        old_hash = user.get_session_auth_hash()

    with override_settings(SECRET_KEY=new_secret, SECRET_KEY_FALLBACKS=[old_secret]):
        assert user.get_session_auth_hash() != old_hash
        assert is_session_hash_valid(user, old_hash) is True

        # La rotation de session_nonce invalide aussitôt les sessions signées par fallback.
        user.session_nonce = uuid.uuid4()
        user.save(update_fields=["session_nonce"])
        assert is_session_hash_valid(user, old_hash) is False

    with override_settings(SECRET_KEY=new_secret, SECRET_KEY_FALLBACKS=[]):
        assert is_session_hash_valid(user, old_hash) is False


def test_consumed_mfa_challenge_constraints_enforced_in_database() -> None:
    """ConsumedMFAChallenge impose hash unique, purpose valide et expires_at > consumed_at."""
    assert connection.vendor == "postgresql"
    user = User.objects.create_user(email="mfa@example.com", password="Password!123")
    now = timezone.now()
    challenge_hash = _sha256_hex("valid-token-1")

    challenge = ConsumedMFAChallenge.objects.create(
        challenge_hash=challenge_hash,
        user=user,
        purpose=MFAChallengePurpose.MFA_VERIFY,
        consumed_at=now,
        expires_at=now + timedelta(minutes=5),
    )
    assert challenge.pk is not None

    # Un challenge_hash en double est rejeté par la contrainte UNIQUE.
    with pytest.raises(IntegrityError), transaction.atomic():
        ConsumedMFAChallenge.objects.create(
            challenge_hash=challenge_hash,
            user=user,
            purpose=MFAChallengePurpose.MFA_ENROLLMENT,
            consumed_at=now,
            expires_at=now + timedelta(minutes=10),
        )

    # Un purpose invalide est rejeté par ck_consumed_mfa_challenge_purpose_valid.
    with pytest.raises(IntegrityError), transaction.atomic():
        ConsumedMFAChallenge.objects.create(
            challenge_hash=_sha256_hex("bad-purpose"),
            user=user,
            purpose="password_reset",
            consumed_at=now,
            expires_at=now + timedelta(minutes=5),
        )

    # expires_at == consumed_at est rejeté par ck_consumed_mfa_challenge_expires_after_consumed.
    with pytest.raises(IntegrityError), transaction.atomic():
        ConsumedMFAChallenge.objects.create(
            challenge_hash=_sha256_hex("equal-timestamps"),
            user=user,
            purpose=MFAChallengePurpose.MFA_VERIFY,
            consumed_at=now,
            expires_at=now,
        )

    # expires_at < consumed_at est rejeté par ck_consumed_mfa_challenge_expires_after_consumed.
    with pytest.raises(IntegrityError), transaction.atomic():
        ConsumedMFAChallenge.objects.create(
            challenge_hash=_sha256_hex("past-expiry"),
            user=user,
            purpose=MFAChallengePurpose.MFA_ENROLLMENT,
            consumed_at=now,
            expires_at=now - timedelta(seconds=1),
        )


def test_user_mfa_recovery_and_account_token_models_persist_correctly() -> None:
    """UserMFA, RecoveryCode, PasswordResetToken et EmailVerificationToken persistent bien."""
    user = User.objects.create_user(email="tokens@example.com", password="Password!123")
    now = timezone.now()

    user_mfa = UserMFA.objects.create(
        user=user,
        secret_encrypted="encrypted-totp-secret-placeholder",
    )
    assert user_mfa.status == MFAStatus.PENDING
    assert user_mfa.failed_attempts == 0

    recovery = RecoveryCode.objects.create(user=user, code_hash=_sha256_hex("REC-001"))
    assert recovery.used_at is None

    reset_token = PasswordResetToken.objects.create(
        user=user,
        token_hash=_sha256_hex("reset-token-1"),
        expires_at=now + timedelta(hours=1),
    )
    verify_token = EmailVerificationToken.objects.create(
        user=user,
        token_hash=_sha256_hex("verify-token-1"),
        expires_at=now + timedelta(hours=24),
    )
    assert reset_token.used_at is None
    assert verify_token.used_at is None
