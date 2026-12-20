"""Anti-enumeration credential verification and login decision helpers (§6)."""

import hashlib
from dataclasses import dataclass
from functools import lru_cache

from django.contrib.auth.hashers import Argon2PasswordHasher

from apps.users.models import (
    MFAChallengePurpose,
    MFAStatus,
    User,
    UserMFA,
    normalize_email_address,
)
from apps.users.services.mfa_policy import is_mfa_mandatory_for_user


@dataclass(frozen=True)
class LoginDecision:
    """Outcome of evaluating credentials and MFA state for POST /api/v1/auth/login."""

    authenticated: bool
    user: User | None
    email_sha256: str
    next_step: str
    preauth_purpose: str | None = None


@lru_cache(maxsize=1)
def get_dummy_argon2_hash() -> str:
    """Return a cached Argon2id dummy hash used for constant-time unknown-email checks (§6)."""
    hasher = Argon2PasswordHasher()
    return hasher.encode("sikaid-dummy-anti-enumeration-passphrase", hasher.salt())


def hash_email_for_audit(normalized_email: str) -> str:
    """Return the SHA-256 hex digest of a normalized email (never log raw emails on failure)."""
    return hashlib.sha256(normalized_email.encode("utf-8")).hexdigest()


def evaluate_login_credentials(*, email: str, password: str) -> LoginDecision:
    """Verify credentials in constant time and evaluate the 4 login cases from §6."""
    normalized_email = normalize_email_address(email)
    email_sha256 = hash_email_for_audit(normalized_email)
    user = User.objects.filter(email=normalized_email).first()

    if user is None:
        # Constant-time Argon2id verification to prevent email enumeration via timing.
        Argon2PasswordHasher().verify(password, get_dummy_argon2_hash())
        return LoginDecision(
            authenticated=False,
            user=None,
            email_sha256=email_sha256,
            next_step="invalid_credentials",
        )

    password_valid = user.check_password(password)
    if not password_valid or not user.is_active:
        return LoginDecision(
            authenticated=False,
            user=user,
            email_sha256=email_sha256,
            next_step="invalid_credentials",
        )

    has_enabled_mfa = UserMFA.objects.filter(
        user=user,
        status=MFAStatus.ENABLED,
    ).exists()
    if has_enabled_mfa:
        return LoginDecision(
            authenticated=True,
            user=user,
            email_sha256=email_sha256,
            next_step="mfa_verification_required",
            preauth_purpose=MFAChallengePurpose.MFA_VERIFY,
        )

    if is_mfa_mandatory_for_user(user):
        return LoginDecision(
            authenticated=True,
            user=user,
            email_sha256=email_sha256,
            next_step="mfa_enrollment_required",
            preauth_purpose=MFAChallengePurpose.MFA_ENROLLMENT,
        )

    return LoginDecision(
        authenticated=True,
        user=user,
        email_sha256=email_sha256,
        next_step="authenticated",
    )
