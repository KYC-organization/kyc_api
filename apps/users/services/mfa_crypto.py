"""TOTP encryption (Fernet), monotonic timestep verification, and recovery code helpers."""

import secrets
from datetime import datetime

import pyotp
from cryptography.fernet import Fernet
from django.conf import settings
from django.contrib.auth.hashers import check_password, make_password
from django.core.exceptions import ImproperlyConfigured
from django.utils import timezone
from django.utils.crypto import constant_time_compare

MFA_TOTP_ISSUER = "SikaID"
MFA_TOTP_INTERVAL_SECONDS = 30
MFA_TOTP_VALID_WINDOW = 1
RECOVERY_CODE_COUNT = 10
RECOVERY_CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def get_mfa_fernet() -> Fernet:
    """Return a Fernet instance configured with settings.MFA_ENCRYPTION_KEY."""
    raw_key = getattr(settings, "MFA_ENCRYPTION_KEY", "")
    if not raw_key:
        raise ImproperlyConfigured("MFA_ENCRYPTION_KEY must be configured.")
    try:
        return Fernet(raw_key.encode("ascii"))
    except (TypeError, ValueError) as exc:
        raise ImproperlyConfigured("MFA_ENCRYPTION_KEY is not a valid Fernet key.") from exc


def encrypt_totp_secret(secret: str) -> str:
    """Encrypt a Base32 TOTP secret at rest using Fernet."""
    return get_mfa_fernet().encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    """Decrypt a stored Fernet token back into its Base32 TOTP secret."""
    return get_mfa_fernet().decrypt(encrypted_secret.encode("ascii")).decode("ascii")


def generate_totp_secret() -> str:
    """Generate a cryptographically random Base32 TOTP secret."""
    return pyotp.random_base32()


def build_provisioning_uri(*, secret: str, email: str) -> str:
    """Build the otpauth:// provisioning URI for authenticator apps."""
    return pyotp.TOTP(secret, interval=MFA_TOTP_INTERVAL_SECONDS).provisioning_uri(
        name=email,
        issuer_name=MFA_TOTP_ISSUER,
    )


def verify_totp_code_with_timestep(
    *,
    secret: str,
    code: str,
    now: datetime | None = None,
    last_used_timestep: int | None = None,
    valid_window: int = MFA_TOTP_VALID_WINDOW,
) -> int | None:
    """Verify a 6-digit TOTP within +-valid_window and enforce strict anti-replay.

    Returns the matched integer timestep when valid and strictly greater than
    ``last_used_timestep``, or ``None`` otherwise.
    """
    cleaned = code.strip().replace(" ", "")
    if len(cleaned) != 6 or not cleaned.isdigit():
        return None

    now_ts = int((now or timezone.now()).timestamp())
    current_timestep = now_ts // MFA_TOTP_INTERVAL_SECONDS
    totp = pyotp.TOTP(secret, interval=MFA_TOTP_INTERVAL_SECONDS)

    matched_timestep: int | None = None
    for offset in range(-valid_window, valid_window + 1):
        candidate_timestep = current_timestep + offset
        expected_code = totp.at(candidate_timestep * MFA_TOTP_INTERVAL_SECONDS)
        if constant_time_compare(cleaned, expected_code):
            matched_timestep = candidate_timestep

    if matched_timestep is None:
        return None
    if last_used_timestep is not None and matched_timestep <= last_used_timestep:
        return None
    return matched_timestep


def normalize_recovery_code(raw_code: str) -> str:
    """Normalize a user-entered recovery code by stripping hyphens/spaces and uppercasing."""
    return raw_code.strip().replace("-", "").replace(" ", "").upper()


def _generate_single_recovery_code() -> str:
    """Generate one 12-character grouped recovery code (XXXX-XXXX-XXXX)."""
    chars = "".join(secrets.choice(RECOVERY_CODE_ALPHABET) for _ in range(12))
    return f"{chars[:4]}-{chars[4:8]}-{chars[8:12]}"


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Generate ``count`` unique human-readable single-use recovery codes."""
    codes: list[str] = []
    seen: set[str] = set()
    while len(codes) < count:
        candidate = _generate_single_recovery_code()
        if candidate not in seen:
            seen.add(candidate)
            codes.append(candidate)
    return codes


def hash_recovery_code(raw_code: str) -> str:
    """Hash a normalized recovery code using Django's configured password hasher."""
    return make_password(normalize_recovery_code(raw_code))


def verify_recovery_code(raw_code: str, code_hash: str) -> bool:
    """Verify a raw recovery code against its stored hash in constant time."""
    normalized = normalize_recovery_code(raw_code)
    if not normalized:
        return False
    return check_password(normalized, code_hash)
