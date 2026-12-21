"""Chiffrement TOTP (Fernet), vérification monotone de pas de temps et codes de récupération."""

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
    """Retourne une instance Fernet configurée avec settings.MFA_ENCRYPTION_KEY."""
    raw_key = getattr(settings, "MFA_ENCRYPTION_KEY", "")
    if not raw_key:
        raise ImproperlyConfigured("MFA_ENCRYPTION_KEY must be configured.")
    try:
        return Fernet(raw_key.encode("ascii"))
    except (TypeError, ValueError) as exc:
        raise ImproperlyConfigured("MFA_ENCRYPTION_KEY is not a valid Fernet key.") from exc


def encrypt_totp_secret(secret: str) -> str:
    """Chiffre un secret TOTP Base32 au repos avec Fernet."""
    return get_mfa_fernet().encrypt(secret.encode("ascii")).decode("ascii")


def decrypt_totp_secret(encrypted_secret: str) -> str:
    """Déchiffre un jeton Fernet stocké vers son secret TOTP Base32."""
    return get_mfa_fernet().decrypt(encrypted_secret.encode("ascii")).decode("ascii")


def generate_totp_secret() -> str:
    """Génère un secret TOTP Base32 cryptographiquement aléatoire."""
    return pyotp.random_base32()


def build_provisioning_uri(*, secret: str, email: str) -> str:
    """Construit l'URI otpauth:// de provisionnement pour les applications d'authentification."""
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
    """Vérifie un code TOTP à 6 chiffres dans +-valid_window avec anti-rejeu strict.

    Retourne le pas de temps entier correspondant lorsqu'il est valide et strictement
    supérieur à ``last_used_timestep``, ou ``None`` sinon.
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
    """Normalise un code de récupération saisi (suppression tirets/espaces, majuscules)."""
    return raw_code.strip().replace("-", "").replace(" ", "").upper()


def _generate_single_recovery_code() -> str:
    """Génère un code de récupération groupé de 12 caractères (XXXX-XXXX-XXXX)."""
    chars = "".join(secrets.choice(RECOVERY_CODE_ALPHABET) for _ in range(12))
    return f"{chars[:4]}-{chars[4:8]}-{chars[8:12]}"


def generate_recovery_codes(count: int = RECOVERY_CODE_COUNT) -> list[str]:
    """Génère ``count`` codes de récupération uniques, lisibles et à usage unique."""
    codes: list[str] = []
    seen: set[str] = set()
    while len(codes) < count:
        candidate = _generate_single_recovery_code()
        if candidate not in seen:
            seen.add(candidate)
            codes.append(candidate)
    return codes


def hash_recovery_code(raw_code: str) -> str:
    """Hache un code de récupération normalisé via le hasher de mot de passe Django."""
    return make_password(normalize_recovery_code(raw_code))


def verify_recovery_code(raw_code: str, code_hash: str) -> bool:
    """Vérifie un code de récupération brut contre son hash stocké en temps constant."""
    normalized = normalize_recovery_code(raw_code)
    if not normalized:
        return False
    return check_password(normalized, code_hash)
