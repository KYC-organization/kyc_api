"""Service d'émission, lecture et nettoyage des challenges pré-auth Redis (§3.4.C)."""

import hashlib
import json
import logging
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

import redis
from django.conf import settings
from django.http import HttpResponseBase
from django.utils import timezone

from apps.users.models import MFAChallengePurpose, User

PREAUTH_KEY_PREFIX = "preauth:"
PREAUTH_TOKEN_BYTES = 32

PREAUTH_TTL_BY_PURPOSE: dict[str, int] = {
    MFAChallengePurpose.MFA_VERIFY: 300,
    MFAChallengePurpose.MFA_ENROLLMENT: 600,
}


class PreAuthStorageUnavailableError(Exception):
    """Levée si Redis est indisponible lors d'un challenge pré-auth (fail-closed 503)."""


@dataclass(frozen=True)
class PreAuthChallenge:
    """Challenge pré-auth éphémère retourné uniquement pour poser le cookie HttpOnly."""

    raw_token: str
    challenge_hash: str
    purpose: str
    ttl_seconds: int
    created_at: int
    expires_at: int

    def __repr__(self) -> str:
        return (
            f"PreAuthChallenge(purpose={self.purpose!r}, "
            f"ttl_seconds={self.ttl_seconds}, raw_token='[REDACTED]')"
        )


def hash_preauth_token(raw_token: str) -> str:
    """Retourne le condensat hex SHA-256 utilisé comme clé Redis et hash du registre PG."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def build_preauth_redis_key(challenge_hash: str) -> str:
    """Construit la clé Redis préfixée pour un jeton pré-auth haché."""
    return f"{PREAUTH_KEY_PREFIX}{challenge_hash}"


def get_preauth_redis_client() -> redis.Redis:
    """Crée un client Redis à timeout court pour le stockage des challenges pré-auth."""
    return redis.Redis.from_url(
        settings.PREAUTH_REDIS_URL,
        decode_responses=True,
        socket_connect_timeout=2,
        socket_timeout=2,
    )


def create_preauth_challenge(
    *,
    user: User,
    purpose: str,
    now: datetime | None = None,
    redis_client: Any = None,
) -> PreAuthChallenge:
    """Émet un challenge pré-auth Redis lié à user.session_nonce (fail-closed sur RedisError)."""
    ttl_seconds = PREAUTH_TTL_BY_PURPOSE.get(purpose)
    if ttl_seconds is None:
        raise ValueError(f"Unsupported pre-auth challenge purpose: {purpose!r}.")

    created_ts = int((now or timezone.now()).timestamp())
    expires_ts = created_ts + ttl_seconds
    raw_token = secrets.token_urlsafe(PREAUTH_TOKEN_BYTES)
    challenge_hash = hash_preauth_token(raw_token)
    payload = {
        "user_id": str(user.id),
        "session_nonce": str(user.session_nonce),
        "purpose": purpose,
        "created_at": created_ts,
        "expires_at": expires_ts,
        "attempts": 0,
    }

    client = redis_client or get_preauth_redis_client()
    try:
        client.set(
            build_preauth_redis_key(challenge_hash),
            json.dumps(payload),
            ex=ttl_seconds,
        )
    except redis.RedisError as exc:
        raise PreAuthStorageUnavailableError(
            "Unable to persist pre-authentication challenge in Redis."
        ) from exc

    return PreAuthChallenge(
        raw_token=raw_token,
        challenge_hash=challenge_hash,
        purpose=purpose,
        ttl_seconds=ttl_seconds,
        created_at=created_ts,
        expires_at=expires_ts,
    )


def attach_preauth_cookie(
    response: HttpResponseBase,
    challenge: PreAuthChallenge,
) -> None:
    """Attache le cookie HttpOnly cloisonné sikaid_preauth à une réponse HTTP (§3.8)."""
    response.set_cookie(
        key=settings.PREAUTH_COOKIE_NAME,
        value=challenge.raw_token,
        max_age=challenge.ttl_seconds,
        path=settings.PREAUTH_COOKIE_PATH,
        domain=None,
        secure=settings.PREAUTH_COOKIE_SECURE,
        httponly=settings.PREAUTH_COOKIE_HTTPONLY,
        samesite=settings.PREAUTH_COOKIE_SAMESITE,
    )


logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class PreAuthChallengeData:
    """Charge utile JSON analysée d'un challenge pré-authentification Redis."""

    challenge_hash: str
    user_id: uuid.UUID
    session_nonce: str
    purpose: str
    created_at: int
    expires_at: int
    attempts: int


def _parse_challenge_payload(
    *,
    challenge_hash: str,
    raw_payload: str,
) -> PreAuthChallengeData | None:
    """Décode et valide une charge utile pré-auth JSON lue depuis Redis."""
    try:
        data = json.loads(raw_payload)
        user_id = uuid.UUID(str(data["user_id"]))
        session_nonce = str(data["session_nonce"])
        purpose = str(data["purpose"])
        created_at = data["created_at"]
        expires_at = data["expires_at"]
        attempts = data["attempts"]
    except (ValueError, KeyError, TypeError):
        return None

    if purpose not in PREAUTH_TTL_BY_PURPOSE:
        return None
    int_fields = (created_at, expires_at, attempts)
    if not all(isinstance(v, int) and not isinstance(v, bool) for v in int_fields):
        return None

    return PreAuthChallengeData(
        challenge_hash=challenge_hash,
        user_id=user_id,
        session_nonce=session_nonce,
        purpose=purpose,
        created_at=created_at,
        expires_at=expires_at,
        attempts=attempts,
    )


def read_preauth_challenge(
    raw_token: str,
    *,
    redis_client: Any = None,
) -> PreAuthChallengeData | None:
    """Lit un challenge pré-auth depuis Redis ; lève PreAuthStorageUnavailableError si erreur."""
    if not raw_token:
        return None

    challenge_hash = hash_preauth_token(raw_token)
    client = redis_client or get_preauth_redis_client()
    try:
        raw_payload = client.get(build_preauth_redis_key(challenge_hash))
    except redis.RedisError as exc:
        raise PreAuthStorageUnavailableError(
            "Unable to read pre-authentication challenge from Redis."
        ) from exc

    if raw_payload is None:
        return None
    return _parse_challenge_payload(challenge_hash=challenge_hash, raw_payload=raw_payload)


def delete_preauth_challenge_best_effort(
    challenge_hash: str,
    *,
    redis_client: Any = None,
) -> bool:
    """Supprime une clé pré-auth dans Redis au mieux sans faire échouer l'appelant."""
    client = redis_client or get_preauth_redis_client()
    try:
        client.delete(build_preauth_redis_key(challenge_hash))
        return True
    except redis.RedisError:
        logger.warning(
            "Échec de la suppression Redis best-effort pour le préfixe de hash pré-auth %s.",
            challenge_hash[:8],
        )
        return False


def increment_preauth_attempts_best_effort(
    challenge_hash: str,
    *,
    max_attempts: int = 5,
    redis_client: Any = None,
) -> None:
    """Incrémente le compteur Redis de tentatives au mieux (PostgreSQL reste autoritaire)."""
    key = build_preauth_redis_key(challenge_hash)
    client = redis_client or get_preauth_redis_client()
    try:
        raw_payload = client.get(key)
        if raw_payload is None:
            return
        data = json.loads(raw_payload)
        next_attempts = int(data.get("attempts", 0)) + 1
        if next_attempts >= max_attempts:
            client.delete(key)
            return
        data["attempts"] = next_attempts
        remaining_ttl = client.ttl(key)
        if remaining_ttl is not None and remaining_ttl > 0:
            client.set(key, json.dumps(data), ex=remaining_ttl)
    except (redis.RedisError, ValueError, TypeError):
        logger.warning(
            "Échec de mise à jour Redis des tentatives pour le préfixe de hash pré-auth %s.",
            challenge_hash[:8],
        )


def clear_preauth_cookie(response: HttpResponseBase) -> None:
    """Supprime le cookie HttpOnly cloisonné sikaid_preauth d'une réponse HTTP (§3.8)."""
    response.delete_cookie(
        key=settings.PREAUTH_COOKIE_NAME,
        path=settings.PREAUTH_COOKIE_PATH,
        domain=None,
        samesite=settings.PREAUTH_COOKIE_SAMESITE,
    )
