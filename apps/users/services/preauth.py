"""Minimal Redis pre-authentication challenge issuance service (§3.4.C)."""

import hashlib
import json
import secrets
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
    """Raised when Redis is unavailable during pre-auth challenge issuance (fail-closed 503)."""


@dataclass(frozen=True)
class PreAuthChallenge:
    """Ephemeral pre-auth challenge returned solely to set the HttpOnly cookie."""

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
    """Return the SHA-256 hex digest used as the Redis lookup key and PG ledger hash."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def build_preauth_redis_key(challenge_hash: str) -> str:
    """Build the namespaced Redis key for a hashed pre-auth token."""
    return f"{PREAUTH_KEY_PREFIX}{challenge_hash}"


def get_preauth_redis_client() -> redis.Redis:
    """Create a short-timeout Redis client for pre-auth challenge storage."""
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
    """Issue a Redis pre-auth challenge bound to user.session_nonce (fail-closed on RedisError)."""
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
    """Attach the scoped HttpOnly sikaid_preauth cookie to an HTTP response (§3.8)."""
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
