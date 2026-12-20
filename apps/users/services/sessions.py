"""Session opening and session authentication hash validation helpers (§3.1, §3.2)."""

from django.contrib.auth import login
from django.http import HttpRequest
from django.utils import timezone
from django.utils.crypto import constant_time_compare

from apps.users.models import User

SESSION_ABSOLUTE_TIMEOUT_SECONDS = 28800  # 8 hours
SESSION_IDLE_TIMEOUT_SECONDS = 1800  # 30 minutes
SESSION_IDLE_TOUCH_INTERVAL_SECONDS = 60


def is_session_hash_valid(user: User, session_hash: str | None) -> bool:
    """Validate a session hash against the active SECRET_KEY and SECRET_KEY_FALLBACKS."""
    if not session_hash:
        return False
    if constant_time_compare(session_hash, user.get_session_auth_hash()):
        return True
    return any(
        constant_time_compare(session_hash, fallback_hash)
        for fallback_hash in user.get_session_auth_fallback_hash()
    )


def open_authenticated_session(
    request: HttpRequest,
    user: User,
    *,
    mfa_verified: bool,
) -> None:
    """Open a JSON-safe authenticated Django session with an 8-hour absolute cap (§3.2).

    ``django.contrib.auth.login()`` already cycles/flushes the session key internally,
    so no redundant ``cycle_key()`` call is performed here.
    """
    raw_request = getattr(request, "_request", request)
    login(raw_request, user, backend="django.contrib.auth.backends.ModelBackend")
    now_ts = int(timezone.now().timestamp())
    raw_request.session["session_created_at"] = now_ts
    raw_request.session["session_absolute_expires_at"] = now_ts + SESSION_ABSOLUTE_TIMEOUT_SECONDS
    raw_request.session["last_activity_at"] = now_ts
    if mfa_verified:
        raw_request.session["mfa_verified_at"] = now_ts
    raw_request.session.set_expiry(SESSION_ABSOLUTE_TIMEOUT_SECONDS)
