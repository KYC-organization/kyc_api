"""Helpers d'ouverture de session et de validation du hash d'authentification (§3.1, §3.2)."""

from django.contrib.auth import login
from django.http import HttpRequest
from django.utils import timezone
from django.utils.crypto import constant_time_compare

from apps.users.models import User

SESSION_ABSOLUTE_TIMEOUT_SECONDS = 28800  # 8 heures
SESSION_IDLE_TIMEOUT_SECONDS = 1800  # 30 minutes
SESSION_IDLE_TOUCH_INTERVAL_SECONDS = 60


def is_session_hash_valid(user: User, session_hash: str | None) -> bool:
    """Valide un hash de session avec SECRET_KEY actif et SECRET_KEY_FALLBACKS."""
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
    """Ouvre une session Django authentifiée sûre pour JSON avec plafond absolu de 8 h (§3.2).

    ``django.contrib.auth.login()`` renouvelle déjà la clé de session en interne,
    aucun appel redondant à ``cycle_key()`` n'est donc effectué ici.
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
