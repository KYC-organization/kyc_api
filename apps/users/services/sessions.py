"""Session authentication hash validation helpers."""

from django.utils.crypto import constant_time_compare

from apps.users.models import User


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
