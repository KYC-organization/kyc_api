"""DRF throttle classes protecting POST /api/v1/auth/login by client IP and normalized email."""

from typing import Any

from rest_framework.request import Request
from rest_framework.throttling import SimpleRateThrottle

from apps.users.models import normalize_email_address
from apps.users.services.auth import hash_email_for_audit


class LoginIPRateThrottle(SimpleRateThrottle):
    """Throttle login attempts per client IP address."""

    scope = "login_ip"

    def get_cache_key(self, request: Request, view: Any) -> str | None:
        """Key login rate limit by client IP address."""
        ident = self.get_ident(request)
        if not ident:
            return None
        return self.cache_format % {"scope": self.scope, "ident": ident}


class LoginEmailRateThrottle(SimpleRateThrottle):
    """Throttle login attempts per normalized email (stored as SHA-256 hash in cache)."""

    scope = "login_email"

    def get_cache_key(self, request: Request, view: Any) -> str | None:
        """Key login rate limit by SHA-256 of normalized email when provided."""
        raw_email = request.data.get("email")
        if not isinstance(raw_email, str) or not raw_email.strip():
            return None
        normalized = normalize_email_address(raw_email)
        return self.cache_format % {
            "scope": self.scope,
            "ident": hash_email_for_audit(normalized),
        }
