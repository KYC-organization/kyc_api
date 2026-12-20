"""DRF throttle classes protecting public auth endpoints by client IP and normalized email."""

from typing import Any

from rest_framework.request import Request
from rest_framework.throttling import SimpleRateThrottle

from apps.users.models import normalize_email_address
from apps.users.services.auth import hash_email_for_audit


class _BaseIPRateThrottle(SimpleRateThrottle):
    """Base rate throttle keyed by client IP address."""

    def get_cache_key(self, request: Request, view: Any) -> str | None:
        """Key rate limit by client IP address."""
        ident = self.get_ident(request)
        if not ident:
            return None
        return self.cache_format % {"scope": self.scope, "ident": ident}


class _BaseNormalizedEmailRateThrottle(SimpleRateThrottle):
    """Base rate throttle keyed by SHA-256 of normalized email (never raw email in cache)."""

    def get_cache_key(self, request: Request, view: Any) -> str | None:
        """Key rate limit by SHA-256 of normalized email when provided."""
        raw_email = request.data.get("email")
        if not isinstance(raw_email, str) or not raw_email.strip():
            return None
        normalized = normalize_email_address(raw_email)
        return self.cache_format % {
            "scope": self.scope,
            "ident": hash_email_for_audit(normalized),
        }


class LoginIPRateThrottle(_BaseIPRateThrottle):
    """Throttle login attempts per client IP address."""

    scope = "login_ip"


class LoginEmailRateThrottle(_BaseNormalizedEmailRateThrottle):
    """Throttle login attempts per normalized email."""

    scope = "login_email"


class RegisterIPRateThrottle(_BaseIPRateThrottle):
    """Throttle registration attempts per client IP address."""

    scope = "register_ip"


class RegisterEmailRateThrottle(_BaseNormalizedEmailRateThrottle):
    """Throttle registration attempts per normalized email."""

    scope = "register_email"


class PasswordResetIPRateThrottle(_BaseIPRateThrottle):
    """Throttle password reset requests per client IP address."""

    scope = "password_reset_ip"


class PasswordResetEmailRateThrottle(_BaseNormalizedEmailRateThrottle):
    """Throttle password reset requests per normalized email."""

    scope = "password_reset_email"
