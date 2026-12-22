"""Classes de throttle DRF protégeant les endpoints publics par IP et email normalisé."""

from typing import Any

from rest_framework.request import Request
from rest_framework.throttling import SimpleRateThrottle

from apps.users.models import normalize_email_address
from apps.users.services.auth import hash_email_for_audit


class _BaseIPRateThrottle(SimpleRateThrottle):
    """Throttle de base indexé par adresse IP cliente."""

    def get_cache_key(self, request: Request, view: Any) -> str | None:
        """Indexe la limite de débit par adresse IP cliente."""
        ident = self.get_ident(request)
        if not ident:
            return None
        return self.cache_format % {"scope": self.scope, "ident": ident}


class _BaseNormalizedEmailRateThrottle(SimpleRateThrottle):
    """Throttle de base indexé par SHA-256 de l'email normalisé (jamais l'email en clair)."""

    def get_cache_key(self, request: Request, view: Any) -> str | None:
        """Indexe la limite de débit par SHA-256 de l'email normalisé s'il est fourni."""
        raw_email = request.data.get("email")
        if not isinstance(raw_email, str) or not raw_email.strip():
            return None
        normalized = normalize_email_address(raw_email)
        return self.cache_format % {
            "scope": self.scope,
            "ident": hash_email_for_audit(normalized),
        }


class LoginIPRateThrottle(_BaseIPRateThrottle):
    """Limite les tentatives de connexion par adresse IP cliente."""

    scope = "login_ip"


class LoginEmailRateThrottle(_BaseNormalizedEmailRateThrottle):
    """Limite les tentatives de connexion par email normalisé."""

    scope = "login_email"


class RegisterIPRateThrottle(_BaseIPRateThrottle):
    """Limite les tentatives d'inscription par adresse IP cliente."""

    scope = "register_ip"


class RegisterEmailRateThrottle(_BaseNormalizedEmailRateThrottle):
    """Limite les tentatives d'inscription par email normalisé."""

    scope = "register_email"


class PasswordResetIPRateThrottle(_BaseIPRateThrottle):
    """Limite les demandes de réinitialisation de mot de passe par adresse IP cliente."""

    scope = "password_reset_ip"


class PasswordResetEmailRateThrottle(_BaseNormalizedEmailRateThrottle):
    """Limite les demandes de réinitialisation de mot de passe par email normalisé."""

    scope = "password_reset_email"
