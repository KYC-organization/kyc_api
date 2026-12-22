"""Limitation de débit DRF indexée par identifiant de clé API B2B."""

from typing import Any

from rest_framework.request import Request
from rest_framework.settings import api_settings
from rest_framework.throttling import SimpleRateThrottle

from apps.api_keys.models import APIKey


class _BaseAPIKeyRateThrottle(SimpleRateThrottle):
    """Classe de base appliquant une limite de débit par UUID de clé API.

    Note sécurité : l'indexation par api_key.id évite d'exposer le secret ou le préfixe
    dans le cache. En contrepartie, une rotation ou la création de plusieurs clés actives
    pour la même entreprise attribue un compteur distinct à chaque clé.
    """

    def get_rate(self) -> str | None:
        """Lit dynamiquement le taux configuré dans REST_FRAMEWORK['DEFAULT_THROTTLE_RATES']."""
        if not self.scope:
            return None
        rates = api_settings.DEFAULT_THROTTLE_RATES or {}
        return rates.get(self.scope)

    def get_cache_key(self, request: Request, view: Any) -> str | None:
        """Construit la clé de cache à partir de request.api_key.id uniquement."""
        api_key = getattr(request, "api_key", None)
        if not isinstance(api_key, APIKey):
            return None
        return self.cache_format % {
            "scope": self.scope,
            "ident": str(api_key.id),
        }


class VerificationCreateAPIKeyThrottle(_BaseAPIKeyRateThrottle):
    """Limite de débit sur POST /api/v1/verifications par clé API."""

    scope = "verifications_create"


class VerificationReadAPIKeyThrottle(_BaseAPIKeyRateThrottle):
    """Limite de débit sur GET /api/v1/verifications et détail par clé API."""

    scope = "verifications_read"
