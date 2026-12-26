"""Extension OpenAPI (drf-spectacular) pour le cookie pré-authentification MFA."""

from typing import Any

from django.conf import settings
from drf_spectacular.extensions import OpenApiAuthenticationExtension


class PreAuthCookieAuthenticationScheme(OpenApiAuthenticationExtension):
    """Déclare le schéma de sécurité cookie sikaid_preauth dans OpenAPI."""

    target_class = "apps.users.authentication.PreAuthCookieAuthentication"
    name = "PreAuthCookieAuth"

    def get_security_definition(self, auto_schema: Any) -> dict[str, Any]:
        """Retourne la définition OpenAPI 3 pour le cookie HttpOnly pré-auth."""
        return {
            "type": "apiKey",
            "in": "cookie",
            "name": getattr(settings, "PREAUTH_COOKIE_NAME", "sikaid_preauth"),
            "description": (
                "Cookie HttpOnly temporaire émis après validation du mot de passe "
                "lorsqu'un challenge MFA (`mfa_verify` ou `mfa_enrollment`) est requis, "
                "accompagné de l'en-tête `X-CSRFToken`."
            ),
        }
