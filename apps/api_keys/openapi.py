"""Extension OpenAPI (drf-spectacular) pour l'authentification B2B par clé API."""

from typing import Any

from drf_spectacular.extensions import OpenApiAuthenticationExtension


class ApiKeyAuthenticationScheme(OpenApiAuthenticationExtension):
    """Déclare le schéma de sécurité Authorization: Api-Key <secret> dans OpenAPI."""

    target_class = "apps.api_keys.authentication.ApiKeyAuthentication"
    name = "ApiKeyAuth"

    def get_security_definition(self, auto_schema: Any) -> dict[str, Any]:
        """Retourne la définition OpenAPI 3 pour l'en-tête Authorization Api-Key."""
        return {
            "type": "apiKey",
            "in": "header",
            "name": "Authorization",
            "description": (
                "Authentification machine-à-machine par clé API B2B. "
                "Format attendu : `Authorization: Api-Key <secret>`."
            ),
        }
