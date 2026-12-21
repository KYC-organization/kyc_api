"""Django AppConfig for the api_keys application."""

from typing import Any

from django.apps import AppConfig
from django.db import DEFAULT_DB_ALIAS, connections
from django.db.models.signals import post_migrate


def _seed_api_key_scopes_after_migrate(
    sender: AppConfig,
    using: str = DEFAULT_DB_ALIAS,
    **kwargs: Any,
) -> None:
    """Re-seed canonical APIKeyScope rows after migrate or Django flush."""
    from apps.api_keys.services.seed import seed_api_key_scopes

    existing_tables = set(connections[using].introspection.table_names())
    if "api_keys_apikeyscope" not in existing_tables:
        return
    seed_api_key_scopes(using=using)


class ApiKeysConfig(AppConfig):
    """Configuration for the api_keys SikaID application."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.api_keys"
    label = "api_keys"

    def ready(self) -> None:
        """Connect post_migrate hook and register company closure API key revoker (§10)."""
        # Enregistre l'extension drf-spectacular pour ApiKeyAuthentication.
        import apps.api_keys.openapi  # noqa: F401
        from apps.api_keys.services.lifecycle import revoke_all_company_api_keys_in_tx
        from apps.companies.services.governance import register_company_api_key_revoker

        register_company_api_key_revoker(revoke_all_company_api_keys_in_tx)
        post_migrate.connect(
            _seed_api_key_scopes_after_migrate,
            sender=self,
            dispatch_uid="api_keys_seed_scopes",
        )
