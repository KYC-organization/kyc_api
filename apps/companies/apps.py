"""Configuration Django (AppConfig) de l'application companies."""

from typing import Any

from django.apps import AppConfig
from django.db import DEFAULT_DB_ALIAS, connections
from django.db.models.signals import post_migrate


def _seed_rbac_after_migrate(
    sender: AppConfig,
    using: str = DEFAULT_DB_ALIAS,
    **kwargs: Any,
) -> None:
    """Réinitialise les tables de référence RBAC après migrate ou flush (tests transaction=True)."""
    from apps.companies.services.seed import seed_rbac_reference_data

    existing_tables = set(connections[using].introspection.table_names())
    required_tables = {
        "companies_platformpermission",
        "companies_role",
        "companies_rolepermission",
    }
    if not required_tables.issubset(existing_tables):
        return
    seed_rbac_reference_data(using=using)


class CompaniesConfig(AppConfig):
    """Configuration de l'application companies de SikaID."""

    default_auto_field = "django.db.models.BigAutoField"
    name = "apps.companies"
    label = "companies"

    def ready(self) -> None:
        """Connecte le signal post_migrate et relie la politique MFA obligatoire à apps.users."""
        from config.auth_wiring import configure_auth_wiring

        configure_auth_wiring()
        post_migrate.connect(
            _seed_rbac_after_migrate,
            sender=self,
            dispatch_uid="companies_seed_rbac_reference_data",
        )
