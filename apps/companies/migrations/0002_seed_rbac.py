"""Migration de données initialisant les PlatformPermissions et rôles internes protégés."""

from django.db import migrations

from apps.companies.services.seed import seed_rbac_reference_data


def seed_rbac_forward(apps, schema_editor):
    """Initialise de façon idempotente les données de référence RBAC lors de la migration."""
    seed_rbac_reference_data(
        apps_registry=apps,
        using=schema_editor.connection.alias,
    )


class Migration(migrations.Migration):
    """Initialise le catalogue PlatformPermission et les 3 rôles internes protégés."""

    dependencies = [
        ("companies", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(
            seed_rbac_forward,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
