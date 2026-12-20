"""Data migration seeding canonical PlatformPermissions and protected internal Roles."""

from django.db import migrations

from apps.companies.services.seed import seed_rbac_reference_data


def seed_rbac_forward(apps, schema_editor):
    """Idempotently seed canonical RBAC reference data on migration."""
    seed_rbac_reference_data(
        apps_registry=apps,
        using=schema_editor.connection.alias,
    )


class Migration(migrations.Migration):
    """Seed PlatformPermission catalog and the 3 protected internal roles."""

    dependencies = [
        ("companies", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(
            seed_rbac_forward,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
