"""Data migration seeding the 4 canonical Phase 2 APIKeyScope records."""

from django.db import migrations

from apps.api_keys.services.seed import seed_api_key_scopes


def seed_scopes_forward(apps, schema_editor):
    """Idempotently seed canonical APIKeyScope records on migration."""
    seed_api_key_scopes(
        apps_registry=apps,
        using=schema_editor.connection.alias,
    )


class Migration(migrations.Migration):
    """Seed canonical APIKeyScope catalog."""

    dependencies = [
        ("api_keys", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(
            seed_scopes_forward,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
