"""Migration de données initialisant les 4 enregistrements canoniques APIKeyScope de phase 2."""

from django.db import migrations

from apps.api_keys.services.seed import seed_api_key_scopes


def seed_scopes_forward(apps, schema_editor):
    """Initialise de façon idempotente les enregistrements canoniques APIKeyScope."""
    seed_api_key_scopes(
        apps_registry=apps,
        using=schema_editor.connection.alias,
    )


class Migration(migrations.Migration):
    """Initialise le catalogue canonique APIKeyScope."""

    dependencies = [
        ("api_keys", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(
            seed_scopes_forward,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
