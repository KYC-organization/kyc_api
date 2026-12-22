"""Migration de données ajoutant le scope B2B canonique usage:read."""

from django.db import migrations

from apps.api_keys.services.seed import seed_api_key_scopes


def seed_usage_scope_forward(apps, schema_editor):
    """Initialise de façon idempotente le scope canonique usage:read."""
    seed_api_key_scopes(
        apps_registry=apps,
        using=schema_editor.connection.alias,
    )


def seed_usage_scope_reverse(apps, schema_editor):
    """Retire le scope usage:read et ses affectations lors d'un rollback."""
    using = schema_editor.connection.alias
    scope_model = apps.get_model("api_keys", "APIKeyScope")
    assignment_model = apps.get_model("api_keys", "APIKeyScopeAssignment")

    scope = scope_model.objects.using(using).filter(code="usage:read").first()
    if scope is None:
        return
    assignment_model.objects.using(using).filter(scope=scope).delete()
    scope.delete()


class Migration(migrations.Migration):
    """Ajoute le scope B2B usage:read de manière idempotente et réversible."""

    dependencies = [
        ("api_keys", "0002_seed_scopes"),
    ]

    operations = [
        migrations.RunPython(
            seed_usage_scope_forward,
            reverse_code=seed_usage_scope_reverse,
        ),
    ]
