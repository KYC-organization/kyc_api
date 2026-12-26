"""Migration de données ajoutant internal.overview.read et internal.support.manage."""

from django.db import migrations

from apps.companies.services.seed import seed_rbac_reference_data

_NEW_INTERNAL_CODES: tuple[str, ...] = (
    "internal.overview.read",
    "internal.support.manage",
)


def seed_internal_admin_permissions_forward(apps, schema_editor):
    """Synchronise les nouvelles permissions et la matrice des rôles internes."""
    using = schema_editor.connection.alias
    seed_rbac_reference_data(apps_registry=apps, using=using)


def seed_internal_admin_permissions_reverse(apps, schema_editor):
    """Supprime les deux permissions Phase 10 et leurs associations lors d'un rollback."""
    using = schema_editor.connection.alias
    permission_model = apps.get_model("companies", "PlatformPermission")
    role_permission_model = apps.get_model("companies", "RolePermission")

    permissions = permission_model.objects.using(using).filter(
        code__in=_NEW_INTERNAL_CODES,
        scope="internal",
    )
    role_permission_model.objects.using(using).filter(permission__in=permissions).delete()
    permissions.delete()


class Migration(migrations.Migration):
    """Ajoute de façon idempotente et réversible les permissions RBAC Phase 10."""

    dependencies = [
        ("companies", "0006_seed_billing_permissions"),
    ]

    operations = [
        migrations.RunPython(
            seed_internal_admin_permissions_forward,
            reverse_code=seed_internal_admin_permissions_reverse,
        ),
    ]
