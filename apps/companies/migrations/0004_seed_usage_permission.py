"""Migration de données ajoutant usage.read aux rôles système existants (hors Viewer)."""

from django.db import migrations

from apps.companies.services.seed import seed_rbac_reference_data

_ROLES_WITH_USAGE_READ: tuple[str, ...] = ("owner", "admin", "analyst")


def seed_usage_permission_forward(apps, schema_editor):
    """Initialise usage.read et l'attache aux rôles système Owner, Admin et Analyst."""
    using = schema_editor.connection.alias
    seed_rbac_reference_data(apps_registry=apps, using=using)

    permission_model = apps.get_model("companies", "PlatformPermission")
    role_model = apps.get_model("companies", "Role")
    role_permission_model = apps.get_model("companies", "RolePermission")

    permission = (
        permission_model.objects.using(using)
        .filter(code="usage.read", scope="tenant")
        .first()
    )
    if permission is None:
        return

    system_roles = role_model.objects.using(using).filter(
        scope="tenant",
        is_system=True,
        code__in=_ROLES_WITH_USAGE_READ,
    )
    for role in system_roles:
        role_permission_model.objects.using(using).get_or_create(
            role=role,
            permission=permission,
            defaults={"scope": "tenant"},
        )


def seed_usage_permission_reverse(apps, schema_editor):
    """Retire usage.read des rôles et supprime la permission lors d'un rollback."""
    using = schema_editor.connection.alias
    permission_model = apps.get_model("companies", "PlatformPermission")
    role_permission_model = apps.get_model("companies", "RolePermission")

    permission = (
        permission_model.objects.using(using)
        .filter(code="usage.read", scope="tenant")
        .first()
    )
    if permission is None:
        return
    role_permission_model.objects.using(using).filter(permission=permission).delete()
    permission.delete()


class Migration(migrations.Migration):
    """Ajoute la permission tenant usage.read de manière idempotente et réversible."""

    dependencies = [
        ("companies", "0003_seed_webhook_permissions"),
    ]

    operations = [
        migrations.RunPython(
            seed_usage_permission_forward,
            reverse_code=seed_usage_permission_reverse,
        ),
    ]
