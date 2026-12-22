"""Migration de données ajoutant webhooks.read et webhooks.manage aux rôles système existants."""

from django.db import migrations

from apps.companies.services.seed import seed_rbac_reference_data

_ROLE_WEBHOOK_PERMISSIONS: dict[str, tuple[str, ...]] = {
    "owner": ("webhooks.read", "webhooks.manage"),
    "admin": ("webhooks.read", "webhooks.manage"),
    "analyst": ("webhooks.read",),
}


def seed_webhook_permissions_forward(apps, schema_editor):
    """Initialise webhooks.read/manage et les rattache aux rôles système existants (hors Viewer)."""
    using = schema_editor.connection.alias
    seed_rbac_reference_data(apps_registry=apps, using=using)

    permission_model = apps.get_model("companies", "PlatformPermission")
    role_model = apps.get_model("companies", "Role")
    role_permission_model = apps.get_model("companies", "RolePermission")

    permissions_by_code = {
        perm.code: perm
        for perm in permission_model.objects.using(using).filter(
            code__in=("webhooks.read", "webhooks.manage"),
            scope="tenant",
        )
    }
    system_roles = role_model.objects.using(using).filter(
        scope="tenant",
        is_system=True,
        code__in=tuple(_ROLE_WEBHOOK_PERMISSIONS.keys()),
    )
    for role in system_roles:
        for perm_code in _ROLE_WEBHOOK_PERMISSIONS[role.code]:
            permission = permissions_by_code.get(perm_code)
            if permission is None:
                continue
            role_permission_model.objects.using(using).get_or_create(
                role=role,
                permission=permission,
                defaults={"scope": "tenant"},
            )


class Migration(migrations.Migration):
    """Ajoute les permissions tenant webhooks.read et webhooks.manage de manière idempotente."""

    dependencies = [
        ("companies", "0002_seed_rbac"),
    ]

    operations = [
        migrations.RunPython(
            seed_webhook_permissions_forward,
            reverse_code=migrations.RunPython.noop,
        ),
    ]
