"""Migration de données ajoutant dashboard.read, verifications.read et reports.export."""

from django.db import migrations

from apps.companies.services.seed import seed_rbac_reference_data

_DASHBOARD_PERMISSION_CODES: tuple[str, ...] = (
    "dashboard.read",
    "verifications.read",
    "reports.export",
)
# Mapping strict des rôles système : Viewer exclu partout ; reports.export réservé Owner/Admin.
_ROLE_PERMISSIONS_MAP: dict[str, tuple[str, ...]] = {
    "dashboard.read": ("owner", "admin", "analyst"),
    "verifications.read": ("owner", "admin", "analyst"),
    "reports.export": ("owner", "admin"),
}


def seed_dashboard_permissions_forward(apps, schema_editor):
    """Initialise les permissions Dashboard et les attache aux rôles système existants."""
    using = schema_editor.connection.alias
    seed_rbac_reference_data(apps_registry=apps, using=using)

    permission_model = apps.get_model("companies", "PlatformPermission")
    role_model = apps.get_model("companies", "Role")
    role_permission_model = apps.get_model("companies", "RolePermission")

    for perm_code, role_codes in _ROLE_PERMISSIONS_MAP.items():
        permission = (
            permission_model.objects.using(using)
            .filter(code=perm_code, scope="tenant")
            .first()
        )
        if permission is None:
            continue
        system_roles = role_model.objects.using(using).filter(
            scope="tenant",
            is_system=True,
            code__in=role_codes,
        )
        for role in system_roles:
            role_permission_model.objects.using(using).get_or_create(
                role=role,
                permission=permission,
                defaults={"scope": "tenant"},
            )


def seed_dashboard_permissions_reverse(apps, schema_editor):
    """Retire les permissions Dashboard des rôles et les supprime lors d'un rollback."""
    using = schema_editor.connection.alias
    permission_model = apps.get_model("companies", "PlatformPermission")
    role_permission_model = apps.get_model("companies", "RolePermission")

    permissions = permission_model.objects.using(using).filter(
        code__in=_DASHBOARD_PERMISSION_CODES,
        scope="tenant",
    )
    role_permission_model.objects.using(using).filter(permission__in=permissions).delete()
    permissions.delete()


class Migration(migrations.Migration):
    """Ajoute les permissions tenant du Dashboard client de manière idempotente et réversible."""

    dependencies = [
        ("companies", "0004_seed_usage_permission"),
    ]

    operations = [
        migrations.RunPython(
            seed_dashboard_permissions_forward,
            reverse_code=seed_dashboard_permissions_reverse,
        ),
    ]
