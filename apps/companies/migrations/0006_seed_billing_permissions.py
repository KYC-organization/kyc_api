"""Migration de données ajoutant billing.read (tenant) et internal.billing.* (interne)."""

from django.db import migrations

from apps.companies.services.seed import seed_rbac_reference_data

_TENANT_BILLING_CODE = "billing.read"
_INTERNAL_BILLING_CODES: tuple[str, ...] = (
    "internal.billing.read",
    "internal.billing.manage",
)
# Règles strictes : billing.read réservé à owner et admin (analyst et viewer exclus).
_TENANT_BILLING_ROLES: tuple[str, ...] = ("owner", "admin")


def seed_billing_permissions_forward(apps, schema_editor):
    """Initialise les permissions billing et attache billing.read à owner/admin existants."""
    using = schema_editor.connection.alias
    seed_rbac_reference_data(apps_registry=apps, using=using)

    permission_model = apps.get_model("companies", "PlatformPermission")
    role_model = apps.get_model("companies", "Role")
    role_permission_model = apps.get_model("companies", "RolePermission")

    permission = (
        permission_model.objects.using(using)
        .filter(code=_TENANT_BILLING_CODE, scope="tenant")
        .first()
    )
    if permission is None:
        return
    system_roles = role_model.objects.using(using).filter(
        scope="tenant",
        is_system=True,
        code__in=_TENANT_BILLING_ROLES,
    )
    for role in system_roles:
        role_permission_model.objects.using(using).get_or_create(
            role=role,
            permission=permission,
            defaults={"scope": "tenant"},
        )


def seed_billing_permissions_reverse(apps, schema_editor):
    """Retire et supprime les permissions billing lors d'un rollback."""
    using = schema_editor.connection.alias
    permission_model = apps.get_model("companies", "PlatformPermission")
    role_permission_model = apps.get_model("companies", "RolePermission")

    permissions = permission_model.objects.using(using).filter(
        code__in=(_TENANT_BILLING_CODE, *_INTERNAL_BILLING_CODES),
    )
    role_permission_model.objects.using(using).filter(permission__in=permissions).delete()
    permissions.delete()


class Migration(migrations.Migration):
    """Ajoute les permissions RBAC de facturation de manière idempotente et réversible."""

    dependencies = [
        ("companies", "0005_seed_dashboard_permissions"),
    ]

    operations = [
        migrations.RunPython(
            seed_billing_permissions_forward,
            reverse_code=seed_billing_permissions_reverse,
        ),
    ]
