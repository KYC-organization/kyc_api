"""Initialisation idempotente des données RBAC pour PlatformPermission et rôles internes."""

from dataclasses import dataclass
from typing import Any

from django.apps import apps as django_apps
from django.db import DEFAULT_DB_ALIAS


@dataclass(frozen=True)
class PermissionSpec:
    """Spécification déclarative d'une PlatformPermission canonique."""

    code: str
    name: str
    scope: str
    is_owner_exclusive: bool = False
    description: str = ""


@dataclass(frozen=True)
class InternalRoleSpec:
    """Spécification déclarative d'un rôle interne SikaID protégé."""

    code: str
    name: str
    description: str
    permission_codes: tuple[str, ...]


TENANT_PERMISSION_SPECS: tuple[PermissionSpec, ...] = (
    PermissionSpec("company.read", "Read company profile", "tenant"),
    PermissionSpec(
        "company.applications.manage",
        "Manage company applications",
        "tenant",
    ),
    PermissionSpec(
        "company.transfer_ownership",
        "Transfer company ownership",
        "tenant",
        is_owner_exclusive=True,
    ),
    PermissionSpec(
        "company.close",
        "Close company account",
        "tenant",
        is_owner_exclusive=True,
    ),
    PermissionSpec("members.read", "Read company members", "tenant"),
    PermissionSpec("members.manage", "Manage company members", "tenant"),
    PermissionSpec(
        "members.assign_admin",
        "Assign or revoke Admin role",
        "tenant",
        is_owner_exclusive=True,
    ),
    PermissionSpec(
        "members.manage_owners",
        "Manage company Owners",
        "tenant",
        is_owner_exclusive=True,
    ),
    PermissionSpec("roles.read", "Read tenant roles", "tenant"),
    PermissionSpec("roles.manage", "Manage custom tenant roles", "tenant"),
    PermissionSpec("api_keys.read", "Read API keys", "tenant"),
    PermissionSpec("api_keys.manage", "Create, rotate, and revoke API keys", "tenant"),
    PermissionSpec("webhooks.read", "Read webhook endpoints and delivery history", "tenant"),
    PermissionSpec(
        "webhooks.manage",
        "Create, update, rotate, and delete webhook endpoints",
        "tenant",
    ),
    PermissionSpec("usage.read", "Read company usage records and aggregations", "tenant"),
    PermissionSpec("billing.read", "Read company billing plan, statements, and invoices", "tenant"),
    PermissionSpec("dashboard.read", "Read company dashboard summary", "tenant"),
    PermissionSpec(
        "verifications.read",
        "Read company verification history and details",
        "tenant",
    ),
    PermissionSpec(
        "reports.export",
        "Export dashboard verification and usage reports",
        "tenant",
    ),
    PermissionSpec("audit_logs.read", "Read tenant audit logs", "tenant"),
)

INTERNAL_PERMISSION_SPECS: tuple[PermissionSpec, ...] = (
    PermissionSpec("internal.companies.read", "Read all client companies", "internal"),
    PermissionSpec(
        "internal.companies.validate_onboarding",
        "Validate company onboarding to sandbox",
        "internal",
    ),
    PermissionSpec(
        "internal.companies.approve_production",
        "Approve company production upgrade",
        "internal",
    ),
    PermissionSpec(
        "internal.companies.manage_status",
        "Suspend, reactivate, or close companies",
        "internal",
    ),
    PermissionSpec("internal.staff.manage", "Manage SikaID internal staff roles", "internal"),
    PermissionSpec("internal.audit.read", "Read platform audit logs", "internal"),
    PermissionSpec("internal.overview.read", "Read platform overview metrics", "internal"),
    PermissionSpec("internal.support.read", "Read support diagnostics", "internal"),
    PermissionSpec(
        "internal.support.manage",
        "Create support notes and replay failed webhook deliveries",
        "internal",
    ),
    PermissionSpec(
        "internal.billing.read",
        "Read pricing plans, assignments, invoices, and payments",
        "internal",
    ),
    PermissionSpec(
        "internal.billing.manage",
        "Manage pricing plans, assignments, invoices, and manual payments",
        "internal",
    ),
)

ALL_PERMISSION_SPECS: tuple[PermissionSpec, ...] = (
    *TENANT_PERMISSION_SPECS,
    *INTERNAL_PERMISSION_SPECS,
)

INTERNAL_ROLE_SPECS: tuple[InternalRoleSpec, ...] = (
    InternalRoleSpec(
        code="internal_super_admin",
        name="Internal Super Admin",
        description="Full internal governance including internal staff management.",
        permission_codes=tuple(spec.code for spec in INTERNAL_PERMISSION_SPECS),
    ),
    InternalRoleSpec(
        code="internal_compliance_reviewer",
        name="Internal Compliance Reviewer",
        description="Reviews onboarding and production KYB applications and audit trails.",
        permission_codes=(
            "internal.companies.read",
            "internal.companies.validate_onboarding",
            "internal.companies.approve_production",
            "internal.audit.read",
            "internal.overview.read",
        ),
    ),
    InternalRoleSpec(
        code="internal_support",
        name="Internal Support",
        description="Internal support diagnostics, internal notes, and failed webhook replay.",
        permission_codes=(
            "internal.companies.read",
            "internal.audit.read",
            "internal.overview.read",
            "internal.support.read",
            "internal.support.manage",
        ),
    ),
)


def _seed_permissions(permission_model: Any, using: str) -> dict[str, Any]:
    """Insère ou met à jour toutes les lignes PlatformPermission tenant et internes."""
    permissions_by_code: dict[str, Any] = {}
    for spec in ALL_PERMISSION_SPECS:
        permission, _ = permission_model.objects.using(using).update_or_create(
            code=spec.code,
            defaults={
                "name": spec.name,
                "description": spec.description,
                "scope": spec.scope,
                "is_owner_exclusive": spec.is_owner_exclusive,
                "is_active": True,
            },
        )
        permissions_by_code[spec.code] = permission
    return permissions_by_code


def _seed_internal_roles(
    role_model: Any,
    role_permission_model: Any,
    permissions_by_code: dict[str, Any],
    using: str,
) -> None:
    """Insère ou met à jour les trois rôles internes protégés et leurs RolePermission exacts."""
    for role_spec in INTERNAL_ROLE_SPECS:
        role, _ = role_model.objects.using(using).update_or_create(
            company=None,
            code=role_spec.code,
            defaults={
                "scope": "internal",
                "name": role_spec.name,
                "description": role_spec.description,
                "is_system": True,
                "is_protected": True,
            },
        )
        expected_permission_ids = []
        for perm_code in role_spec.permission_codes:
            permission = permissions_by_code[perm_code]
            expected_permission_ids.append(permission.id)
            role_permission_model.objects.using(using).update_or_create(
                role=role,
                permission=permission,
                defaults={"scope": "internal"},
            )
        role_permission_model.objects.using(using).filter(role=role).exclude(
            permission_id__in=expected_permission_ids
        ).delete()


def seed_rbac_reference_data(
    apps_registry: Any = None,
    using: str = DEFAULT_DB_ALIAS,
) -> None:
    """Initialise de façon idempotente PlatformPermissions et rôles internes protégés.

    Les rôles système tenant par entreprise (owner, admin, analyst, viewer) ne sont
    volontairement PAS créés ici ; ils sont provisionnés par entreprise à l'onboarding (Étape 7).
    """
    registry = apps_registry or django_apps
    permission_model = registry.get_model("companies", "PlatformPermission")
    role_model = registry.get_model("companies", "Role")
    role_permission_model = registry.get_model("companies", "RolePermission")

    permissions_by_code = _seed_permissions(permission_model, using)
    _seed_internal_roles(role_model, role_permission_model, permissions_by_code, using)
