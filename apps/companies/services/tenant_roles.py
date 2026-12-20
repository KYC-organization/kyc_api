"""Creation of the 4 protected tenant system roles per company (§5.1, §5.2)."""

from dataclasses import dataclass

from apps.companies.models import (
    Company,
    PlatformPermission,
    RBACScope,
    Role,
    RolePermission,
)

# Phase 2 minimal read-only permission sets for Analyst and Viewer (documented in report):
# - Analyst: extended read-only visibility across company, members, roles, API keys, audit logs
#   (Phase 4 will extend Analyst with verification operational permissions).
# - Viewer: strict minimal read-only visibility (company profile and member directory only).
ANALYST_PERMISSION_CODES: frozenset[str] = frozenset(
    {
        "company.read",
        "members.read",
        "roles.read",
        "api_keys.read",
        "audit_logs.read",
    }
)
VIEWER_PERMISSION_CODES: frozenset[str] = frozenset(
    {
        "company.read",
        "members.read",
    }
)


@dataclass(frozen=True)
class TenantSystemRoleSpec:
    """Declarative specification of a protected per-company tenant system role."""

    code: str
    name: str
    description: str


TENANT_SYSTEM_ROLE_SPECS: tuple[TenantSystemRoleSpec, ...] = (
    TenantSystemRoleSpec(
        code="owner",
        name="Owner",
        description="Full company governance including ownership transfer and closure.",
    ),
    TenantSystemRoleSpec(
        code="admin",
        name="Admin",
        description="Operational tenant administration excluding owner-exclusive privileges.",
    ),
    TenantSystemRoleSpec(
        code="analyst",
        name="Analyst",
        description="Operational read-only access to company, team, roles, API keys, and audit.",
    ),
    TenantSystemRoleSpec(
        code="viewer",
        name="Viewer",
        description="Minimal read-only access to company profile and members.",
    ),
)


def _select_permissions_for_role(
    role_code: str,
    tenant_permissions: list[PlatformPermission],
) -> list[PlatformPermission]:
    """Select the exact tenant PlatformPermission instances belonging to a system role."""
    if role_code == "owner":
        return list(tenant_permissions)
    if role_code == "admin":
        return [perm for perm in tenant_permissions if not perm.is_owner_exclusive]
    if role_code == "analyst":
        return [perm for perm in tenant_permissions if perm.code in ANALYST_PERMISSION_CODES]
    if role_code == "viewer":
        return [perm for perm in tenant_permissions if perm.code in VIEWER_PERMISSION_CODES]
    raise ValueError(f"Unsupported tenant system role code: {role_code!r}.")


def create_tenant_system_roles(company: Company) -> dict[str, Role]:
    """Create the 4 protected system roles (owner, admin, analyst, viewer) and RolePermissions."""
    tenant_permissions = list(
        PlatformPermission.objects.filter(scope=RBACScope.TENANT, is_active=True).order_by("code")
    )
    available_codes = {perm.code for perm in tenant_permissions}
    required_codes = ANALYST_PERMISSION_CODES | VIEWER_PERMISSION_CODES
    missing_codes = required_codes - available_codes
    if missing_codes or not tenant_permissions:
        raise RuntimeError(
            f"Tenant PlatformPermission reference data incomplete; missing: {sorted(missing_codes)}"
        )

    roles_by_code: dict[str, Role] = {}
    role_permissions: list[RolePermission] = []

    for spec in TENANT_SYSTEM_ROLE_SPECS:
        role = Role.objects.create(
            company=company,
            scope=RBACScope.TENANT,
            name=spec.name,
            code=spec.code,
            description=spec.description,
            is_system=True,
            is_protected=True,
        )
        roles_by_code[spec.code] = role
        for permission in _select_permissions_for_role(spec.code, tenant_permissions):
            role_permissions.append(
                RolePermission(
                    role=role,
                    permission=permission,
                    scope=RBACScope.TENANT,
                )
            )

    RolePermission.objects.bulk_create(role_permissions)
    return roles_by_code
