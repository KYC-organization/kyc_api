"""PostgreSQL 16 tests for apps.companies models, constraints, composite FKs, and RBAC seed."""

import uuid
from datetime import timedelta

import pytest
from django.db import IntegrityError, connection, transaction
from django.db.models.deletion import ProtectedError, RestrictedError
from django.utils import timezone

from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Invitation,
    InvitationStatus,
    Membership,
    MembershipStatus,
    PlatformPermission,
    RBACScope,
    Role,
    RolePermission,
)
from apps.companies.services.seed import seed_rbac_reference_data
from apps.users.models import User


def _create_user(prefix: str = "user") -> User:
    """Create a persisted User with a unique normalized email."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@example.com",
        password="ValidTestPassword123!",
    )


def _create_company(prefix: str = "company") -> Company:
    """Create a persisted Company with a unique slug."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Company {prefix} {suffix}",
        slug=f"{prefix}-{suffix}",
    )


def _create_tenant_role(
    company: Company,
    *,
    name: str = "Custom Role",
    code: str | None = None,
    is_system: bool = False,
    is_protected: bool = False,
) -> Role:
    """Create a tenant-scoped Role belonging to the given Company."""
    return Role.objects.create(
        company=company,
        scope=RBACScope.TENANT,
        name=name,
        code=code,
        is_system=is_system,
        is_protected=is_protected,
    )


def _create_invitation(
    company: Company,
    role: Role,
    *,
    email: str = "invitee@example.com",
    status: str = InvitationStatus.PENDING,
) -> Invitation:
    """Create an Invitation with a unique SHA-256-sized token hash."""
    return Invitation.objects.create(
        company=company,
        role=role,
        email=email,
        token_hash=uuid.uuid4().hex + uuid.uuid4().hex,
        status=status,
        expires_at=timezone.now() + timedelta(days=7),
    )


def _assert_seeded_rbac_counts() -> None:
    """Assert canonical PlatformPermission and protected internal Role counts."""
    assert PlatformPermission.objects.filter(scope=RBACScope.TENANT).count() == 13
    assert PlatformPermission.objects.filter(scope=RBACScope.INTERNAL).count() == 7
    assert PlatformPermission.objects.count() == 20
    assert Role.objects.filter(scope=RBACScope.INTERNAL, company__isnull=True).count() == 3
    assert RolePermission.objects.filter(scope=RBACScope.INTERNAL).count() == 14


# ---------------------------------------------------------------------------
# §2.4 Constraints — CompanyApplication
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_company_application_open_uniqueness_constraint() -> None:
    """A company can have at most one open application, plus historical closed ones."""
    company = _create_company("app")
    CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.ONBOARDING,
        status=CompanyApplicationStatus.APPROVED,
    )
    CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.PRODUCTION_UPGRADE,
        status=CompanyApplicationStatus.SUBMITTED,
    )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            CompanyApplication.objects.create(
                company=company,
                application_type=CompanyApplicationType.KYB_RENEWAL,
                status=CompanyApplicationStatus.DRAFT,
            )


# ---------------------------------------------------------------------------
# §2.4 Constraints — PlatformPermission
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_platform_permission_owner_exclusive_tenant_only_constraint() -> None:
    """Owner-exclusive permissions are allowed for tenant scope and rejected for internal scope."""
    valid_perm = PlatformPermission.objects.create(
        code="custom.tenant.owner_only",
        name="Tenant owner-only permission",
        scope=RBACScope.TENANT,
        is_owner_exclusive=True,
    )
    assert valid_perm.is_owner_exclusive is True

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            PlatformPermission.objects.create(
                code="custom.internal.invalid_owner_only",
                name="Invalid internal owner-only permission",
                scope=RBACScope.INTERNAL,
                is_owner_exclusive=True,
            )


# ---------------------------------------------------------------------------
# §2.4 Constraints — Role & RolePermission
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_role_scope_company_consistency_constraint() -> None:
    """Tenant roles require a company; internal roles must have company=None."""
    company = _create_company("role-scope")
    valid_tenant = _create_tenant_role(company, name="Auditor")
    assert valid_tenant.company_id == company.id

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Role.objects.create(company=None, scope=RBACScope.TENANT, name="Orphan Tenant")

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Role.objects.create(company=company, scope=RBACScope.INTERNAL, name="Scoped Internal")


@pytest.mark.django_db
def test_role_company_name_lower_uniqueness_constraint() -> None:
    """Role names are case-insensitively unique per company, but reusable across companies."""
    company_a = _create_company("name-a")
    company_b = _create_company("name-b")
    _create_tenant_role(company_a, name="Compliance Ops")
    _create_tenant_role(company_b, name="compliance ops")

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_tenant_role(company_a, name="COMPLIANCE OPS")


@pytest.mark.django_db
def test_role_company_code_and_internal_code_uniqueness_constraints() -> None:
    """Non-null codes are unique per company (tenant) or globally (internal); null codes repeat."""
    company = _create_company("codes")
    _create_tenant_role(company, name="Custom One", code=None)
    _create_tenant_role(company, name="Custom Two", code=None)
    _create_tenant_role(company, name="Owner", code="owner", is_system=True, is_protected=True)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_tenant_role(company, name="Duplicate Owner", code="owner")

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Role.objects.create(
                company=None,
                scope=RBACScope.INTERNAL,
                code="internal_support",
                name="Duplicate Internal Support",
            )


@pytest.mark.django_db
def test_role_permission_unique_constraint() -> None:
    """A RolePermission pair (role, permission) cannot be duplicated."""
    company = _create_company("rp-uniq")
    role = _create_tenant_role(company, name="Reader")
    perm = PlatformPermission.objects.get(code="company.read")
    RolePermission.objects.create(role=role, permission=perm, scope=RBACScope.TENANT)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            RolePermission.objects.create(role=role, permission=perm, scope=RBACScope.TENANT)


# ---------------------------------------------------------------------------
# §2.4 Constraints — Membership
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_membership_user_company_uniqueness_and_removed_at_constraint() -> None:
    """Enforce (user, company) uniqueness and bidirectional removed_at consistency."""
    user = _create_user("member")
    company = _create_company("membership")
    role = _create_tenant_role(company, name="Analyst", code="analyst")

    membership = Membership.objects.create(user=user, company=company, role=role)
    assert membership.removed_at is None

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Membership.objects.create(user=user, company=company, role=role)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Membership.objects.filter(pk=membership.pk).update(
                status=MembershipStatus.REMOVED,
                removed_at=None,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Membership.objects.filter(pk=membership.pk).update(
                status=MembershipStatus.ACTIVE,
                removed_at=timezone.now(),
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Membership.objects.filter(pk=membership.pk).update(
                status=MembershipStatus.SUSPENDED,
                removed_at=timezone.now(),
            )

    Membership.objects.filter(pk=membership.pk).update(
        status=MembershipStatus.REMOVED,
        removed_at=timezone.now(),
    )
    membership.refresh_from_db()
    assert membership.status == MembershipStatus.REMOVED
    assert membership.removed_at is not None


# ---------------------------------------------------------------------------
# §2.4 Constraints — Invitation
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_invitation_email_lowercase_and_pending_uniqueness_constraints() -> None:
    """Invitation normalizes email, enforces DB lowercase, and blocks duplicate pending invites."""
    company = _create_company("invite")
    role = _create_tenant_role(company, name="Viewer", code="viewer")

    revoked_inv = _create_invitation(
        company,
        role,
        email="  Alice.Doe@Example.COM ",
        status=InvitationStatus.REVOKED,
    )
    assert revoked_inv.email == "alice.doe@example.com"

    pending_inv = _create_invitation(
        company,
        role,
        email="alice.doe@example.com",
        status=InvitationStatus.PENDING,
    )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_invitation(
                company,
                role,
                email="ALICE.DOE@EXAMPLE.COM",
                status=InvitationStatus.PENDING,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Invitation.objects.filter(pk=pending_inv.pk).update(email="UPPER@Example.COM")


# ---------------------------------------------------------------------------
# §2.4 Constraints — InternalRoleAssignment
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_internal_role_assignment_constraints() -> None:
    """Enforce internal scope, valid status, single non-revoked assignment, and lifecycle fields."""
    user = _create_user("staff")
    support_role = Role.objects.get(code="internal_support", company__isnull=True)
    reviewer_role = Role.objects.get(code="internal_compliance_reviewer", company__isnull=True)
    now = timezone.now()

    revoked = InternalRoleAssignment.objects.create(
        user=user,
        role=support_role,
        status=InternalRoleAssignmentStatus.REVOKED,
        revoked_at=now,
    )
    active = InternalRoleAssignment.objects.create(
        user=user,
        role=reviewer_role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )
    assert revoked.status == InternalRoleAssignmentStatus.REVOKED

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            InternalRoleAssignment.objects.create(
                user=user,
                role=support_role,
                status=InternalRoleAssignmentStatus.SUSPENDED,
                suspended_at=now,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            InternalRoleAssignment.objects.filter(pk=active.pk).update(role_scope=RBACScope.TENANT)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            InternalRoleAssignment.objects.filter(pk=active.pk).update(status="invalid_status")

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            InternalRoleAssignment.objects.filter(pk=active.pk).update(suspended_at=now)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            InternalRoleAssignment.objects.filter(pk=active.pk).update(
                status=InternalRoleAssignmentStatus.SUSPENDED,
                suspended_at=None,
            )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            InternalRoleAssignment.objects.filter(pk=active.pk).update(
                status=InternalRoleAssignmentStatus.REVOKED,
                revoked_at=None,
            )

    InternalRoleAssignment.objects.filter(pk=active.pk).update(
        status=InternalRoleAssignmentStatus.SUSPENDED,
        suspended_at=now,
    )
    active.refresh_from_db()
    assert active.status == InternalRoleAssignmentStatus.SUSPENDED


# ---------------------------------------------------------------------------
# §2.5 Composite Foreign Keys (#1 to #5)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_composite_fk_1_membership_role_company_isolation_and_delete_guard() -> None:
    """FK #1 blocks cross-company/internal roles in Membership and direct Role deletion."""
    user = _create_user("fk1")
    company_a = _create_company("fk1-a")
    company_b = _create_company("fk1-b")
    role_a = _create_tenant_role(company_a, name="Role A")
    role_b = _create_tenant_role(company_b, name="Role B")
    internal_role = Role.objects.get(code="internal_support", company__isnull=True)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Membership.objects.create(user=user, company=company_a, role=role_b)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            Membership.objects.create(user=user, company=company_a, role=internal_role)

    Membership.objects.create(user=user, company=company_a, role=role_a)

    with pytest.raises(RestrictedError):
        role_a.delete()

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM companies_role WHERE id = %s", [role_a.id])


@pytest.mark.django_db
def test_composite_fk_2_invitation_role_company_isolation_and_delete_guard() -> None:
    """FK #2 blocks cross-company roles in Invitation and direct Role deletion."""
    company_a = _create_company("fk2-a")
    company_b = _create_company("fk2-b")
    role_a = _create_tenant_role(company_a, name="Inv Role A")
    role_b = _create_tenant_role(company_b, name="Inv Role B")

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_invitation(company_a, role_b, email="cross@example.com")

    _create_invitation(company_a, role_a, email="valid@example.com")

    with pytest.raises(RestrictedError):
        role_a.delete()

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM companies_role WHERE id = %s", [role_a.id])


@pytest.mark.django_db
def test_composite_fk_3_internal_assignment_role_scope_and_mutation_guard() -> None:
    """FK #3 blocks tenant roles in InternalRoleAssignment, deletion, and Role.scope mutation."""
    user = _create_user("fk3")
    company = _create_company("fk3")
    tenant_role = _create_tenant_role(company, name="Tenant Role")
    internal_role = Role.objects.get(code="internal_support", company__isnull=True)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            InternalRoleAssignment.objects.create(user=user, role=tenant_role)

    InternalRoleAssignment.objects.create(user=user, role=internal_role)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("DELETE FROM companies_role WHERE id = %s", [internal_role.id])

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE companies_role SET scope = %s, company_id = %s WHERE id = %s",
                    [RBACScope.TENANT, company.id, internal_role.id],
                )


@pytest.mark.django_db
def test_composite_fk_4_role_permission_role_scope_and_cascade_delete() -> None:
    """FK #4 blocks scope mismatch and Role.scope mutation, and cascades unassigned Role delete."""
    company = _create_company("fk4")
    tenant_role = _create_tenant_role(company, name="Custom Cascade")
    tenant_role_sql = _create_tenant_role(company, name="Custom SQL Cascade")
    tenant_perm = PlatformPermission.objects.get(code="company.read")
    internal_perm = PlatformPermission.objects.get(code="internal.companies.read")

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            RolePermission.objects.create(
                role=tenant_role,
                permission=internal_perm,
                scope=RBACScope.INTERNAL,
            )

    rp_orm = RolePermission.objects.create(
        role=tenant_role,
        permission=tenant_perm,
        scope=RBACScope.TENANT,
    )
    rp_sql = RolePermission.objects.create(
        role=tenant_role_sql,
        permission=tenant_perm,
        scope=RBACScope.TENANT,
    )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE companies_role SET scope = %s, company_id = NULL WHERE id = %s",
                    [RBACScope.INTERNAL, tenant_role.id],
                )

    tenant_role.delete()
    assert not RolePermission.objects.filter(pk=rp_orm.pk).exists()

    with connection.cursor() as cursor:
        cursor.execute("DELETE FROM companies_role WHERE id = %s", [tenant_role_sql.id])
    assert not RolePermission.objects.filter(pk=rp_sql.pk).exists()


@pytest.mark.django_db
def test_composite_fk_5_role_permission_permission_scope_and_delete_guard() -> None:
    """FK #5 blocks permission/scope mismatch, permission deletion, and scope mutation."""
    company = _create_company("fk5")
    tenant_role = _create_tenant_role(company, name="Scoped Role")
    internal_perm = PlatformPermission.objects.get(code="internal.audit.read")
    tenant_perm = PlatformPermission.objects.get(code="audit_logs.read")

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            RolePermission.objects.create(
                role=tenant_role,
                permission=internal_perm,
                scope=RBACScope.TENANT,
            )

    RolePermission.objects.create(role=tenant_role, permission=tenant_perm, scope=RBACScope.TENANT)

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    "DELETE FROM companies_platformpermission WHERE id = %s",
                    [tenant_perm.id],
                )

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute(
                    "UPDATE companies_platformpermission SET scope = %s WHERE id = %s",
                    [RBACScope.INTERNAL, tenant_perm.id],
                )


@pytest.mark.django_db
def test_company_delete_without_application_succeeds_in_orm_and_ordered_sql() -> None:
    """Company delete without application works in ORM and ordered SQL; PROTECT blocks with app."""
    user = _create_user("co-del")

    # 1. ORM delete without CompanyApplication (with Membership, Invitation, Role, RolePermission).
    company_orm = _create_company("orm-del")
    role_orm = _create_tenant_role(company_orm, name="Owner", code="owner")
    perm = PlatformPermission.objects.get(code="company.read")
    RolePermission.objects.create(role=role_orm, permission=perm, scope=RBACScope.TENANT)
    Membership.objects.create(user=user, company=company_orm, role=role_orm)
    _create_invitation(company_orm, role_orm, email="orm-del@example.com")

    company_orm.delete()
    assert not Company.objects.filter(pk=company_orm.pk).exists()

    # 2. Ordered raw SQL delete without CompanyApplication.
    company_sql = _create_company("sql-del")
    role_sql = _create_tenant_role(company_sql, name="Owner", code="owner")
    RolePermission.objects.create(role=role_sql, permission=perm, scope=RBACScope.TENANT)
    Membership.objects.create(user=user, company=company_sql, role=role_sql)
    _create_invitation(company_sql, role_sql, email="sql-del@example.com")

    with connection.cursor() as cursor:
        cursor.execute("DELETE FROM companies_membership WHERE company_id = %s", [company_sql.id])
        cursor.execute("DELETE FROM companies_invitation WHERE company_id = %s", [company_sql.id])
        cursor.execute("DELETE FROM companies_role WHERE company_id = %s", [company_sql.id])
        cursor.execute("DELETE FROM companies_company WHERE id = %s", [company_sql.id])
    assert not Company.objects.filter(pk=company_sql.pk).exists()

    # 3. Company WITH CompanyApplication is protected by on_delete=PROTECT.
    company_protected = _create_company("protected")
    CompanyApplication.objects.create(
        company=company_protected,
        application_type=CompanyApplicationType.ONBOARDING,
    )
    with pytest.raises(ProtectedError):
        company_protected.delete()

    # 4. Company WITH Verification is protected by on_delete=PROTECT (ORM + raw SQL).
    from apps.api_keys.models import APIKeyEnvironment
    from apps.verifications.models import Verification, VerificationMode

    company_with_verif = _create_company("protected-verif")
    now = timezone.now()
    Verification.objects.create(
        company=company_with_verif,
        environment=APIKeyEnvironment.SANDBOX,
        api_key_id=uuid.uuid4(),
        mode=VerificationMode.EXTRACTION,
        created_at=now,
        expires_at=now + timedelta(days=30),
    )
    with pytest.raises(ProtectedError):
        company_with_verif.delete()

    with pytest.raises(IntegrityError):
        with transaction.atomic():
            with connection.cursor() as cursor:
                cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
                cursor.execute(
                    "DELETE FROM companies_company WHERE id = %s",
                    [company_with_verif.id],
                )


# ---------------------------------------------------------------------------
# §5.1, §5.3, §11 — Idempotent Seed & Survival across transaction=True tests
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_seed_rbac_reference_data_is_idempotent_and_matches_catalog() -> None:
    """Calling seed_rbac_reference_data twice yields identical counts and exact §5.1/§5.3 sets."""
    seed_rbac_reference_data()
    seed_rbac_reference_data()
    _assert_seeded_rbac_counts()

    # Tenant per-company roles are NOT seeded globally.
    assert Role.objects.filter(scope=RBACScope.TENANT).count() == 0

    owner_exclusive_perms = list(
        PlatformPermission.objects.filter(is_owner_exclusive=True).values_list("code", "scope")
    )
    assert set(owner_exclusive_perms) == {
        ("company.transfer_ownership", RBACScope.TENANT),
        ("company.close", RBACScope.TENANT),
        ("members.assign_admin", RBACScope.TENANT),
        ("members.manage_owners", RBACScope.TENANT),
    }

    expected_internal_roles = {
        "internal_super_admin": {
            "internal.companies.read",
            "internal.companies.validate_onboarding",
            "internal.companies.approve_production",
            "internal.companies.manage_status",
            "internal.staff.manage",
            "internal.audit.read",
            "internal.support.read",
        },
        "internal_compliance_reviewer": {
            "internal.companies.read",
            "internal.companies.validate_onboarding",
            "internal.companies.approve_production",
            "internal.audit.read",
        },
        "internal_support": {
            "internal.companies.read",
            "internal.audit.read",
            "internal.support.read",
        },
    }
    for role_code, expected_perm_codes in expected_internal_roles.items():
        role = Role.objects.get(code=role_code, company__isnull=True)
        assert role.scope == RBACScope.INTERNAL
        assert role.is_system is True
        assert role.is_protected is True
        actual_perm_codes = set(
            role.role_permissions.values_list("permission__code", flat=True)
        )
        assert actual_perm_codes == expected_perm_codes


@pytest.mark.django_db(transaction=True)
def test_seed_available_in_first_transactional_test() -> None:
    """First transaction=True test sees seeded RBAC data and triggers flush at teardown."""
    _assert_seeded_rbac_counts()
    _create_company("tx-flush-1")


@pytest.mark.django_db(transaction=True)
def test_seed_survives_previous_transactional_test_flush() -> None:
    """Second transaction=True test still sees seeded RBAC data after previous test's flush."""
    _assert_seeded_rbac_counts()


@pytest.mark.django_db
def test_seed_survives_in_standard_test_after_transactional_flush() -> None:
    """A standard django_db test immediately following transaction=True still sees seeded data."""
    _assert_seeded_rbac_counts()
