"""Tests des endpoints de bootstrap SPA : GET /api/v1/auth/me et GET /api/v1/internal/me."""

import json
import uuid

import pyotp
import pytest
from django.utils import timezone
from rest_framework import status
from rest_framework.test import APIClient

from apps.companies.internal_permissions import get_internal_role_permission_codes
from apps.companies.models import (
    Company,
    CompanyStatus,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Membership,
    MembershipStatus,
    PlatformPermission,
    RBACScope,
    Role,
    RolePermission,
)
from apps.companies.permissions import get_role_permission_codes
from apps.companies.services.seed import seed_rbac_reference_data
from apps.companies.services.tenant_roles import VIEWER_PERMISSION_CODES, create_tenant_system_roles
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa import encrypt_totp_secret, generate_totp_secret


def _create_user(prefix: str, *, password: str = "StrongPass!2026") -> User:
    """Crée un utilisateur actif avec email vérifié et adresse unique."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password=password,
        is_active=True,
        is_email_verified=True,
    )


def _enable_mfa(user: User) -> str:
    """Active la MFA TOTP sur l'utilisateur et retourne le secret en clair."""
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )
    return secret


def _login_session_client(
    user: User,
    *,
    password: str = "StrongPass!2026",
    totp_secret: str | None = None,
) -> APIClient:
    """Ouvre une session Django authentifiée via /login et /mfa/verify si MFA fournie."""
    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        data={"email": user.email, "password": password},
        format="json",
    )
    assert login_resp.status_code == status.HTTP_200_OK
    if totp_secret is not None:
        verify_resp = client.post(
            "/api/v1/auth/mfa/verify",
            data={"code": pyotp.TOTP(totp_secret).now()},
            format="json",
        )
        assert verify_resp.status_code == status.HTTP_200_OK
    return client


def _create_company_with_roles(name: str, company_status: str) -> tuple[Company, dict[str, Role]]:
    """Crée une entreprise avec les 4 rôles système tenant initialisés."""
    seed_rbac_reference_data()
    company = Company.objects.create(
        name=name,
        slug=f"{name.lower().replace(' ', '-')}-{uuid.uuid4().hex[:6]}",
        country_code="TG",
        status=company_status,
    )
    roles = create_tenant_system_roles(company)
    return company, roles


def _create_custom_role(company: Company, name: str, permission_codes: list[str]) -> Role:
    """Crée un rôle personnalisé tenant doté des permissions demandées."""
    role = Role.objects.create(
        company=company,
        scope=RBACScope.TENANT,
        code=None,
        name=name,
        is_system=False,
        is_protected=False,
    )
    perms = PlatformPermission.objects.filter(
        scope=RBACScope.TENANT,
        code__in=permission_codes,
        is_active=True,
    )
    for perm in perms:
        RolePermission.objects.create(role=role, permission=perm, scope=RBACScope.TENANT)
    return role


def _assign_internal_role(
    user: User,
    role_code: str,
    *,
    assignment_status: str = InternalRoleAssignmentStatus.ACTIVE,
    is_internal_staff: bool = True,
) -> InternalRoleAssignment:
    """Crée une affectation de rôle interne et synchronise user.is_internal_staff."""
    seed_rbac_reference_data()
    role = Role.objects.get(scope=RBACScope.INTERNAL, company__isnull=True, code=role_code)
    now = timezone.now()
    user.is_internal_staff = is_internal_staff
    user.save(update_fields=["is_internal_staff"])
    return InternalRoleAssignment.objects.create(
        user=user,
        role=role,
        status=assignment_status,
        suspended_at=now if assignment_status == InternalRoleAssignmentStatus.SUSPENDED else None,
        revoked_at=now if assignment_status == InternalRoleAssignmentStatus.REVOKED else None,
    )


def _assert_me_security_headers(response) -> None:
    """Vérifie la présence des en-têtes stricts no-store et nosniff."""
    assert response["Cache-Control"] == "no-store"
    assert response["Pragma"] == "no-cache"
    assert response["X-Content-Type-Options"] == "nosniff"


# ---------------------------------------------------------------------------
# 1. Tests GET /api/v1/auth/me
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_auth_me_rejects_anonymous_and_preauth_only() -> None:
    """Anonyme ou cookie pré-auth seul refusés en 403 avec en-têtes no-store/nosniff."""
    anon_client = APIClient()
    anon_resp = anon_client.get("/api/v1/auth/me")
    assert anon_resp.status_code == status.HTTP_403_FORBIDDEN
    _assert_me_security_headers(anon_resp)

    user = _create_user("preauth-only")
    _enable_mfa(user)
    preauth_client = APIClient()
    login_resp = preauth_client.post(
        "/api/v1/auth/login",
        data={"email": user.email, "password": "StrongPass!2026"},
        format="json",
    )
    assert login_resp.status_code == status.HTTP_200_OK
    assert login_resp.json()["next_step"] == "mfa_verification_required"

    preauth_resp = preauth_client.get("/api/v1/auth/me")
    assert preauth_resp.status_code == status.HTTP_403_FORBIDDEN
    _assert_me_security_headers(preauth_resp)


@pytest.mark.django_db
def test_auth_me_returns_multi_company_active_memberships_and_excludes_removed_or_closed() -> None:
    """Retourne les adhésions actives multi-entreprises et exclut retirées/suspendues/fermées."""
    user = _create_user("multi-tenant")
    secret = _enable_mfa(user)

    alpha, alpha_roles = _create_company_with_roles("Alpha Fin", CompanyStatus.SANDBOX)
    beta, _ = _create_company_with_roles("Beta Pay", CompanyStatus.ACTIVE)
    gamma, gamma_roles = _create_company_with_roles("Gamma Wait", CompanyStatus.PENDING_VALIDATION)
    delta, delta_roles = _create_company_with_roles("Delta Pause", CompanyStatus.SUSPENDED)
    removed_co, removed_roles = _create_company_with_roles("Epsilon Removed", CompanyStatus.ACTIVE)
    suspended_m_co, susp_m_roles = _create_company_with_roles("Zeta SuspM", CompanyStatus.ACTIVE)
    closed_co, closed_roles = _create_company_with_roles("Omega Closed", CompanyStatus.CLOSED)

    beta_custom_role = _create_custom_role(
        beta,
        "Auditeur Custom",
        ["verifications.read", "usage.read"],
    )

    m_alpha = Membership.objects.create(user=user, company=alpha, role=alpha_roles["owner"])
    m_beta = Membership.objects.create(user=user, company=beta, role=beta_custom_role)
    Membership.objects.create(user=user, company=gamma, role=gamma_roles["owner"])
    Membership.objects.create(user=user, company=delta, role=delta_roles["viewer"])
    Membership.objects.create(
        user=user,
        company=removed_co,
        role=removed_roles["admin"],
        status=MembershipStatus.REMOVED,
        removed_at=timezone.now(),
        removal_reason="left",
    )
    Membership.objects.create(
        user=user,
        company=suspended_m_co,
        role=susp_m_roles["analyst"],
        status=MembershipStatus.SUSPENDED,
    )
    Membership.objects.create(user=user, company=closed_co, role=closed_roles["owner"])

    client = _login_session_client(user, totp_secret=secret)
    response = client.get("/api/v1/auth/me")

    assert response.status_code == status.HTTP_200_OK
    _assert_me_security_headers(response)
    data = response.json()

    assert data["user"] == {
        "id": str(user.id),
        "email": user.email,
        "is_email_verified": True,
        "mfa_enabled": True,
        "mfa_mandatory": True,
        "mfa_verified": True,
    }

    memberships = data["memberships"]
    assert [item["company_name"] for item in memberships] == [
        "Alpha Fin",
        "Beta Pay",
        "Delta Pause",
        "Gamma Wait",
    ]
    alpha_entry = memberships[0]
    assert alpha_entry == {
        "company_id": str(alpha.id),
        "company_name": "Alpha Fin",
        "company_status": CompanyStatus.SANDBOX,
        "membership_id": str(m_alpha.id),
        "role_code": "owner",
        "role_name": "Owner",
        "is_system_role": True,
        "permissions": sorted(get_role_permission_codes(alpha_roles["owner"])),
    }

    beta_entry = memberships[1]
    assert beta_entry == {
        "company_id": str(beta.id),
        "company_name": "Beta Pay",
        "company_status": CompanyStatus.ACTIVE,
        "membership_id": str(m_beta.id),
        "role_code": None,
        "role_name": "Auditeur Custom",
        "is_system_role": False,
        "permissions": ["usage.read", "verifications.read"],
    }


@pytest.mark.django_db
def test_auth_me_viewer_without_mfa_has_mfa_flags_false() -> None:
    """Un Viewer sans MFA obtient mfa_enabled=False, mfa_mandatory=False et mfa_verified=False."""
    user = _create_user("viewer-no-mfa")
    company, roles = _create_company_with_roles("Viewer Co", CompanyStatus.SANDBOX)
    Membership.objects.create(user=user, company=company, role=roles["viewer"])

    client = _login_session_client(user)
    response = client.get("/api/v1/auth/me")

    assert response.status_code == status.HTTP_200_OK
    _assert_me_security_headers(response)
    data = response.json()
    assert data["user"]["mfa_enabled"] is False
    assert data["user"]["mfa_mandatory"] is False
    assert data["user"]["mfa_verified"] is False
    assert len(data["memberships"]) == 1
    assert data["memberships"][0]["permissions"] == sorted(VIEWER_PERMISSION_CODES)


@pytest.mark.django_db
def test_auth_me_never_leaks_internal_staff_role_or_permissions() -> None:
    """Cloisonnement strict : aucune fuite de rôle staff interne ni internal.* sur /auth/me."""
    user = _create_user("dual-staff-and-tenant")
    secret = _enable_mfa(user)
    _assign_internal_role(user, "internal_super_admin")

    company, roles = _create_company_with_roles("Dual Co", CompanyStatus.ACTIVE)
    Membership.objects.create(user=user, company=company, role=roles["viewer"])

    client = _login_session_client(user, totp_secret=secret)
    response = client.get("/api/v1/auth/me")

    assert response.status_code == status.HTTP_200_OK
    _assert_me_security_headers(response)
    raw_json = json.dumps(response.json())
    assert "is_internal_staff" not in raw_json
    assert "internal_super_admin" not in raw_json
    assert "internal." not in raw_json
    assert list(response.json().keys()) == ["user", "memberships"]
    assert set(response.json()["user"].keys()) == {
        "id",
        "email",
        "is_email_verified",
        "mfa_enabled",
        "mfa_mandatory",
        "mfa_verified",
    }


# ---------------------------------------------------------------------------
# 2. Tests GET /api/v1/internal/me
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_internal_me_rejects_anonymous_and_tenant_users() -> None:
    """Anonyme, Owner (avec MFA vérifiée) et Viewer sont refusés en 403 sur /internal/me."""
    anon_resp = APIClient().get("/api/v1/internal/me")
    assert anon_resp.status_code == status.HTTP_403_FORBIDDEN
    _assert_me_security_headers(anon_resp)

    owner = _create_user("tenant-owner")
    owner_secret = _enable_mfa(owner)
    company, roles = _create_company_with_roles("Tenant Co", CompanyStatus.ACTIVE)
    Membership.objects.create(user=owner, company=company, role=roles["owner"])

    owner_client = _login_session_client(owner, totp_secret=owner_secret)
    owner_resp = owner_client.get("/api/v1/internal/me")
    assert owner_resp.status_code == status.HTTP_403_FORBIDDEN
    assert owner_resp.json()["code"] == "INTERNAL_ACCESS_DENIED"
    _assert_me_security_headers(owner_resp)

    viewer = _create_user("tenant-viewer")
    Membership.objects.create(user=viewer, company=company, role=roles["viewer"])
    viewer_client = _login_session_client(viewer)
    viewer_resp = viewer_client.get("/api/v1/internal/me")
    assert viewer_resp.status_code == status.HTTP_403_FORBIDDEN
    assert viewer_resp.json()["code"] == "INTERNAL_ACCESS_DENIED"
    _assert_me_security_headers(viewer_resp)


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("assignment_status", "is_internal_staff"),
    [
        (InternalRoleAssignmentStatus.SUSPENDED, False),
        (InternalRoleAssignmentStatus.REVOKED, False),
        (InternalRoleAssignmentStatus.ACTIVE, False),
    ],
)
def test_internal_me_rejects_suspended_revoked_or_desynced_staff(
    assignment_status: str,
    is_internal_staff: bool,
) -> None:
    """Staff suspendu, révoqué ou incohérent (is_internal_staff=False) refusé en 403."""
    staff = _create_user("bad-staff")
    secret = _enable_mfa(staff)
    _assign_internal_role(
        staff,
        "internal_support",
        assignment_status=assignment_status,
        is_internal_staff=is_internal_staff,
    )

    client = _login_session_client(staff, totp_secret=secret)
    response = client.get("/api/v1/internal/me")
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json()["code"] == "INTERNAL_ACCESS_DENIED"
    _assert_me_security_headers(response)


@pytest.mark.django_db
def test_internal_me_rejects_active_staff_without_mfa_session() -> None:
    """Staff interne actif sans mfa_verified_at ou sans MFA activé refusé en 403 MFA_REQUIRED."""
    staff = _create_user("staff-no-mfa-session")
    _enable_mfa(staff)
    _assign_internal_role(staff, "internal_compliance_reviewer")

    client = APIClient()
    client.force_authenticate(user=staff)
    # Session Django initialisée sans mfa_verified_at.
    session = client.session
    session["last_activity_at"] = int(timezone.now().timestamp())
    session["session_absolute_expires_at"] = int(timezone.now().timestamp()) + 3600
    session.save()

    response = client.get("/api/v1/internal/me")
    assert response.status_code == status.HTTP_403_FORBIDDEN
    assert response.json()["code"] == "MFA_REQUIRED"
    _assert_me_security_headers(response)


@pytest.mark.django_db
@pytest.mark.parametrize(
    "role_code",
    [
        "internal_super_admin",
        "internal_compliance_reviewer",
        "internal_support",
    ],
)
def test_internal_me_returns_active_role_and_sorted_internal_permissions(role_code: str) -> None:
    """Retourne id, email, rôle interne actif et permissions internal.* triées."""
    staff = _create_user(f"staff-{role_code}")
    secret = _enable_mfa(staff)
    assignment = _assign_internal_role(staff, role_code)

    # Même si le staff détient une adhésion tenant, /internal/me ne retourne aucune donnée tenant.
    company, tenant_roles = _create_company_with_roles("Ignored Tenant", CompanyStatus.ACTIVE)
    Membership.objects.create(user=staff, company=company, role=tenant_roles["viewer"])

    client = _login_session_client(staff, totp_secret=secret)
    response = client.get("/api/v1/internal/me")

    assert response.status_code == status.HTTP_200_OK
    _assert_me_security_headers(response)
    data = response.json()
    expected_permissions = sorted(get_internal_role_permission_codes(assignment.role))

    assert data == {
        "user": {
            "id": str(staff.id),
            "email": staff.email,
        },
        "role": {
            "id": str(assignment.role_id),
            "code": role_code,
            "name": assignment.role.name,
        },
        "permissions": expected_permissions,
    }
    assert all(code.startswith("internal.") for code in data["permissions"])
