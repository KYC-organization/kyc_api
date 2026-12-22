"""Tests PostgreSQL 16 + Redis (Étape 8) : RBAC interne, bootstrap, reprise, revue."""

import io
import logging
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from unittest.mock import patch

import pyotp
import pytest
from django.core import mail
from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connections
from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.models import APIKey, APIKeyEnvironment, APIKeyStatus
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.exceptions import (
    InternalAccessDeniedError,
    LastInternalSuperAdminError,
    OnboardingSessionInvalidError,
)
from apps.companies.models import (
    Company,
    CompanyApplication,
    CompanyApplicationStatus,
    CompanyApplicationType,
    CompanyStatus,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Invitation,
    InvitationStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.companies.services.internal_staff import revoke_internal_role
from apps.companies.services.seed import seed_rbac_reference_data
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import MFAStatus, RecoveryCode, User, UserMFA
from apps.users.services.mfa import (
    encrypt_totp_secret,
    generate_totp_secret,
    hash_recovery_code,
)


def _totp_code(secret: str) -> str:
    """Retourne le code TOTP valide à 6 chiffres courant."""
    return pyotp.TOTP(secret).now()


def _create_user(prefix: str, *, password: str = "StrongPass!2026", verified: bool = True) -> User:
    """Crée un utilisateur de test avec un email normalisé unique."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password=password,
        is_active=True,
        is_email_verified=verified,
    )


def _enable_mfa(user: User) -> str:
    """Active la MFA TOTP sur un utilisateur et retourne le secret en clair."""
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )
    return secret


def _login_client(
    user: User,
    *,
    password: str = "StrongPass!2026",
    totp_secret: str | None = None,
) -> APIClient:
    """Authentifie un APIClient via login (et mfa/verify si totp_secret est fourni)."""
    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": password},
        format="json",
    )
    assert login_resp.status_code == 200
    if totp_secret is not None:
        assert login_resp.json()["next_step"] == "mfa_verification_required"
        verify_resp = client.post(
            "/api/v1/auth/mfa/verify",
            {"code": _totp_code(totp_secret)},
            format="json",
        )
        assert verify_resp.status_code == 200
    else:
        assert login_resp.json()["next_step"] == "authenticated"
    return client


def _create_internal_user(role_code: str, *, prefix: str | None = None) -> tuple[User, APIClient]:
    """Crée un staff interne actif avec MFA vérifiée et retourne (user, client)."""
    seed_rbac_reference_data()
    role = Role.objects.get(code=role_code, scope=RBACScope.INTERNAL, company__isnull=True)
    user = _create_user(prefix or role_code)
    user.is_internal_staff = True
    user.save(update_fields=["is_internal_staff"])
    InternalRoleAssignment.objects.create(
        user=user,
        role=role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )
    secret = _enable_mfa(user)
    client = _login_client(user, totp_secret=secret)
    return user, client


def _create_company_with_owner(
    name: str,
    *,
    status: str = CompanyStatus.PENDING_VALIDATION,
) -> tuple[Company, User, APIClient]:
    """Crée une entreprise, ses 4 rôles système et un Owner authentifié avec MFA."""
    company = Company.objects.create(
        name=name,
        slug=f"{name.lower().replace(' ', '-')}-{uuid.uuid4().hex[:6]}",
        country_code="TG",
        status=status,
    )
    roles = create_tenant_system_roles(company)
    owner = _create_user(f"owner-{name.lower().replace(' ', '')}")
    Membership.objects.create(
        user=owner,
        company=company,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    secret = _enable_mfa(owner)
    client = _login_client(owner, totp_secret=secret)
    return company, owner, client


@pytest.fixture(autouse=True)
def _clear_cache_and_outbox():
    """Garantit un cache throttle et une boîte d'envoi propres entre les tests."""
    cache.clear()
    mail.outbox.clear()
    yield
    cache.clear()
    mail.outbox.clear()


# ---------------------------------------------------------------------------
# 1. Cycle de vie du staff interne, invariant is_internal_staff, auto-mutation
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_internal_staff_full_lifecycle_invariant_and_nonce_rotation():
    """Vérifie assign -> change -> suspend -> reactivate -> revoke et les invariants."""
    _, super_client = _create_internal_user("internal_super_admin", prefix="sa-lifecycle")
    candidate = _create_user("candidate-staff")
    candidate_client = _login_client(candidate)
    initial_nonce = candidate.session_nonce

    # 1. Attribution de internal_support.
    assign_resp = super_client.post(
        "/api/v1/internal/staff/assign",
        {"user_id": str(candidate.id), "role_code": "internal_support"},
        format="json",
    )
    assert assign_resp.status_code == 201
    assert assign_resp.json()["role_code"] == "internal_support"
    assert assign_resp.json()["status"] == "active"

    candidate.refresh_from_db()
    assert candidate.is_internal_staff is True
    assert candidate.session_nonce != initial_nonce
    # L'ancienne session sans MFA est immédiatement invalidée.
    assert candidate_client.get("/api/v1/internal/companies").status_code in (401, 403)
    assert AuditLog.objects.filter(action=AuditAction.INTERNAL_ROLE_ASSIGNED).exists()

    # Une attribution en double alors que le rôle est actif doit renvoyer 409.
    dup_resp = super_client.post(
        "/api/v1/internal/staff/assign",
        {"user_id": str(candidate.id), "role_code": "internal_compliance_reviewer"},
        format="json",
    )
    assert dup_resp.status_code == 409

    # 2. Changement de rôle internal_support -> internal_compliance_reviewer.
    nonce_after_assign = candidate.session_nonce
    change_resp = super_client.post(
        f"/api/v1/internal/staff/{candidate.id}/change-role",
        {"role_code": "internal_compliance_reviewer"},
        format="json",
    )
    assert change_resp.status_code == 200
    assert change_resp.json()["role_code"] == "internal_compliance_reviewer"
    candidate.refresh_from_db()
    assert candidate.is_internal_staff is True
    assert candidate.session_nonce != nonce_after_assign
    # L'historique révoqué est conservé aux côtés de l'unique ligne active.
    assert (
        InternalRoleAssignment.objects.filter(
            user=candidate,
            status=InternalRoleAssignmentStatus.REVOKED,
        ).count()
        == 1
    )
    assert AuditLog.objects.filter(action=AuditAction.INTERNAL_ROLE_CHANGED).exists()

    # 3. Suspension.
    nonce_after_change = candidate.session_nonce
    suspend_resp = super_client.post(
        f"/api/v1/internal/staff/{candidate.id}/suspend",
        {"reason": "Temporary leave"},
        format="json",
    )
    assert suspend_resp.status_code == 200
    assert suspend_resp.json()["status"] == "suspended"
    candidate.refresh_from_db()
    assert candidate.is_internal_staff is False
    assert candidate.session_nonce != nonce_after_change
    assert AuditLog.objects.filter(action=AuditAction.INTERNAL_ROLE_SUSPENDED).exists()

    # 4. Réactivation.
    nonce_after_suspend = candidate.session_nonce
    reactivate_resp = super_client.post(
        f"/api/v1/internal/staff/{candidate.id}/reactivate",
        {},
        format="json",
    )
    assert reactivate_resp.status_code == 200
    assert reactivate_resp.json()["status"] == "active"
    candidate.refresh_from_db()
    assert candidate.is_internal_staff is True
    assert candidate.session_nonce != nonce_after_suspend
    assert AuditLog.objects.filter(action=AuditAction.INTERNAL_ROLE_REACTIVATED).exists()

    # 5. Révocation.
    nonce_after_reactivate = candidate.session_nonce
    revoke_resp = super_client.post(
        f"/api/v1/internal/staff/{candidate.id}/revoke",
        {"reason": "Offboarding completed"},
        format="json",
    )
    assert revoke_resp.status_code == 200
    assert revoke_resp.json()["status"] == "revoked"
    candidate.refresh_from_db()
    assert candidate.is_internal_staff is False
    assert candidate.session_nonce != nonce_after_reactivate
    assert AuditLog.objects.filter(action=AuditAction.INTERNAL_ROLE_REVOKED).exists()


@pytest.mark.django_db
def test_self_internal_role_mutations_are_strictly_forbidden():
    """Un internal_super_admin ne peut pas s'assigner, se modifier, suspendre ou révoquer."""
    super_admin, super_client = _create_internal_user("internal_super_admin", prefix="sa-self")

    for url, payload in (
        (
            "/api/v1/internal/staff/assign",
            {"user_id": str(super_admin.id), "role_code": "internal_support"},
        ),
        (
            f"/api/v1/internal/staff/{super_admin.id}/change-role",
            {"role_code": "internal_support"},
        ),
        (
            f"/api/v1/internal/staff/{super_admin.id}/suspend",
            {"reason": "Self suspend attempt"},
        ),
        (
            f"/api/v1/internal/staff/{super_admin.id}/reactivate",
            {},
        ),
        (
            f"/api/v1/internal/staff/{super_admin.id}/revoke",
            {"reason": "Self revoke attempt"},
        ),
    ):
        resp = super_client.post(url, payload, format="json")
        assert resp.status_code == 403
        assert resp.json()["code"] == "SELF_INTERNAL_MUTATION_FORBIDDEN"


@pytest.mark.django_db
def test_last_internal_super_admin_protected_on_change_suspend_revoke():
    """Révoquer, suspendre ou rétrograder le dernier internal_super_admin actif renvoie 409."""
    # Donne internal.staff.manage via un second super admin, puis en révoque un pour n'en
    # laisser qu'un seul et tester avec un second acteur disposant de staff.manage.
    sa1, client1 = _create_internal_user("internal_super_admin", prefix="sa-last-1")
    sa2, client2 = _create_internal_user("internal_super_admin", prefix="sa-last-2")

    # La révocation de sa2 réussit car sa1 reste actif.
    assert (
        client1.post(
            f"/api/v1/internal/staff/{sa2.id}/revoke",
            {"reason": "Role rotation"},
            format="json",
        ).status_code
        == 200
    )

    # Crée un rôle interne délégué portant internal.staff.manage (hors internal_super_admin)
    # uniquement pour tester la protection du dernier super admin contre sa1.
    seed_rbac_reference_data()
    from apps.companies.models import PlatformPermission, RolePermission

    helper_role = Role.objects.create(
        company=None,
        scope=RBACScope.INTERNAL,
        code="internal_staff_manager_test",
        name="Test Staff Manager",
        is_system=False,
        is_protected=False,
    )
    for perm in PlatformPermission.objects.filter(scope=RBACScope.INTERNAL, is_active=True):
        RolePermission.objects.create(role=helper_role, permission=perm, scope=RBACScope.INTERNAL)

    manager = _create_user("staff-mgr")
    manager.is_internal_staff = True
    manager.save(update_fields=["is_internal_staff"])
    InternalRoleAssignment.objects.create(
        user=manager,
        role=helper_role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )
    mgr_secret = _enable_mfa(manager)
    mgr_client = _login_client(manager, totp_secret=mgr_secret)

    # Tenter de modifier, suspendre ou révoquer le seul internal_super_admin restant -> 409.
    change_resp = mgr_client.post(
        f"/api/v1/internal/staff/{sa1.id}/change-role",
        {"role_code": "internal_support"},
        format="json",
    )
    assert change_resp.status_code == 409
    assert change_resp.json()["code"] == "LAST_INTERNAL_SUPER_ADMIN"

    suspend_resp = mgr_client.post(
        f"/api/v1/internal/staff/{sa1.id}/suspend",
        {"reason": "Must fail"},
        format="json",
    )
    assert suspend_resp.status_code == 409
    assert suspend_resp.json()["code"] == "LAST_INTERNAL_SUPER_ADMIN"

    revoke_resp = mgr_client.post(
        f"/api/v1/internal/staff/{sa1.id}/revoke",
        {"reason": "Must fail"},
        format="json",
    )
    assert revoke_resp.status_code == 409
    assert revoke_resp.json()["code"] == "LAST_INTERNAL_SUPER_ADMIN"

    # sa1 demeure actif et is_internal_staff reste à True.
    sa1.refresh_from_db()
    assert sa1.is_internal_staff is True
    assert (
        InternalRoleAssignment.objects.filter(
            role__code="internal_super_admin",
            status=InternalRoleAssignmentStatus.ACTIVE,
        ).count()
        == 1
    )


@pytest.mark.django_db(transaction=True)
def test_concurrent_mutual_super_admin_revocation_preserves_at_least_one():
    """La révocation concurrente des 2 derniers super admins sérialise via verrou Role (§3.7)."""
    seed_rbac_reference_data()
    sa1, client1 = _create_internal_user("internal_super_admin", prefix="sa-conc-1")
    sa2, client2 = _create_internal_user("internal_super_admin", prefix="sa-conc-2")

    hash1 = client1.session["_auth_user_hash"]
    mfa1 = client1.session["mfa_verified_at"]
    hash2 = client2.session["_auth_user_hash"]
    mfa2 = client2.session["mfa_verified_at"]

    def _run_revoke(actor_id: uuid.UUID, target_id: uuid.UUID, s_hash: str, mfa_ts: int) -> str:
        connections.close_all()
        try:
            revoke_internal_role(
                actor_id=actor_id,
                target_user_id=target_id,
                reason="Concurrent race test",
                session_hash=s_hash,
                session_mfa_verified_at=mfa_ts,
                request_meta={},
            )
            return "ok"
        except (
            LastInternalSuperAdminError,
            OnboardingSessionInvalidError,
            InternalAccessDeniedError,
        ) as exc:
            return exc.code
        finally:
            connections.close_all()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_revoke, sa1.id, sa2.id, hash1, mfa1)
        f2 = pool.submit(_run_revoke, sa2.id, sa1.id, hash2, mfa2)
        outcomes = sorted([f1.result(), f2.result()])

    assert outcomes.count("ok") == 1
    assert (
        InternalRoleAssignment.objects.filter(
            role__code="internal_super_admin",
            status=InternalRoleAssignmentStatus.ACTIVE,
        ).count()
        == 1
    )


# ---------------------------------------------------------------------------
# 2. Refus d'accès interne et disjonction stricte tenant <-> interne
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_internal_access_denied_without_mfa_without_active_role_or_when_suspended():
    """Applique les 5 conditions cumulatives §5.3 d'accès interne sur /api/v1/internal/..."""
    seed_rbac_reference_data()
    support_role = Role.objects.get(
        code="internal_support",
        scope=RBACScope.INTERNAL,
        company__isnull=True,
    )

    # 1. Utilisateur vérifié sans rôle interne -> 403 INTERNAL_ACCESS_DENIED.
    plain_user = _create_user("plain-no-internal")
    plain_client = _login_client(plain_user)
    resp_plain = plain_client.get("/api/v1/internal/companies")
    assert resp_plain.status_code == 403
    assert resp_plain.json()["code"] == "INTERNAL_ACCESS_DENIED"

    # 2. Superuser technique Django sans InternalRoleAssignment -> 403 INTERNAL_ACCESS_DENIED.
    django_su = User.objects.create_superuser(
        email=f"djangosu-{uuid.uuid4().hex[:6]}@sikaid.tg",
        password="StrongPass!2026",
        is_email_verified=True,
    )
    su_client = _login_client(django_su)
    assert su_client.get("/api/v1/internal/companies").status_code == 403

    # 3. Staff interne avec rôle actif mais sans mfa_verified_at -> 403 MFA_REQUIRED.
    staff_no_mfa = _create_user("staff-no-mfa")
    no_mfa_client = _login_client(staff_no_mfa)
    staff_no_mfa.is_internal_staff = True
    staff_no_mfa.save(update_fields=["is_internal_staff"])
    InternalRoleAssignment.objects.create(
        user=staff_no_mfa,
        role=support_role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )
    resp_no_mfa = no_mfa_client.get("/api/v1/internal/companies")
    assert resp_no_mfa.status_code == 403
    assert resp_no_mfa.json()["code"] == "MFA_REQUIRED"

    # 4. Rôle interne suspendu -> 403 INTERNAL_ACCESS_DENIED même avec MFA vérifiée.
    staff_susp, susp_client = _create_internal_user("internal_support", prefix="staff-susp")
    InternalRoleAssignment.objects.filter(user=staff_susp).update(
        status=InternalRoleAssignmentStatus.SUSPENDED,
        suspended_at=timezone.now(),
    )
    staff_susp.is_internal_staff = False
    staff_susp.save(update_fields=["is_internal_staff"])
    resp_susp = susp_client.get("/api/v1/internal/companies")
    assert resp_susp.status_code == 403
    assert resp_susp.json()["code"] == "INTERNAL_ACCESS_DENIED"

    # 5. Incohérence du drapeau (is_internal_staff=False malgré rôle actif) -> 403.
    staff_mismatch, mismatch_client = _create_internal_user("internal_support", prefix="mismatch")
    staff_mismatch.is_internal_staff = False
    staff_mismatch.save(update_fields=["is_internal_staff"])
    resp_mismatch = mismatch_client.get("/api/v1/internal/companies")
    assert resp_mismatch.status_code == 403
    assert resp_mismatch.json()["code"] == "INTERNAL_ACCESS_DENIED"


@pytest.mark.django_db
def test_strict_tenant_and_internal_surface_disjunction():
    """Un super admin interne n'a aucun accès tenant ; un Owner n'a aucun accès interne."""
    _, super_client = _create_internal_user("internal_super_admin", prefix="sa-disjoint")
    company, _, owner_client = _create_company_with_owner(
        "Disjoint Corp",
        status=CompanyStatus.ACTIVE,
    )

    # Un super admin interne ne peut pas accéder aux endpoints tenant.
    tenant_resp = super_client.get(f"/api/v1/companies/{company.id}")
    assert tenant_resp.status_code == 403
    assert tenant_resp.json()["code"] == "TENANT_ACCESS_DENIED"

    # Un Owner tenant ne peut pas accéder aux endpoints internes.
    internal_resp = owner_client.get("/api/v1/internal/companies")
    assert internal_resp.status_code == 403
    assert internal_resp.json()["code"] == "INTERNAL_ACCESS_DENIED"

    internal_staff_resp = owner_client.get("/api/v1/internal/staff")
    assert internal_staff_resp.status_code == 403
    assert internal_staff_resp.json()["code"] == "INTERNAL_ACCESS_DENIED"


# ---------------------------------------------------------------------------
# 3. Approbations, rejets, transitions de statut et clôture interne d'entreprise
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_internal_onboarding_production_approvals_and_status_transitions(
    django_capture_on_commit_callbacks,
):
    """Teste les approbations/rejets §7.1 et suspend/reactivate/close §7.2 avec RBAC."""
    _, super_client = _create_internal_user("internal_super_admin", prefix="sa-comp")
    _, reviewer_client = _create_internal_user("internal_compliance_reviewer", prefix="rev-comp")
    _, support_client = _create_internal_user("internal_support", prefix="sup-comp")

    company, owner, _ = _create_company_with_owner(
        "Lome Fintech",
        status=CompanyStatus.PENDING_VALIDATION,
    )
    onboarding_app = CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.ONBOARDING,
        submitted_by=owner,
        legal_name="Lome Fintech SA",
        contact_email="compliance@lomefintech.tg",
        status=CompanyApplicationStatus.SUBMITTED,
        submitted_at=timezone.now(),
    )

    # Le support peut lire les entreprises mais ne peut pas approuver l'onboarding.
    assert support_client.get(f"/api/v1/internal/companies/{company.id}").status_code == 200
    assert (
        support_client.post(
            f"/api/v1/internal/applications/{onboarding_app.id}/approve-onboarding",
            {},
            format="json",
        ).status_code
        == 403
    )

    # Rejeter l'onboarding garde l'entreprise en pending_validation et notifie par email.
    with django_capture_on_commit_callbacks(execute=True):
        reject_resp = reviewer_client.post(
            f"/api/v1/internal/applications/{onboarding_app.id}/reject-onboarding",
            {"rejection_reason": "RCCM document missing"},
            format="json",
        )
    assert reject_resp.status_code == 200
    assert reject_resp.json()["application"]["status"] == "rejected"
    assert reject_resp.json()["company"]["status"] == "pending_validation"
    assert len(mail.outbox) == 1
    assert AuditLog.objects.filter(
        action=AuditAction.COMPANY_ONBOARDING_REJECTED,
        company_id=company.id,
    ).exists()

    # Resoumet un dossier d'onboarding et approuve -> pending_validation -> sandbox.
    mail.outbox.clear()
    onboarding_app_v2 = CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.ONBOARDING,
        submitted_by=owner,
        legal_name="Lome Fintech SA",
        contact_email="compliance@lomefintech.tg",
        status=CompanyApplicationStatus.SUBMITTED,
        submitted_at=timezone.now(),
    )
    with django_capture_on_commit_callbacks(execute=True):
        approve_onb = reviewer_client.post(
            f"/api/v1/internal/applications/{onboarding_app_v2.id}/approve-onboarding",
            {},
            format="json",
        )
    assert approve_onb.status_code == 200
    assert approve_onb.json()["application"]["status"] == "approved"
    assert approve_onb.json()["company"]["status"] == "sandbox"
    assert len(mail.outbox) == 1
    assert AuditLog.objects.filter(
        action=AuditAction.COMPANY_ONBOARDING_APPROVED,
        company_id=company.id,
    ).exists()

    # Dossier de passage en production : rejet puis approbation -> sandbox -> active.
    mail.outbox.clear()
    prod_app_1 = CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.PRODUCTION_UPGRADE,
        submitted_by=owner,
        legal_name="Lome Fintech SA",
        status=CompanyApplicationStatus.SUBMITTED,
        submitted_at=timezone.now(),
    )
    with django_capture_on_commit_callbacks(execute=True):
        reject_prod_resp = reviewer_client.post(
            f"/api/v1/internal/applications/{prod_app_1.id}/reject-production",
            {"rejection_reason": "KYB beneficial owner missing"},
            format="json",
        )
    assert reject_prod_resp.status_code == 200
    assert len(mail.outbox) == 1
    company.refresh_from_db()
    assert company.status == CompanyStatus.SANDBOX

    mail.outbox.clear()
    prod_app_2 = CompanyApplication.objects.create(
        company=company,
        application_type=CompanyApplicationType.PRODUCTION_UPGRADE,
        submitted_by=owner,
        legal_name="Lome Fintech SA",
        status=CompanyApplicationStatus.UNDER_REVIEW,
        submitted_at=timezone.now(),
    )
    with django_capture_on_commit_callbacks(execute=True):
        approve_prod = reviewer_client.post(
            f"/api/v1/internal/applications/{prod_app_2.id}/approve-production",
            {},
            format="json",
        )
    assert approve_prod.status_code == 200
    assert approve_prod.json()["company"]["status"] == "active"
    assert len(mail.outbox) == 1
    assert AuditLog.objects.filter(
        action=AuditAction.COMPANY_PRODUCTION_APPROVED,
        company_id=company.id,
    ).exists()

    # Le reviewer conformité n'a pas internal.companies.manage_status -> 403.
    assert (
        reviewer_client.post(
            f"/api/v1/internal/companies/{company.id}/suspend",
            {"reason": "Not allowed"},
            format="json",
        ).status_code
        == 403
    )

    # Le super admin suspend active -> suspended, puis réactive -> active.
    mail.outbox.clear()
    with django_capture_on_commit_callbacks(execute=True):
        suspend_resp = super_client.post(
            f"/api/v1/internal/companies/{company.id}/suspend",
            {"reason": "Compliance investigation"},
            format="json",
        )
    assert suspend_resp.status_code == 200
    assert suspend_resp.json()["status"] == "suspended"
    assert len(mail.outbox) == 1
    assert AuditLog.objects.filter(
        action=AuditAction.COMPANY_SUSPENDED,
        company_id=company.id,
    ).exists()

    mail.outbox.clear()
    with django_capture_on_commit_callbacks(execute=True):
        reactivate_resp = super_client.post(
            f"/api/v1/internal/companies/{company.id}/reactivate",
            {"target_status": "active", "reason": "Investigation cleared"},
            format="json",
        )
    assert reactivate_resp.status_code == 200
    assert reactivate_resp.json()["status"] == "active"
    assert len(mail.outbox) == 1
    assert AuditLog.objects.filter(
        action=AuditAction.COMPANY_REACTIVATED,
        company_id=company.id,
    ).exists()

    # Ajoute une invitation en attente et une clé API active, puis clôture via super admin.
    analyst_role = Role.objects.get(company=company, code="analyst")
    Invitation.objects.create(
        company=company,
        email="pending-invite@lomefintech.tg",
        role=analyst_role,
        invited_by=owner,
        token_hash="a" * 64,
        status=InvitationStatus.PENDING,
        expires_at=timezone.now() + timedelta(days=2),
    )
    APIKey.objects.create(
        company=company,
        name="Live Key",
        environment=APIKeyEnvironment.LIVE,
        prefix=f"sk_live_{uuid.uuid4().hex[:12]}",
        key_hash="b" * 64,
        pepper_version=1,
        status=APIKeyStatus.ACTIVE,
        default_ttl_days=365,
        expires_at=timezone.now() + timedelta(days=365),
        created_by=owner,
    )

    close_resp = super_client.post(
        f"/api/v1/internal/companies/{company.id}/close",
        {},
        format="json",
    )
    assert close_resp.status_code == 200
    close_body = close_resp.json()
    assert close_body["status"] == "closed"
    assert close_body["removed_memberships_count"] == 1
    assert close_body["revoked_invitations_count"] == 1
    assert close_body["revoked_api_keys_count"] == 1

    # Une entreprise clôturée est terminale : reactivate -> 403, 2e close -> 409, read -> 200.
    assert (
        super_client.post(
            f"/api/v1/internal/companies/{company.id}/reactivate",
            {"target_status": "sandbox"},
            format="json",
        ).status_code
        == 403
    )
    assert (
        super_client.post(
            f"/api/v1/internal/companies/{company.id}/close",
            {},
            format="json",
        ).status_code
        == 409
    )
    assert support_client.get(f"/api/v1/internal/companies/{company.id}").status_code == 200


# ---------------------------------------------------------------------------
# 4. bootstrap_internal_super_admin (§5.4 A)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
@override_settings(
    PASSWORD_HASHERS=["django.contrib.auth.hashers.Argon2PasswordHasher"],
)
def test_bootstrap_internal_super_admin_argon2_mfa_flow_and_no_secret_leak(monkeypatch, caplog):
    """Vérifie le bootstrap unique, le hachage Argon2id, mfa_enrollment forcé et zéro fuite."""
    seed_rbac_reference_data()
    secret_pw = "BootStr@pSuperAdm1n!2026"
    monkeypatch.setenv("SIKAID_BOOTSTRAP_PW", secret_pw)

    stdout = io.StringIO()
    stderr = io.StringIO()
    with caplog.at_level(logging.DEBUG):
        call_command(
            "bootstrap_internal_super_admin",
            "--email",
            "Root.Admin@SikaID.tg",
            "--password-env",
            "SIKAID_BOOTSTRAP_PW",
            stdout=stdout,
            stderr=stderr,
        )

    user = User.objects.get(email="root.admin@sikaid.tg")
    assert user.password.startswith("argon2$argon2id$")
    assert user.is_active is True
    assert user.is_email_verified is True
    assert user.is_internal_staff is True
    assert user.is_staff is False
    assert user.is_superuser is False

    assignment = InternalRoleAssignment.objects.get(user=user)
    assert assignment.role.code == "internal_super_admin"
    assert assignment.status == InternalRoleAssignmentStatus.ACTIVE

    audit = AuditLog.objects.get(action=AuditAction.INTERNAL_SUPER_ADMIN_BOOTSTRAPPED)
    assert audit.target_id == user.id

    # Aucune fuite du mot de passe en clair où que ce soit.
    assert secret_pw not in stdout.getvalue()
    assert secret_pw not in stderr.getvalue()
    assert secret_pw not in caplog.text
    assert secret_pw not in str(audit.metadata)

    # La première connexion impose mfa_enrollment et ne crée AUCUNE session Django.
    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": secret_pw},
        format="json",
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["next_step"] == "mfa_enrollment_required"
    assert client.get("/api/v1/internal/companies").status_code in (401, 403)

    # Termine mfa/enroll + mfa/confirm -> accès interne immédiatement accordé.
    enroll_resp = client.post("/api/v1/auth/mfa/enroll", {}, format="json")
    assert enroll_resp.status_code == 200
    totp_secret = enroll_resp.json()["secret"]
    confirm_resp = client.post(
        "/api/v1/auth/mfa/confirm",
        {"code": _totp_code(totp_secret)},
        format="json",
    )
    assert confirm_resp.status_code == 200
    assert client.get("/api/v1/internal/companies").status_code == 200

    # Une seconde exécution est refusée définitivement (même après révocation).
    with pytest.raises(CommandError):
        call_command(
            "bootstrap_internal_super_admin",
            "--email",
            "second.admin@sikaid.tg",
            "--password-env",
            "SIKAID_BOOTSTRAP_PW",
        )


@pytest.mark.django_db
def test_bootstrap_rejects_existing_email_and_cli_password_flag(monkeypatch):
    """Le bootstrap rejette un email existant et n'accepte jamais le flag CLI --password."""
    seed_rbac_reference_data()
    existing = _create_user("already-client")
    monkeypatch.setenv("SIKAID_BOOTSTRAP_PW", "AnotherStr0ng!2026")

    with pytest.raises(CommandError):
        call_command(
            "bootstrap_internal_super_admin",
            "--email",
            existing.email,
            "--password-env",
            "SIKAID_BOOTSTRAP_PW",
        )

    # L'argument --password n'est pas défini sur le parseur de la commande.
    with pytest.raises(CommandError):
        call_command(
            "bootstrap_internal_super_admin",
            "--email",
            "new.admin@sikaid.tg",
            "--password",
            "InlineSecret!2026",
        )


# ---------------------------------------------------------------------------
# 5. recover_internal_super_admin (§5.4 B)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_recover_rejections_flag_missing_params_and_pre_bootstrap(monkeypatch):
    """La commande break-glass échoue par défaut sans flag env, paramètres d'audit et bootstrap."""
    seed_rbac_reference_data()
    monkeypatch.delenv("SIKAID_BREAK_GLASS_ENABLED", raising=False)

    # 1. Absence de SIKAID_BREAK_GLASS_ENABLED=true.
    with pytest.raises(CommandError):
        call_command(
            "recover_internal_super_admin",
            "--mode",
            "reset-mfa",
            "--incident-ref",
            "INC-2026-001",
            "--reason",
            "Lost hardware token",
            "--email",
            "nobody@sikaid.tg",
        )

    # 2. --incident-ref ou --reason vide.
    monkeypatch.setenv("SIKAID_BREAK_GLASS_ENABLED", "true")
    with pytest.raises(CommandError):
        call_command(
            "recover_internal_super_admin",
            "--mode",
            "reset-mfa",
            "--incident-ref",
            "   ",
            "--reason",
            "Lost token",
            "--email",
            "nobody@sikaid.tg",
        )

    # 3. Pré-bootstrap (aucun historique internal_super_admin).
    with pytest.raises(CommandError):
        call_command(
            "recover_internal_super_admin",
            "--mode",
            "reset-mfa",
            "--incident-ref",
            "INC-2026-002",
            "--reason",
            "Premature recovery",
            "--email",
            "nobody@sikaid.tg",
        )


@pytest.mark.django_db
def test_recover_reset_mfa_mode_disables_mfa_invalidates_codes_and_sessions(monkeypatch):
    """Vérifie --mode reset-mfa : purge MFA, brûle codes secours, tourne nonce et audite."""
    sa, sa_client = _create_internal_user("internal_super_admin", prefix="sa-reset")
    RecoveryCode.objects.create(user=sa, code_hash=hash_recovery_code("ABCD-EFGH"))
    old_nonce = sa.session_nonce

    monkeypatch.setenv("SIKAID_BREAK_GLASS_ENABLED", "true")
    call_command(
        "recover_internal_super_admin",
        "--mode",
        "reset-mfa",
        "--incident-ref",
        "INC-2026-101",
        "--reason",
        "Phone destroyed during travel",
        "--email",
        sa.email,
    )

    sa.refresh_from_db()
    assert sa.session_nonce != old_nonce
    user_mfa = UserMFA.objects.get(user=sa)
    assert user_mfa.status == MFAStatus.DISABLED
    assert user_mfa.secret_encrypted == ""
    assert user_mfa.failed_attempts == 0
    assert user_mfa.locked_until is None
    assert RecoveryCode.objects.filter(user=sa, used_at__isnull=True).count() == 0

    # La session existante est immédiatement invalidée.
    assert sa_client.get("/api/v1/internal/companies").status_code in (401, 403)

    # AuditLog inclut incident_ref, reason et os_operator.
    audit = AuditLog.objects.get(action=AuditAction.INTERNAL_RECOVERY_RESET_MFA)
    assert audit.metadata["incident_ref"] == "INC-2026-101"
    assert audit.metadata["reason"] == "Phone destroyed during travel"
    assert bool(audit.metadata["os_operator"])

    # La prochaine connexion impose mfa_enrollment.
    fresh_client = APIClient()
    login_resp = fresh_client.post(
        "/api/v1/auth/login",
        {"email": sa.email, "password": "StrongPass!2026"},
        format="json",
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["next_step"] == "mfa_enrollment_required"


@pytest.mark.django_db
@override_settings(
    PASSWORD_HASHERS=["django.contrib.auth.hashers.Argon2PasswordHasher"],
)
def test_recover_replace_admin_mode_revokes_old_and_keeps_bootstrap_locked(monkeypatch, caplog):
    """Vérifie --mode replace-admin : crée un remplaçant Argon2id et verrouille le bootstrap."""
    old_sa, old_client = _create_internal_user("internal_super_admin", prefix="sa-old")
    old_nonce = old_sa.session_nonce
    replacement_pw = "Repl@ceSuperAdm1n!2026"

    monkeypatch.setenv("SIKAID_BREAK_GLASS_ENABLED", "true")
    monkeypatch.setenv("SIKAID_REPLACE_PW", replacement_pw)

    stdout = io.StringIO()
    stderr = io.StringIO()
    with caplog.at_level(logging.DEBUG):
        call_command(
            "recover_internal_super_admin",
            "--mode",
            "replace-admin",
            "--incident-ref",
            "INC-2026-202",
            "--reason",
            "Emergency founder departure",
            "--new-email",
            "recovery.admin@sikaid.tg",
            "--revoke-email",
            old_sa.email,
            "--deactivate-old",
            "--password-env",
            "SIKAID_REPLACE_PW",
            stdout=stdout,
            stderr=stderr,
        )

    new_sa = User.objects.get(email="recovery.admin@sikaid.tg")
    assert new_sa.password.startswith("argon2$argon2id$")
    assert new_sa.is_internal_staff is True
    assert new_sa.is_email_verified is True
    assert (
        InternalRoleAssignment.objects.filter(
            user=new_sa,
            role__code="internal_super_admin",
            status=InternalRoleAssignmentStatus.ACTIVE,
        ).exists()
        is True
    )

    old_sa.refresh_from_db()
    assert old_sa.is_internal_staff is False
    assert old_sa.is_active is False
    assert old_sa.session_nonce != old_nonce
    assert (
        InternalRoleAssignment.objects.filter(
            user=old_sa,
            status=InternalRoleAssignmentStatus.REVOKED,
        ).exists()
        is True
    )
    assert old_client.get("/api/v1/internal/companies").status_code in (401, 403)

    audit = AuditLog.objects.get(action=AuditAction.INTERNAL_RECOVERY_REPLACE_ADMIN)
    assert audit.metadata["incident_ref"] == "INC-2026-202"
    assert audit.metadata["reason"] == "Emergency founder departure"
    assert audit.metadata["revoked_user_id"] == str(old_sa.id)
    assert audit.metadata["deactivated_old"] is True
    assert bool(audit.metadata["os_operator"])

    # Aucune fuite de mot de passe où que ce soit.
    assert replacement_pw not in stdout.getvalue()
    assert replacement_pw not in stderr.getvalue()
    assert replacement_pw not in caplog.text
    assert replacement_pw not in str(audit.metadata)

    # La connexion du nouvel admin impose mfa_enrollment.
    new_client = APIClient()
    login_resp = new_client.post(
        "/api/v1/auth/login",
        {"email": new_sa.email, "password": replacement_pw},
        format="json",
    )
    assert login_resp.status_code == 200
    assert login_resp.json()["next_step"] == "mfa_enrollment_required"

    # bootstrap_internal_super_admin reste définitivement verrouillé.
    with pytest.raises(CommandError):
        call_command(
            "bootstrap_internal_super_admin",
            "--email",
            "another.root@sikaid.tg",
            "--password-env",
            "SIKAID_REPLACE_PW",
        )


@pytest.mark.django_db
def test_bootstrap_supports_stdin_and_interactive_getpass(monkeypatch):
    """Vérifie --password-stdin et la confirmation interactive via getpass."""
    seed_rbac_reference_data()
    stdin_pw = "StdinStr0ngPass!2026"
    with patch("sys.stdin", io.StringIO(f"{stdin_pw}\n")):
        call_command(
            "bootstrap_internal_super_admin",
            "--email",
            "stdin.admin@sikaid.tg",
            "--password-stdin",
        )

    user = User.objects.get(email="stdin.admin@sikaid.tg")
    assert user.check_password(stdin_pw)

    # Une divergence getpass interactive en mode replace-admin échoue proprement.
    monkeypatch.setenv("SIKAID_BREAK_GLASS_ENABLED", "true")
    with (
        patch("getpass.getpass", side_effect=["MismatchPass!1", "MismatchPass!2"]),
        pytest.raises(CommandError),
    ):
        call_command(
            "recover_internal_super_admin",
            "--mode",
            "replace-admin",
            "--incident-ref",
            "INC-2026-303",
            "--reason",
            "Test mismatch",
            "--new-email",
            "mismatch.admin@sikaid.tg",
        )
