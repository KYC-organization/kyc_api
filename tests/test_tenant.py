"""Tests PostgreSQL 16 + Redis (Étape 7B) : RBAC tenant, invitations, équipe, clôture, clés."""

import ast
import json
import logging
import re
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pyotp
import pytest
from django.core import mail
from django.core.cache import cache
from django.db import close_old_connections
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.models import APIKey, APIKeyEnvironment, APIKeyStatus
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import (
    Company,
    CompanyStatus,
    Invitation,
    InvitationStatus,
    Membership,
    MembershipStatus,
    Role,
)
from apps.companies.services.governance import transfer_ownership
from apps.companies.services.mfa_policy import user_requires_mandatory_mfa
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa import encrypt_totp_secret, generate_totp_secret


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
    """Active la MFA TOTP sur un utilisateur et retourne le secret en clair pour les tests."""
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


def _create_company_with_owner(
    name: str,
    *,
    status: str = CompanyStatus.ACTIVE,
) -> tuple[Company, dict[str, Role], User, Membership, APIClient, str]:
    """Crée une entreprise, ses 4 rôles système et un Owner authentifié avec MFA."""
    company = Company.objects.create(
        name=name,
        slug=f"co-{uuid.uuid4().hex[:10]}",
        country_code="TG",
        status=status,
    )
    roles = create_tenant_system_roles(company)
    owner = _create_user("owner")
    owner_secret = _enable_mfa(owner)
    membership = Membership.objects.create(
        user=owner,
        company=company,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    client = _login_client(owner, totp_secret=owner_secret)
    return company, roles, owner, membership, client, owner_secret


def _extract_invitation_token(email_body: str) -> str:
    """Extrait le jeton d'invitation brut du corps de l'email envoyé."""
    match = re.search(r"\) : ([A-Za-z0-9_-]+)", email_body)
    assert match is not None, f"Invitation token not found in email body: {email_body!r}"
    return match.group(1)


# ---------------------------------------------------------------------------
# 1. Isolation inter-tenants sur TOUS les endpoints + RBAC temps réel + garde MFA
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_cross_tenant_isolation_uniform_403_realtime_rbac_and_mfa_gate() -> None:
    """Chaque endpoint tenant isole l'accès inter-tenants et réévalue le RBAC en direct."""
    cache.clear()
    company_a, roles_a, _owner_a, _mem_a, client_a, _ = _create_company_with_owner("Tenant A")
    company_b, roles_b, _owner_b, mem_b, _client_b, _ = _create_company_with_owner("Tenant B")
    fake_company_id = uuid.uuid4()
    fake_obj_id = uuid.uuid4()

    # Crée de vrais objets dans l'entreprise B pour que les IDs inter-tenants existent en base.
    inv_b = Invitation.objects.create(
        company=company_b,
        email="invitee-b@sikaid.tg",
        role=roles_b["viewer"],
        token_hash=uuid.uuid4().hex * 2,
        status=InvitationStatus.PENDING,
        expires_at=timezone.now() + timedelta(days=7),
    )
    key_b = APIKey.objects.create(
        company=company_b,
        name="Key B",
        environment=APIKeyEnvironment.SANDBOX,
        prefix=f"sk_test_{uuid.uuid4().hex[:12]}",
        key_hash=uuid.uuid4().hex * 2,
        pepper_version=1,
        default_ttl_days=90,
        expires_at=timezone.now() + timedelta(days=30),
        status=APIKeyStatus.ACTIVE,
    )

    endpoints: list[tuple[str, str, dict[str, Any] | None]] = [
        ("get", "/api/v1/companies/{cid}", None),
        ("get", "/api/v1/companies/{cid}/invitations", None),
        (
            "post",
            "/api/v1/companies/{cid}/invitations",
            {"email": "x@sikaid.tg", "role_id": str(roles_b["viewer"].id)},
        ),
        ("post", f"/api/v1/companies/{{cid}}/invitations/{inv_b.id}/revoke", {}),
        ("get", "/api/v1/companies/{cid}/members", None),
        (
            "patch",
            f"/api/v1/companies/{{cid}}/members/{mem_b.id}/role",
            {"role_id": str(roles_b["viewer"].id)},
        ),
        ("delete", f"/api/v1/companies/{{cid}}/members/{mem_b.id}", {}),
        ("get", "/api/v1/companies/{cid}/roles", None),
        (
            "post",
            "/api/v1/companies/{cid}/roles",
            {"name": "Hack", "permissions": ["company.read"]},
        ),
        ("patch", f"/api/v1/companies/{{cid}}/roles/{roles_b['viewer'].id}", {"name": "X"}),
        ("delete", f"/api/v1/companies/{{cid}}/roles/{roles_b['viewer'].id}", None),
        (
            "post",
            "/api/v1/companies/{cid}/transfer-ownership",
            {"target_membership_id": str(mem_b.id)},
        ),
        ("post", "/api/v1/companies/{cid}/close", {}),
        ("get", "/api/v1/companies/{cid}/api-keys", None),
        (
            "post",
            "/api/v1/companies/{cid}/api-keys",
            {"name": "K", "environment": "sandbox", "scopes": ["api_key:whoami"]},
        ),
        ("post", f"/api/v1/companies/{{cid}}/api-keys/{key_b.id}/rotate", {}),
        ("post", f"/api/v1/companies/{{cid}}/api-keys/{key_b.id}/revoke", {}),
        ("post", f"/api/v1/companies/{{cid}}/api-keys/{fake_obj_id}/revoke", {}),
    ]

    for method, template, payload in endpoints:
        fn = getattr(client_a, method)
        resp_b = fn(template.format(cid=company_b.id), payload, format="json")
        resp_fake = fn(template.format(cid=fake_company_id), payload, format="json")
        assert resp_b.status_code == 403, f"Cross-tenant leak on {method} {template}"
        assert resp_fake.status_code == 403
        assert resp_b.json() == resp_fake.json()
        assert resp_b.json()["code"] == "TENANT_ACCESS_DENIED"

    # Réévaluation RBAC temps réel : rétrograder Admin en Viewer retire roles.manage aussitôt.
    admin_user = _create_user("admin-live")
    admin_secret = _enable_mfa(admin_user)
    admin_mem = Membership.objects.create(
        user=admin_user,
        company=company_a,
        role=roles_a["admin"],
        status=MembershipStatus.ACTIVE,
    )
    admin_client = _login_client(admin_user, totp_secret=admin_secret)
    ok_role = admin_client.post(
        f"/api/v1/companies/{company_a.id}/roles",
        {"name": "Ops Reader", "permissions": ["company.read"]},
        format="json",
    )
    assert ok_role.status_code == 201

    # Rétrograde en Viewer en base ; la requête suivante DOIT être rejetée en 403.
    admin_mem.role = roles_a["viewer"]
    admin_mem.save(update_fields=["role"])
    denied_role = admin_client.post(
        f"/api/v1/companies/{company_a.id}/roles",
        {"name": "Ops Reader 2", "permissions": ["company.read"]},
        format="json",
    )
    assert denied_role.status_code == 403
    assert denied_role.json()["code"] == "TENANT_ACCESS_DENIED"

    # Viewer sans MFA lit les membres ; Owner sans mfa_verified_at est bloqué par la garde MFA.
    viewer = _create_user("viewer-nomfa")
    Membership.objects.create(
        user=viewer,
        company=company_a,
        role=roles_a["viewer"],
        status=MembershipStatus.ACTIVE,
    )
    viewer_client = _login_client(viewer)
    assert viewer_client.get(f"/api/v1/companies/{company_a.id}/members").status_code == 200

    session = client_a.session
    session.pop("mfa_verified_at", None)
    session.save()
    mfa_blocked = client_a.get(f"/api/v1/companies/{company_a.id}/members")
    assert mfa_blocked.status_code == 403
    assert mfa_blocked.json()["code"] == "MFA_REQUIRED"


# ---------------------------------------------------------------------------
# 2. Cycle de vie des invitations, gardes statut et réactivation de membre retiré (§5.2)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_invitations_lifecycle_status_gates_and_removed_membership_reactivation(
    django_capture_on_commit_callbacks,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Les invitations exigent sandbox/active, réactivent un Membership retiré et la MFA."""
    cache.clear()
    mail.outbox.clear()
    company, roles, _owner, _owner_mem, owner_client, _ = _create_company_with_owner(
        "Invite Corp", status=CompanyStatus.SANDBOX
    )

    # Bloqué en pending_validation et suspended.
    for blocked_status in (CompanyStatus.PENDING_VALIDATION, CompanyStatus.SUSPENDED):
        company.status = blocked_status
        company.save(update_fields=["status"])
        blocked = owner_client.post(
            f"/api/v1/companies/{company.id}/invitations",
            {"email": "blocked@sikaid.tg", "role_id": str(roles["viewer"].id)},
            format="json",
        )
        assert blocked.status_code == 403
    company.status = CompanyStatus.SANDBOX
    company.save(update_fields=["status"])

    # Crée puis révoque une invitation en attente.
    with django_capture_on_commit_callbacks(execute=True):
        rev_create = owner_client.post(
            f"/api/v1/companies/{company.id}/invitations",
            {"email": "revoke-me@sikaid.tg", "role_id": str(roles["viewer"].id)},
            format="json",
        )
    assert rev_create.status_code == 201
    rev_token = _extract_invitation_token(mail.outbox[-1].body)
    rev_id = rev_create.json()["id"]
    rev_resp = owner_client.post(
        f"/api/v1/companies/{company.id}/invitations/{rev_id}/revoke",
        format="json",
    )
    assert rev_resp.status_code == 200
    assert rev_resp.json()["status"] == InvitationStatus.REVOKED

    # Un jeton révoqué ne peut pas être accepté.
    rev_user = _create_user("revoke-user")
    rev_user.email = "revoke-me@sikaid.tg"
    rev_user.save(update_fields=["email"])
    rev_client = _login_client(rev_user)
    assert (
        rev_client.post(
            "/api/v1/invitations/accept", {"token": rev_token}, format="json"
        ).status_code
        == 400
    )

    # Invitation -> acceptation Viewer -> retrait -> ré-invitation Admin sans MFA -> réactivé !
    target_user = _create_user("reinvite-member")
    mail.outbox.clear()
    with (
        caplog.at_level(logging.DEBUG),
        django_capture_on_commit_callbacks(execute=True),
    ):
        inv1 = owner_client.post(
            f"/api/v1/companies/{company.id}/invitations",
            {"email": target_user.email.upper(), "role_id": str(roles["viewer"].id)},
            format="json",
        )
    assert inv1.status_code == 201
    token1 = _extract_invitation_token(mail.outbox[0].body)
    assert token1 not in caplog.text

    target_client = _login_client(target_user)
    accept1 = target_client.post("/api/v1/invitations/accept", {"token": token1}, format="json")
    assert accept1.status_code == 200
    assert accept1.json()["reactivated"] is False
    assert accept1.json()["session_invalidated"] is False
    original_membership_id = accept1.json()["membership_id"]

    # Retire le membre.
    rem_resp = owner_client.delete(
        f"/api/v1/companies/{company.id}/members/{original_membership_id}",
        {"reason": "offboarding"},
        format="json",
    )
    assert rem_resp.status_code == 200
    assert rem_resp.json()["status"] == MembershipStatus.REMOVED

    # Ré-invite le MÊME utilisateur retiré comme Admin (rôle privilégié, sans MFA).
    mail.outbox.clear()
    with django_capture_on_commit_callbacks(execute=True):
        inv2 = owner_client.post(
            f"/api/v1/companies/{company.id}/invitations",
            {"email": target_user.email, "role_id": str(roles["admin"].id)},
            format="json",
        )
    assert inv2.status_code == 201
    token2 = _extract_invitation_token(mail.outbox[0].body)

    nonce_before = target_user.session_nonce
    accept2 = target_client.post("/api/v1/invitations/accept", {"token": token2}, format="json")
    assert accept2.status_code == 200
    body2 = accept2.json()
    assert body2["membership_id"] == original_membership_id  # Réactivé SUR PLACE !
    assert body2["reactivated"] is True
    assert body2["session_invalidated"] is True
    assert body2["mfa_enrollment_required"] is True

    membership = Membership.objects.get(pk=original_membership_id)
    assert membership.status == MembershipStatus.ACTIVE
    assert membership.removed_at is None
    assert membership.removal_reason == ""
    assert membership.role == roles["admin"]
    assert AuditLog.objects.filter(
        action=AuditAction.MEMBERSHIP_REACTIVATED,
        target_id=membership.id,
    ).exists()

    # Session invalidée et session_nonce tourné -> la connexion impose mfa_enrollment (§3.5).
    target_user.refresh_from_db()
    assert target_user.session_nonce != nonce_before
    assert target_client.get(f"/api/v1/companies/{company.id}/members").status_code in (401, 403)

    relogin = target_client.post(
        "/api/v1/auth/login",
        {"email": target_user.email, "password": "StrongPass!2026"},
        format="json",
    )
    assert relogin.status_code == 200
    assert relogin.json()["next_step"] == "mfa_enrollment_required"
    enroll = target_client.post("/api/v1/auth/mfa/enroll")
    assert enroll.status_code == 200
    confirm = target_client.post(
        "/api/v1/auth/mfa/confirm",
        {"code": _totp_code(enroll.json()["secret"])},
        format="json",
    )
    assert confirm.status_code == 200
    assert target_client.get(f"/api/v1/companies/{company.id}/members").status_code == 200


# ---------------------------------------------------------------------------
# 3. Équipe et rôles personnalisés : non-escalade, dernier Owner, promotion MFA (§5.2)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_team_non_escalation_last_owner_custom_roles_and_promotion_mfa_flow() -> None:
    """Applique non-escalade, protection du dernier Owner, gardes rôles et promotion MFA."""
    cache.clear()
    company, roles, _owner, owner_mem, owner_client, _ = _create_company_with_owner("RBAC Corp")

    admin_user = _create_user("admin-1")
    admin_secret = _enable_mfa(admin_user)
    admin_mem = Membership.objects.create(
        user=admin_user, company=company, role=roles["admin"], status=MembershipStatus.ACTIVE
    )
    admin_client = _login_client(admin_user, totp_secret=admin_secret)

    other_admin = _create_user("admin-2")
    other_admin_mem = Membership.objects.create(
        user=other_admin, company=company, role=roles["admin"], status=MembershipStatus.ACTIVE
    )

    viewer = _create_user("viewer-prom")
    viewer_mem = Membership.objects.create(
        user=viewer, company=company, role=roles["viewer"], status=MembershipStatus.ACTIVE
    )
    viewer_client = _login_client(viewer)
    assert viewer_client.get(f"/api/v1/companies/{company.id}/members").status_code == 200

    # Le dernier Owner actif NE PEUT PAS être rétrogradé ni retiré.
    demote_last = owner_client.patch(
        f"/api/v1/companies/{company.id}/members/{owner_mem.id}/role",
        {"role_id": str(roles["admin"].id)},
        format="json",
    )
    assert demote_last.status_code == 409
    assert demote_last.json()["code"] == "LAST_OWNER_PROTECTED"
    remove_last = owner_client.delete(
        f"/api/v1/companies/{company.id}/members/{owner_mem.id}",
        format="json",
    )
    assert remove_last.status_code == 409
    assert remove_last.json()["code"] == "LAST_OWNER_PROTECTED"

    # Un Admin NE PEUT PAS assigner Owner/Admin ni s'éditer, éditer Owner ou un autre Admin.
    for target_id, target_role in (
        (viewer_mem.id, roles["admin"].id),
        (viewer_mem.id, roles["owner"].id),
        (admin_mem.id, roles["viewer"].id),
        (owner_mem.id, roles["viewer"].id),
        (other_admin_mem.id, roles["viewer"].id),
    ):
        resp = admin_client.patch(
            f"/api/v1/companies/{company.id}/members/{target_id}/role",
            {"role_id": str(target_role)},
            format="json",
        )
        assert resp.status_code == 403
        assert resp.json()["code"] == "ROLE_ESCALATION_FORBIDDEN"

    assert (
        admin_client.delete(
            f"/api/v1/companies/{company.id}/members/{other_admin_mem.id}",
            format="json",
        ).status_code
        == 403
    )

    # Non-escalade stricte sur rôle personnalisé : permissions Owner et internes rejetées.
    for bad_perm in ("company.close", "members.manage_owners", "internal.companies.read"):
        bad_role = owner_client.post(
            f"/api/v1/companies/{company.id}/roles",
            {"name": f"Bad {bad_perm}", "permissions": ["company.read", bad_perm]},
            format="json",
        )
        assert bad_role.status_code == 403
        assert bad_role.json()["code"] == "ROLE_ESCALATION_FORBIDDEN"

    # Un rôle système protégé ne peut être ni modifié ni supprimé.
    assert (
        owner_client.patch(
            f"/api/v1/companies/{company.id}/roles/{roles['viewer'].id}",
            {"name": "Hacked Viewer"},
            format="json",
        ).status_code
        == 403
    )
    assert (
        owner_client.delete(
            f"/api/v1/companies/{company.id}/roles/{roles['viewer'].id}",
        ).status_code
        == 403
    )

    # Crée un rôle perso, l'assigne au viewer, prouve le blocage 409 si utilisé, puis supprime.
    custom_resp = admin_client.post(
        f"/api/v1/companies/{company.id}/roles",
        {"name": "Compliance Auditor", "permissions": ["company.read", "audit_logs.read"]},
        format="json",
    )
    assert custom_resp.status_code == 201
    custom_role_id = custom_resp.json()["id"]

    assert (
        admin_client.patch(
            f"/api/v1/companies/{company.id}/members/{viewer_mem.id}/role",
            {"role_id": custom_role_id},
            format="json",
        ).status_code
        == 200
    )
    in_use_del = admin_client.delete(f"/api/v1/companies/{company.id}/roles/{custom_role_id}")
    assert in_use_del.status_code == 409
    assert in_use_del.json()["code"] == "ROLE_IN_USE"

    # L'Owner promeut viewer (sans MFA) -> Admin : tourne session_nonce et impose MFA.
    viewer_nonce_before = viewer.session_nonce
    promote = owner_client.patch(
        f"/api/v1/companies/{company.id}/members/{viewer_mem.id}/role",
        {"role_id": str(roles["admin"].id)},
        format="json",
    )
    assert promote.status_code == 200
    assert promote.json()["target_session_invalidated"] is True
    viewer.refresh_from_db()
    assert viewer.session_nonce != viewer_nonce_before
    assert viewer_client.get(f"/api/v1/companies/{company.id}/members").status_code in (401, 403)

    # Le rôle personnalisé inutilisé peut désormais être supprimé proprement.
    assert (
        admin_client.delete(f"/api/v1/companies/{company.id}/roles/{custom_role_id}").status_code
        == 204
    )

    # L'utilisateur promu termine login -> mfa/enroll -> mfa/confirm -> accès Admin ouvert.
    relogin = viewer_client.post(
        "/api/v1/auth/login",
        {"email": viewer.email, "password": "StrongPass!2026"},
        format="json",
    )
    assert relogin.json()["next_step"] == "mfa_enrollment_required"
    enroll = viewer_client.post("/api/v1/auth/mfa/enroll")
    confirm = viewer_client.post(
        "/api/v1/auth/mfa/confirm",
        {"code": _totp_code(enroll.json()["secret"])},
        format="json",
    )
    assert confirm.status_code == 200
    assert viewer_client.get(f"/api/v1/companies/{company.id}/members").status_code == 200


# ---------------------------------------------------------------------------
# 4. Transfert de propriété (§5.5) et clôture d'entreprise (§7.2)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_transfer_ownership_rules_mfa_invalidation_and_atomic_rollback() -> None:
    """Vérifie §5.5 : auto-transfert, TARGET_ALREADY_OWNER, rollback et MFA cible."""
    cache.clear()
    company, roles, owner, owner_mem, owner_client, _ = _create_company_with_owner("Transfer Corp")

    co_owner = _create_user("co-owner")
    co_owner_mem = Membership.objects.create(
        user=co_owner, company=company, role=roles["owner"], status=MembershipStatus.ACTIVE
    )
    viewer = _create_user("successor")
    viewer_mem = Membership.objects.create(
        user=viewer, company=company, role=roles["viewer"], status=MembershipStatus.ACTIVE
    )
    viewer_client = _login_client(viewer)

    # Auto-transfert -> 400.
    self_resp = owner_client.post(
        f"/api/v1/companies/{company.id}/transfer-ownership",
        {"target_membership_id": str(owner_mem.id)},
        format="json",
    )
    assert self_resp.status_code == 400
    assert self_resp.json()["code"] == "INVALID_OWNERSHIP_TRANSFER"

    # Cible déjà Owner -> 409 TARGET_ALREADY_OWNER.
    already_resp = owner_client.post(
        f"/api/v1/companies/{company.id}/transfer-ownership",
        {"target_membership_id": str(co_owner_mem.id)},
        format="json",
    )
    assert already_resp.status_code == 409
    assert already_resp.json()["code"] == "TARGET_ALREADY_OWNER"

    # Rollback atomique complet sur panne en transaction : ni rôle ni session_nonce modifiés.
    viewer_nonce = viewer.session_nonce
    with (
        patch(
            "apps.companies.services.governance.record_audit_event",
            side_effect=RuntimeError("audit boom"),
        ),
        pytest.raises(RuntimeError, match="audit boom"),
    ):
        owner_client.post(
            f"/api/v1/companies/{company.id}/transfer-ownership",
            {"target_membership_id": str(viewer_mem.id)},
            format="json",
        )
    owner_mem.refresh_from_db()
    viewer_mem.refresh_from_db()
    viewer.refresh_from_db()
    assert owner_mem.role == roles["owner"]
    assert viewer_mem.role == roles["viewer"]
    assert viewer.session_nonce == viewer_nonce

    # Transfert nominal -> viewer devient Owner, ex-Owner Admin, session viewer invalidée.
    ok = owner_client.post(
        f"/api/v1/companies/{company.id}/transfer-ownership",
        {"target_membership_id": str(viewer_mem.id)},
        format="json",
    )
    assert ok.status_code == 200
    assert ok.json()["target_session_invalidated"] is True
    owner_mem.refresh_from_db()
    viewer_mem.refresh_from_db()
    viewer.refresh_from_db()
    assert viewer_mem.role == roles["owner"]
    assert owner_mem.role == roles["admin"]
    assert viewer.session_nonce != viewer_nonce
    assert viewer_client.get(f"/api/v1/companies/{company.id}/members").status_code in (401, 403)
    assert AuditLog.objects.filter(
        action=AuditAction.COMPANY_OWNERSHIP_TRANSFERRED,
        company_id=company.id,
    ).exists()


@pytest.mark.django_db(transaction=True)
def test_transfer_ownership_concurrent_requests_never_leave_zero_owners() -> None:
    """Deux transferts concurrents sérialisent sous verrous PG en gardant >= 1 Owner."""
    cache.clear()
    company, roles, owner, owner_mem, owner_client, _ = _create_company_with_owner(
        "Concurrent Transfer"
    )
    t1 = _create_user("cand-1")
    t2 = _create_user("cand-2")
    m1 = Membership.objects.create(
        user=t1, company=company, role=roles["admin"], status=MembershipStatus.ACTIVE
    )
    m2 = Membership.objects.create(
        user=t2, company=company, role=roles["viewer"], status=MembershipStatus.ACTIVE
    )
    session_hash = owner_client.session["_auth_user_hash"]
    mfa_verified_at = owner_client.session["mfa_verified_at"]

    def _run_transfer(target_membership_id: uuid.UUID) -> str:
        close_old_connections()
        try:
            transfer_ownership(
                company_id=company.id,
                actor_id=owner.id,
                target_membership_id=target_membership_id,
                session_hash=session_hash,
                session_mfa_verified_at=mfa_verified_at,
                request_meta={"ip_address": "127.0.0.1", "user_agent": "", "request_id": ""},
            )
            return "ok"
        except Exception as exc:
            return getattr(exc, "code", type(exc).__name__)
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        f1 = pool.submit(_run_transfer, m1.id)
        f2 = pool.submit(_run_transfer, m2.id)
        outcomes = sorted([f1.result(), f2.result()])

    assert outcomes.count("ok") == 1
    active_owners = Membership.objects.filter(
        company=company, status=MembershipStatus.ACTIVE, role__code="owner"
    ).count()
    assert active_owners == 1


@pytest.mark.django_db
def test_close_company_removes_members_revokes_invitations_and_api_keys_and_clears_mfa() -> None:
    """close_company ferme membres/invitations/clés API, émet un AuditLog et lève la MFA."""
    cache.clear()
    company, roles, owner, owner_mem, owner_client, _ = _create_company_with_owner("Closing Corp")
    member = _create_user("closing-member")
    member_mem = Membership.objects.create(
        user=member, company=company, role=roles["analyst"], status=MembershipStatus.ACTIVE
    )
    pending_inv = Invitation.objects.create(
        company=company,
        email="pending-close@sikaid.tg",
        role=roles["viewer"],
        token_hash=uuid.uuid4().hex * 2,
        status=InvitationStatus.PENDING,
        expires_at=timezone.now() + timedelta(days=5),
    )
    create_key = owner_client.post(
        f"/api/v1/companies/{company.id}/api-keys",
        {"name": "Active Key", "environment": "live", "scopes": ["api_key:whoami"]},
        format="json",
    )
    assert create_key.status_code == 201
    key_id = create_key.json()["id"]
    assert user_requires_mandatory_mfa(owner) is True

    close_resp = owner_client.post(f"/api/v1/companies/{company.id}/close", format="json")
    assert close_resp.status_code == 200
    body = close_resp.json()
    assert body["status"] == CompanyStatus.CLOSED
    assert body["removed_memberships_count"] == 2
    assert body["revoked_invitations_count"] == 1
    assert body["revoked_api_keys_count"] == 1

    company.refresh_from_db()
    owner_mem.refresh_from_db()
    member_mem.refresh_from_db()
    pending_inv.refresh_from_db()
    api_key = APIKey.objects.get(pk=key_id)

    assert company.status == CompanyStatus.CLOSED
    assert company.closed_at is not None
    assert company.closed_by == owner
    assert owner_mem.status == MembershipStatus.REMOVED
    assert owner_mem.removal_reason == "company_closed"
    assert member_mem.status == MembershipStatus.REMOVED
    assert pending_inv.status == InvitationStatus.REVOKED
    assert api_key.status == APIKeyStatus.REVOKED
    assert api_key.revoked_by == owner
    assert AuditLog.objects.filter(
        action=AuditAction.COMPANY_CLOSED,
        company_id=company.id,
    ).exists()

    # Une entreprise clôturée est exclue de la MFA obligatoire (§7.2).
    assert user_requires_mandatory_mfa(owner) is False

    # L'ex-membre reçoit 403 COMPANY_CLOSED ; un tiers reçoit 403 TENANT_ACCESS_DENIED.
    closed_read = owner_client.get(f"/api/v1/companies/{company.id}")
    assert closed_read.status_code == 403
    assert closed_read.json()["code"] == "COMPANY_CLOSED"

    outsider = _create_user("outsider")
    outsider_client = _login_client(outsider)
    outsider_read = outsider_client.get(f"/api/v1/companies/{company.id}")
    assert outsider_read.status_code == 403
    assert outsider_read.json()["code"] == "TENANT_ACCESS_DENIED"


# ---------------------------------------------------------------------------
# 5. Endpoints HTTP des clés API + preuve AST/runtime du post_lock_guard obligatoire
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_api_key_endpoints_company_status_rules_and_runtime_post_lock_guard() -> None:
    """Vérifie le CRUD HTTP des clés API, révocation Owner en suspension et garde post-lock."""
    cache.clear()
    company, roles, owner, _owner_mem, owner_client, _ = _create_company_with_owner(
        "Keys Corp", status=CompanyStatus.SANDBOX
    )
    admin = _create_user("key-admin")
    admin_secret = _enable_mfa(admin)
    Membership.objects.create(
        user=admin, company=company, role=roles["admin"], status=MembershipStatus.ACTIVE
    )
    admin_client = _login_client(admin, totp_secret=admin_secret)

    # Le mode sandbox autorise sk_test_* et interdit sk_live_*.
    live_in_sandbox = admin_client.post(
        f"/api/v1/companies/{company.id}/api-keys",
        {"name": "Bad Live", "environment": "live", "scopes": ["api_key:whoami"]},
        format="json",
    )
    assert live_in_sandbox.status_code == 403
    assert live_in_sandbox.json()["code"] == "LIVE_KEYS_FORBIDDEN_IN_SANDBOX"

    created = admin_client.post(
        f"/api/v1/companies/{company.id}/api-keys",
        {"name": "Sandbox Key", "environment": "sandbox", "scopes": ["api_key:whoami"]},
        format="json",
    )
    assert created.status_code == 201
    assert created["Cache-Control"] == "no-store"
    assert created.json()["raw_key"].startswith("sk_test_")
    key_id = created.json()["id"]

    # La liste retourne les métadonnées sans raw_key ni key_hash.
    listed = admin_client.get(f"/api/v1/companies/{company.id}/api-keys")
    assert listed.status_code == 200
    assert len(listed.json()) == 1
    assert "raw_key" not in listed.json()[0]
    assert "key_hash" not in listed.json()[0]

    # La rotation avec grace=0 révoque l'ancienne clé et renvoie la nouvelle raw_key une fois.
    rotated = admin_client.post(
        f"/api/v1/companies/{company.id}/api-keys/{key_id}/rotate",
        {"grace_period_hours": 0},
        format="json",
    )
    assert rotated.status_code == 201
    assert rotated["Cache-Control"] == "no-store"
    new_key_id = rotated.json()["id"]
    assert APIKey.objects.get(pk=key_id).status == APIKeyStatus.REVOKED

    # Suspendue : Admin NE PEUT créer, tourner ni révoquer ; Owner PEUT révoquer en urgence !
    company.status = CompanyStatus.SUSPENDED
    company.save(update_fields=["status"])
    assert (
        owner_client.post(
            f"/api/v1/companies/{company.id}/api-keys",
            {"name": "Blocked", "environment": "sandbox", "scopes": ["api_key:whoami"]},
            format="json",
        ).status_code
        == 403
    )
    assert (
        owner_client.post(
            f"/api/v1/companies/{company.id}/api-keys/{new_key_id}/rotate",
            {},
            format="json",
        ).status_code
        == 403
    )
    admin_revoke_suspended = admin_client.post(
        f"/api/v1/companies/{company.id}/api-keys/{new_key_id}/revoke",
        format="json",
    )
    assert admin_revoke_suspended.status_code == 403
    assert admin_revoke_suspended.json()["code"] == "OWNER_REQUIRED_FOR_SUSPENDED_REVOKE"

    owner_revoke_suspended = owner_client.post(
        f"/api/v1/companies/{company.id}/api-keys/{new_key_id}/revoke",
        format="json",
    )
    assert owner_revoke_suspended.status_code == 200
    assert owner_revoke_suspended.json()["status"] == APIKeyStatus.REVOKED

    # Preuve runtime de post_lock_guard : une rotation concurrente de session_nonce entre
    # la vérification de permission et le verrou interrompt create_api_key en 401.
    company.status = CompanyStatus.ACTIVE
    company.save(update_fields=["status"])
    before_count = APIKey.objects.filter(company=company).count()

    from apps.api_keys.services import lifecycle as lifecycle_mod

    real_lock = lifecycle_mod._lock_company_and_actor

    def _rotate_nonce_then_lock(**kwargs: Any) -> Any:
        User.objects.filter(pk=owner.pk).update(session_nonce=uuid.uuid4())
        return real_lock(**kwargs)

    with patch.object(
        lifecycle_mod,
        "_lock_company_and_actor",
        side_effect=_rotate_nonce_then_lock,
    ):
        aborted = owner_client.post(
            f"/api/v1/companies/{company.id}/api-keys",
            {"name": "Should Abort", "environment": "live", "scopes": ["api_key:whoami"]},
            format="json",
        )
    assert aborted.status_code == 401
    assert aborted.json()["code"] == "SESSION_EXPIRED"
    assert APIKey.objects.filter(company=company).count() == before_count


def test_all_api_key_endpoints_pass_non_null_post_lock_guard() -> None:
    """Preuve AST statique que les vues HTTP passent un vrai post_lock_guard aux services."""
    target_services = {"create_api_key", "rotate_api_key", "revoke_api_key"}
    apps_root = Path(__file__).resolve().parent.parent / "apps"
    observed_calls: list[str] = []

    for view_path in sorted(apps_root.rglob("views.py")):
        tree = ast.parse(view_path.read_text(encoding="utf-8"), filename=str(view_path))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func_name = (
                node.func.id
                if isinstance(node.func, ast.Name)
                else node.func.attr
                if isinstance(node.func, ast.Attribute)
                else None
            )
            if func_name not in target_services:
                continue
            observed_calls.append(func_name)
            guard_kw = next((kw for kw in node.keywords if kw.arg == "post_lock_guard"), None)
            assert guard_kw is not None, (
                f"{view_path}:{node.lineno} calls {func_name} without guard"
            )
            assert not (
                isinstance(guard_kw.value, ast.Constant) and guard_kw.value.value is None
            ), f"{view_path}:{node.lineno} passes post_lock_guard=None to {func_name}"

    assert set(observed_calls) == target_services


# ---------------------------------------------------------------------------
# 6. Non-régression : register et password-reset sous SessionTimeoutMiddleware
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_register_and_password_reset_exempt_under_session_timeout_middleware(
    django_capture_on_commit_callbacks,
) -> None:
    """Les sessions actives ou expirées ne bloquent pas register/reset ni ne prolongent l'idle."""
    cache.clear()
    mail.outbox.clear()
    user = _create_user("middleware-nonreg")
    base_time = timezone.now()

    with patch("django.utils.timezone.now", return_value=base_time):
        client = _login_client(user)
    initial_last_activity = client.session["last_activity_at"]

    # Session active (+120s > throttle 60s) : appeler register et password-reset réussit
    # et NE DOIT PAS rafraîchir last_activity_at.
    t_120 = base_time + timedelta(seconds=120)
    with (
        patch("django.utils.timezone.now", return_value=t_120),
        django_capture_on_commit_callbacks(execute=True),
    ):
        reg_ok = client.post(
            "/api/v1/auth/register",
            {"email": f"new-mid-{uuid.uuid4().hex[:6]}@sikaid.tg", "password": "StrongPass!2026#Z"},
            format="json",
        )
        reset_req_ok = client.post(
            "/api/v1/auth/password-reset/request",
            {"email": user.email},
            format="json",
        )
    assert reg_ok.status_code == 202
    assert reset_req_ok.status_code == 202
    assert client.session["last_activity_at"] == initial_last_activity

    # Session expirée par inactivité (+45 min > 30 min) : register et password-reset DOIVENT
    # réussir (jamais interceptés par 401 SESSION_IDLE_TIMEOUT).
    t_expired = base_time + timedelta(minutes=45)
    with (
        patch("django.utils.timezone.now", return_value=t_expired),
        django_capture_on_commit_callbacks(execute=True),
    ):
        reg_expired_cookie = client.post(
            "/api/v1/auth/register",
            {"email": f"exp-mid-{uuid.uuid4().hex[:6]}@sikaid.tg", "password": "StrongPass!2026#Z"},
            format="json",
        )
        reset_expired_cookie = client.post(
            "/api/v1/auth/password-reset/request",
            {"email": user.email},
            format="json",
        )
    assert reg_expired_cookie.status_code == 202
    assert reset_expired_cookie.status_code == 202

    # Une route voisine non listée partageant le préfixe DOIT rester bloquée (match exact).
    with patch("django.utils.timezone.now", return_value=t_expired):
        prefix_neighbor = client.post("/api/v1/auth/register/extra", {}, format="json")
    assert prefix_neighbor.status_code == 401
    assert prefix_neighbor.json()["code"] == "SESSION_IDLE_TIMEOUT"

    # Une vraie route authentifiée voisine sous /api/v1/auth/ DOIT aussi subir le timeout.
    with patch("django.utils.timezone.now", return_value=base_time):
        client2 = _login_client(user)
    with patch("django.utils.timezone.now", return_value=t_expired):
        auth_neighbor = client2.post("/api/v1/auth/mfa/disable", {}, format="json")
    assert auth_neighbor.status_code == 401
    assert auth_neighbor.json()["code"] == "SESSION_IDLE_TIMEOUT"

    # Et aucune fuite de champ sensible dans les métadonnées d'audit de ce test.
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "metadata")))
    assert "StrongPass!2026#Z" not in audit_blob
