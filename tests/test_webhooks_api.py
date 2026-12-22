"""Tests Phase 6 (Lot 4) : API webhooks Dashboard + B2B, RBAC, MFA, CSRF, SSRF et isolation."""

import json
import logging
import socket
import uuid
from unittest.mock import patch

import httpx
import pyotp
import pytest
from django.test import override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from apps.api_keys.models import APIKeyEnvironment
from apps.api_keys.services import create_api_key
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import (
    Company,
    CompanyStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa import encrypt_totp_secret, generate_totp_secret
from apps.webhooks.models import (
    WebhookDelivery,
    WebhookDeliveryStatus,
    WebhookEndpoint,
    WebhookEventType,
)
from apps.webhooks.services.crypto import (
    decrypt_webhook_secret,
    encrypt_webhook_secret,
    generate_webhook_signing_secret,
)
from apps.webhooks.services.delivery import run_webhook_delivery
from apps.webhooks.services.retry_policy import ERROR_ENDPOINT_DISABLED
from apps.webhooks.services.signing import HEADER_SIGNATURE, verify_webhook_signature

_FAKE_PUBLIC_IP = "93.184.216.34"


def _fake_getaddrinfo(
    host: str,
    port: int,
    *args: object,
    **kwargs: object,
) -> list[tuple[object, ...]]:
    """Résolveur DNS déterministe pour les tests API sans dépendance réseau externe."""
    if host in {"internal.corp.local", "private.example"}:
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("10.0.0.15", port))]
    return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (_FAKE_PUBLIC_IP, port))]


def _create_user(prefix: str, *, password: str = "StrongPass!2026") -> User:
    """Crée un utilisateur actif avec email vérifié."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password=password,
        is_active=True,
        is_email_verified=True,
    )


def _enable_mfa(user: User) -> str:
    """Active TOTP MFA sur un utilisateur et retourne le secret brut de test."""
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
    enforce_csrf_checks: bool = False,
) -> APIClient:
    """Authentifie un APIClient en session (avec vérification MFA TOTP si fournie)."""
    client = APIClient(enforce_csrf_checks=enforce_csrf_checks)
    if enforce_csrf_checks:
        csrf_resp = client.get("/api/v1/auth/csrf")
        assert csrf_resp.status_code == 200
        csrf_token = client.cookies["csrftoken"].value
        headers = {"HTTP_X_CSRFTOKEN": csrf_token}
    else:
        headers = {}

    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": password},
        format="json",
        **headers,
    )
    assert login_resp.status_code == 200
    if totp_secret is not None:
        if enforce_csrf_checks:
            csrf_token = client.cookies["csrftoken"].value
            headers = {"HTTP_X_CSRFTOKEN": csrf_token}
        verify_resp = client.post(
            "/api/v1/auth/mfa/verify",
            {"code": pyotp.TOTP(totp_secret).now()},
            format="json",
            **headers,
        )
        assert verify_resp.status_code == 200
    return client


def _create_company_with_roles(
    prefix: str,
    *,
    status: str = CompanyStatus.ACTIVE,
) -> tuple[Company, User, APIClient]:
    """Crée une entreprise, ses rôles système et un Owner authentifié avec MFA."""
    suffix = uuid.uuid4().hex[:8]
    company = Company.objects.create(
        name=f"Webhook Co {prefix}-{suffix}",
        slug=f"wh-{prefix}-{suffix}",
        status=status,
    )
    roles = create_tenant_system_roles(company)
    owner = _create_user(f"owner-{prefix}")
    Membership.objects.create(
        company=company,
        user=owner,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    totp_secret = _enable_mfa(owner)
    client = _login_client(owner, totp_secret=totp_secret)
    return company, owner, client


def _add_member_client(
    company: Company,
    role_code: str,
    *,
    with_mfa: bool = True,
) -> tuple[User, APIClient]:
    """Ajoute un membre avec le rôle système demandé et retourne son client authentifié."""
    role = Role.objects.get(company=company, scope=RBACScope.TENANT, code=role_code)
    user = _create_user(role_code)
    Membership.objects.create(
        company=company,
        user=user,
        role=role,
        status=MembershipStatus.ACTIVE,
    )
    totp_secret = _enable_mfa(user) if with_mfa else None
    client = _login_client(user, totp_secret=totp_secret)
    return user, client


def _seed_endpoint_and_delivery(
    company: Company,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
    status: str = WebhookDeliveryStatus.SUCCEEDED,
    verification_id: uuid.UUID | None = None,
) -> tuple[WebhookEndpoint, WebhookDelivery]:
    """Crée directement un endpoint et une livraison synthétique non-PII en base."""
    raw_secret, secret_prefix = generate_webhook_signing_secret()
    encrypted, key_version = encrypt_webhook_secret(raw_secret)
    endpoint = WebhookEndpoint.objects.create(
        company=company,
        environment=environment,
        url="https://hooks.client.example/sikaid",
        description="Endpoint de test",
        subscribed_events=[WebhookEventType.VERIFICATION_COMPLETED],
        secret_encrypted=encrypted,
        secret_key_version=key_version,
        secret_prefix=secret_prefix,
        is_active=True,
    )
    now = timezone.now()
    delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=environment,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        verification_id=verification_id or uuid.uuid4(),
        payload={
            "event_type": WebhookEventType.VERIFICATION_COMPLETED,
            "environment": environment,
            "data": {"status": "completed", "comparison_result": "match"},
        },
        status=status,
        attempt_count=1,
        max_attempts=5,
        last_http_status=200 if status == WebhookDeliveryStatus.SUCCEEDED else 503,
        last_error_code="" if status == WebhookDeliveryStatus.SUCCEEDED else "HTTP_503",
        last_duration_ms=42,
        delivered_at=now if status == WebhookDeliveryStatus.SUCCEEDED else None,
        failed_at=now if status == WebhookDeliveryStatus.FAILED else None,
    )
    return endpoint, delivery


# ---------------------------------------------------------------------------
# 1. Cycle de vie Dashboard : secret unique, rotation immédiate, soft-delete, AuditLog
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_dashboard_webhook_lifecycle_secret_once_rotate_soft_delete_and_audit(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Création, lecture, PATCH, rotation immédiate, soft-delete et zéro fuite dans les logs."""
    caplog.set_level(logging.DEBUG)
    company, _, client = _create_company_with_roles("life")
    base_url = f"/api/v1/companies/{company.id}/webhooks"

    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        create_resp = client.post(
            base_url,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": "https://hooks.client.example/events",
                "description": "Principal",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        )
    assert create_resp.status_code == 201
    assert create_resp["Cache-Control"] == "no-store"
    created_data = create_resp.json()
    endpoint_id = created_data["id"]
    initial_secret = created_data["signing_secret"]
    assert initial_secret.startswith("whsec_")
    assert "secret_encrypted" not in created_data

    # Liste et détail ne renvoient JAMAIS signing_secret ni secret_encrypted.
    list_resp = client.get(base_url)
    assert list_resp.status_code == 200
    assert list_resp["Cache-Control"] == "no-store"
    assert list_resp.json()["count"] == 1
    assert "signing_secret" not in list_resp.json()["results"][0]
    assert initial_secret not in json.dumps(list_resp.json())

    detail_resp = client.get(f"{base_url}/{endpoint_id}")
    assert detail_resp.status_code == 200
    assert "signing_secret" not in detail_resp.json()
    assert "secret_encrypted" not in detail_resp.json()

    # Modification PATCH (URL revalidée anti-SSRF + désactivation temporaire).
    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        patch_resp = client.patch(
            f"{base_url}/{endpoint_id}",
            {
                "url": "https://hooks.client.example/v2/events",
                "events": [
                    WebhookEventType.VERIFICATION_COMPLETED,
                    WebhookEventType.VERIFICATION_FAILED,
                ],
                "is_active": False,
            },
            format="json",
        )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["url"] == "https://hooks.client.example/v2/events"
    assert patch_resp.json()["is_active"] is False
    assert "signing_secret" not in patch_resp.json()

    # Rotation immédiate : nouveau secret stocké immédiatement et retourné une seule fois.
    rotate_resp = client.post(f"{base_url}/{endpoint_id}/rotate-secret")
    assert rotate_resp.status_code == 200
    assert rotate_resp["Cache-Control"] == "no-store"
    rotated_secret = rotate_resp.json()["signing_secret"]
    assert rotated_secret.startswith("whsec_")
    assert rotated_secret != initial_secret

    endpoint = WebhookEndpoint.objects.get(pk=endpoint_id)
    assert decrypt_webhook_secret(endpoint.secret_encrypted, endpoint.secret_key_version) == (
        rotated_secret
    )

    # Ajoute une livraison avant soft-delete pour vérifier que l'historique reste consultable.
    delivery = WebhookDelivery.objects.create(
        company=company,
        endpoint=endpoint,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
        status=WebhookDeliveryStatus.SUCCEEDED,
        attempt_count=1,
        last_http_status=200,
        last_duration_ms=35,
        delivered_at=timezone.now(),
    )

    # Soft-delete : désactive, horodate deleted_at, masque par défaut, bloque PATCH/rotate.
    delete_resp = client.delete(f"{base_url}/{endpoint_id}")
    assert delete_resp.status_code == 200
    assert delete_resp.json()["is_active"] is False
    assert delete_resp.json()["deleted_at"] is not None

    assert client.get(base_url).json()["count"] == 0
    assert client.get(f"{base_url}?include_deleted=true").json()["count"] == 1
    patch_deleted = client.patch(f"{base_url}/{endpoint_id}", {"is_active": True}, format="json")
    assert patch_deleted.status_code == 404
    assert client.post(f"{base_url}/{endpoint_id}/rotate-secret").status_code == 404

    # L'historique des livraisons de l'endpoint soft-deleted reste pleinement consultable.
    deliv_list = client.get(f"{base_url}/deliveries?endpoint_id={endpoint_id}")
    assert deliv_list.status_code == 200
    assert deliv_list.json()["count"] == 1
    assert deliv_list.json()["results"][0]["id"] == str(delivery.id)

    deliv_detail = client.get(f"{base_url}/deliveries/{delivery.id}")
    assert deliv_detail.status_code == 200
    assert deliv_detail.json()["last_http_status"] == 200
    assert deliv_detail.json()["last_duration_ms"] == 35

    # AuditLog enregistre toutes les actions webhook.* sans jamais exposer aucun secret.
    actions = set(
        AuditLog.objects.filter(company_id=company.id).values_list("action", flat=True)
    )
    assert {
        AuditAction.WEBHOOK_CREATED,
        AuditAction.WEBHOOK_UPDATED,
        AuditAction.WEBHOOK_SECRET_ROTATED,
        AuditAction.WEBHOOK_DELETED,
    }.issubset(actions)
    audit_dump = json.dumps(
        list(AuditLog.objects.filter(company_id=company.id).values_list("metadata", flat=True))
    )
    assert initial_secret not in audit_dump
    assert rotated_secret not in audit_dump
    # Aucun secret ne doit non plus apparaître dans les logs applicatifs.
    assert initial_secret not in caplog.text
    assert rotated_secret not in caplog.text


# ---------------------------------------------------------------------------
# 2. Validation anti-SSRF (POST + PATCH), sandbox/live et quota d'endpoints
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_ssrf_validation_on_create_and_update_and_quota_enforcement() -> None:
    """POST/PATCH rejettent les URLs SSRF/privées ; quota et statut sandbox sont appliqués."""
    company, _, client = _create_company_with_roles("ssrf", status=CompanyStatus.SANDBOX)
    base_url = f"/api/v1/companies/{company.id}/webhooks"

    # Une entreprise en statut sandbox ne peut pas créer un endpoint live.
    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        live_resp = client.post(
            base_url,
            {
                "environment": APIKeyEnvironment.LIVE,
                "url": "https://hooks.client.example/live",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        )
    assert live_resp.status_code == 400
    assert live_resp.json()["code"] == "LIVE_WEBHOOK_FORBIDDEN_IN_SANDBOX"

    # Rejet anti-SSRF à la création (HTTP, IP privée DNS, port non-443, loopback).
    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        for bad_url, expected_code in (
            ("http://hooks.client.example/plain", "WEBHOOK_HTTPS_REQUIRED"),
            ("https://internal.corp.local/hook", "WEBHOOK_URL_FORBIDDEN"),
            ("https://hooks.client.example:6379/redis", "WEBHOOK_PORT_FORBIDDEN"),
            ("https://127.0.0.1/loopback", "WEBHOOK_URL_FORBIDDEN"),
        ):
            bad_resp = client.post(
                base_url,
                {
                    "environment": APIKeyEnvironment.SANDBOX,
                    "url": bad_url,
                    "events": [WebhookEventType.VERIFICATION_COMPLETED],
                },
                format="json",
            )
            assert bad_resp.status_code == 400
            assert bad_resp.json()["code"] == expected_code

    # Création valide puis rejet anti-SSRF au PATCH + quota WEBHOOK_MAX_ENDPOINTS_PER_ENV=1.
    with (
        override_settings(WEBHOOK_MAX_ENDPOINTS_PER_ENV=1),
        patch("apps.webhooks.services.endpoints.socket.getaddrinfo", side_effect=_fake_getaddrinfo),
    ):
        ok_resp = client.post(
            base_url,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": "https://hooks.client.example/ok",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        )
        assert ok_resp.status_code == 201
        endpoint_id = ok_resp.json()["id"]

        bad_patch = client.patch(
            f"{base_url}/{endpoint_id}",
            {"url": "https://internal.corp.local/ssrf"},
            format="json",
        )
        assert bad_patch.status_code == 400
        assert bad_patch.json()["code"] == "WEBHOOK_URL_FORBIDDEN"

        quota_resp = client.post(
            base_url,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": "https://hooks.client.example/second",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        )
        assert quota_resp.status_code == 409
        assert quota_resp.json()["code"] == "WEBHOOK_LIMIT_EXCEEDED"


# ---------------------------------------------------------------------------
# 3. Matrice RBAC complète (Owner, Admin, Analyst, Viewer=0 accès) + MFA + CSRF
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_rbac_matrix_viewer_zero_access_analyst_read_only_admin_owner_manage() -> None:
    """Owner/Admin gèrent, Analyst lit uniquement, Viewer n'a aucun accès aux webhooks."""
    company, _, owner_client = _create_company_with_roles("rbac")
    endpoint, delivery = _seed_endpoint_and_delivery(company)
    _, admin_client = _add_member_client(company, "admin", with_mfa=True)
    _, analyst_client = _add_member_client(company, "analyst", with_mfa=False)
    _, viewer_client = _add_member_client(company, "viewer", with_mfa=False)

    base = f"/api/v1/companies/{company.id}/webhooks"

    # Viewer : 403 strict sur TOUTES les opérations (lecture ET écriture).
    assert viewer_client.get(base).status_code == 403
    assert viewer_client.get(f"{base}/{endpoint.id}").status_code == 403
    assert viewer_client.get(f"{base}/deliveries").status_code == 403
    assert viewer_client.get(f"{base}/deliveries/{delivery.id}").status_code == 403
    assert (
        viewer_client.post(
            base,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": "https://hooks.client.example/v",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        ).status_code
        == 403
    )
    assert (
        viewer_client.patch(
            f"{base}/{endpoint.id}",
            {"is_active": False},
            format="json",
        ).status_code
        == 403
    )
    assert viewer_client.post(f"{base}/{endpoint.id}/rotate-secret").status_code == 403
    assert viewer_client.delete(f"{base}/{endpoint.id}").status_code == 403

    # Analyst : lecture OK (webhooks.read), toutes les mutations interdites (403).
    assert analyst_client.get(base).status_code == 200
    assert analyst_client.get(f"{base}/{endpoint.id}").status_code == 200
    assert analyst_client.get(f"{base}/deliveries").status_code == 200
    assert analyst_client.get(f"{base}/deliveries/{delivery.id}").status_code == 200
    assert (
        analyst_client.post(
            base,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": "https://hooks.client.example/a",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        ).status_code
        == 403
    )
    assert (
        analyst_client.patch(
            f"{base}/{endpoint.id}",
            {"is_active": False},
            format="json",
        ).status_code
        == 403
    )
    assert analyst_client.post(f"{base}/{endpoint.id}/rotate-secret").status_code == 403
    assert analyst_client.delete(f"{base}/{endpoint.id}").status_code == 403

    # Admin et Owner : lecture + gestion complètes autorisées.
    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        admin_create = admin_client.post(
            base,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": "https://hooks.client.example/admin",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        )
    assert admin_create.status_code == 201
    assert owner_client.get(base).status_code == 200


@pytest.mark.django_db
def test_dashboard_enforces_authentication_mandatory_mfa_and_csrf() -> None:
    """Les routes Dashboard exigent authentification, MFA obligatoire et jeton CSRF."""
    company, owner, _ = _create_company_with_roles("sec")
    base = f"/api/v1/companies/{company.id}/webhooks"

    # Anonyme rejeté.
    assert APIClient().get(base).status_code == 403

    # Admin sans MFA activée bloqué par RequireMFAIfMandatory (403).
    _, admin_no_mfa_client = _add_member_client(company, "admin", with_mfa=False)
    mfa_resp = admin_no_mfa_client.get(base)
    assert mfa_resp.status_code == 403

    # CSRF vérifié sur POST : refus sans X-CSRFToken, succès avec X-CSRFToken.
    admin_user = _create_user("csrf-admin")
    admin_role = Role.objects.get(company=company, scope=RBACScope.TENANT, code="admin")
    Membership.objects.create(
        company=company,
        user=admin_user,
        role=admin_role,
        status=MembershipStatus.ACTIVE,
    )
    totp = _enable_mfa(admin_user)
    csrf_client = _login_client(admin_user, totp_secret=totp, enforce_csrf_checks=True)

    no_csrf = csrf_client.post(
        base,
        {
            "environment": APIKeyEnvironment.SANDBOX,
            "url": "https://hooks.client.example/no-csrf",
            "events": [WebhookEventType.VERIFICATION_COMPLETED],
        },
        format="json",
    )
    assert no_csrf.status_code == 403

    csrf_token = csrf_client.cookies["csrftoken"].value
    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        with_csrf = csrf_client.post(
            base,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": "https://hooks.client.example/with-csrf",
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
            HTTP_X_CSRFTOKEN=csrf_token,
        )
    assert with_csrf.status_code == 201
    assert owner.id != admin_user.id


# ---------------------------------------------------------------------------
# 4. Isolation multi-tenant stricte (404 sur ressources d'une autre entreprise)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_multi_tenant_isolation_returns_404_never_403_for_other_company_resources() -> None:
    """L'entreprise A reçoit 404 (jamais 403) sur tout endpoint ou livraison de l'entreprise B."""
    company_a, _, client_a = _create_company_with_roles("iso-a")
    company_b, _, _ = _create_company_with_roles("iso-b")
    ep_b, deliv_b = _seed_endpoint_and_delivery(company_b)

    base_a = f"/api/v1/companies/{company_a.id}/webhooks"
    assert client_a.get(f"{base_a}/{ep_b.id}").status_code == 404
    patch_other = client_a.patch(f"{base_a}/{ep_b.id}", {"is_active": False}, format="json")
    assert patch_other.status_code == 404
    assert client_a.post(f"{base_a}/{ep_b.id}/rotate-secret").status_code == 404
    assert client_a.delete(f"{base_a}/{ep_b.id}").status_code == 404
    assert client_a.get(f"{base_a}/deliveries/{deliv_b.id}").status_code == 404
    assert client_a.get(f"{base_a}/deliveries?endpoint_id={ep_b.id}").json()["count"] == 0

    # Appel direct vers l'URL company_b sans adhésion -> 403 uniforme TENANT_ACCESS_DENIED.
    assert client_a.get(f"/api/v1/companies/{company_b.id}/webhooks").status_code == 403


# ---------------------------------------------------------------------------
# 5. Surface API B2B (Api-Key + webhooks:read, lecture seule, env isolation)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_b2b_webhooks_read_only_scope_and_strict_company_environment_isolation() -> None:
    """La surface B2B impose webhooks:read, lecture seule et cloisonnement (company, env)."""
    company_a, owner_a, _ = _create_company_with_roles("b2b-a")
    company_b, _, _ = _create_company_with_roles("b2b-b")

    ep_a_sandbox, deliv_a_sandbox = _seed_endpoint_and_delivery(
        company_a,
        environment=APIKeyEnvironment.SANDBOX,
    )
    ep_a_live, deliv_a_live = _seed_endpoint_and_delivery(
        company_a,
        environment=APIKeyEnvironment.LIVE,
    )
    _, deliv_b_sandbox = _seed_endpoint_and_delivery(
        company_b,
        environment=APIKeyEnvironment.SANDBOX,
    )

    key_no_scope = create_api_key(
        company=company_a,
        actor=owner_a,
        name="Sans scope webhooks",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["verifications:read"],
    )
    key_sandbox = create_api_key(
        company=company_a,
        actor=owner_a,
        name="Sandbox webhooks read",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["webhooks:read"],
    )
    key_live = create_api_key(
        company=company_a,
        actor=owner_a,
        name="Live webhooks read",
        environment=APIKeyEnvironment.LIVE,
        scope_codes=["webhooks:read"],
    )

    client = APIClient()

    # Sans clé -> 401 ; clé sans scope webhooks:read -> 403.
    assert client.get("/api/v1/webhooks").status_code == 401
    assert (
        client.get(
            "/api/v1/webhooks",
            HTTP_AUTHORIZATION=f"Api-Key {key_no_scope.raw_key}",
        ).status_code
        == 403
    )

    sb_auth = {"HTTP_AUTHORIZATION": f"Api-Key {key_sandbox.raw_key}"}
    live_auth = {"HTTP_AUTHORIZATION": f"Api-Key {key_live.raw_key}"}

    # Lecture seule : POST/PATCH/DELETE refusés (405).
    assert client.post("/api/v1/webhooks", {}, format="json", **sb_auth).status_code == 405

    # Clé sandbox : voit uniquement sandbox de company_a (jamais live ni company_b).
    ep_list = client.get("/api/v1/webhooks", **sb_auth)
    assert ep_list.status_code == 200
    assert ep_list["Cache-Control"] == "no-store"
    assert [row["id"] for row in ep_list.json()["results"]] == [str(ep_a_sandbox.id)]
    assert "signing_secret" not in ep_list.json()["results"][0]

    deliv_list = client.get("/api/v1/webhooks/deliveries", **sb_auth)
    assert deliv_list.status_code == 200
    assert [row["id"] for row in deliv_list.json()["results"]] == [str(deliv_a_sandbox.id)]

    # Détail OK pour sa livraison sandbox, 404 pour live de la même entreprise et 404 pour B.
    sb_ok = client.get(f"/api/v1/webhooks/deliveries/{deliv_a_sandbox.id}", **sb_auth)
    sb_cross_env = client.get(f"/api/v1/webhooks/deliveries/{deliv_a_live.id}", **sb_auth)
    sb_cross_co = client.get(f"/api/v1/webhooks/deliveries/{deliv_b_sandbox.id}", **sb_auth)
    assert sb_ok.status_code == 200
    assert sb_cross_env.status_code == 404
    assert sb_cross_co.status_code == 404

    # Clé live : voit uniquement live de company_a (jamais sandbox).
    live_ep_list = client.get("/api/v1/webhooks", **live_auth)
    assert live_ep_list.status_code == 200
    assert [row["id"] for row in live_ep_list.json()["results"]] == [str(ep_a_live.id)]
    live_ok = client.get(f"/api/v1/webhooks/deliveries/{deliv_a_live.id}", **live_auth)
    live_cross_env = client.get(f"/api/v1/webhooks/deliveries/{deliv_a_sandbox.id}", **live_auth)
    assert live_ok.status_code == 200
    assert live_cross_env.status_code == 404


# ---------------------------------------------------------------------------
# 6. Effet immédiat de rotate-secret, soft-delete + recréation, filtres 400 et pagination
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_rotate_signs_only_with_new_secret_and_soft_delete_stops_pending_and_recreate() -> None:
    """rotate-secret signe avec le nouveau secret ; soft-delete stoppe PENDING et permet recréer."""
    company, _, client = _create_company_with_roles("rot-sd")
    base_url = f"/api/v1/companies/{company.id}/webhooks"
    target_url = "https://hooks.client.example/recreatable"

    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        created = client.post(
            base_url,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": target_url,
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        )
    assert created.status_code == 201
    endpoint_id = created.json()["id"]
    initial_secret = created.json()["signing_secret"]

    # Rotation immédiate -> l'envoi suivant signe uniquement avec le nouveau secret.
    rotated = client.post(f"{base_url}/{endpoint_id}/rotate-secret")
    assert rotated.status_code == 200
    rotated_secret = rotated.json()["signing_secret"]
    assert rotated_secret != initial_secret

    delivery_after_rotate = WebhookDelivery.objects.create(
        company=company,
        endpoint_id=endpoint_id,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
        status=WebhookDeliveryStatus.PENDING,
        max_attempts=3,
    )
    captured_sig = ""
    captured_body = b""

    def _capture_handler(req: httpx.Request) -> httpx.Response:
        nonlocal captured_sig, captured_body
        captured_sig = req.headers[HEADER_SIGNATURE]
        captured_body = req.content
        return httpx.Response(200)

    outcome = run_webhook_delivery(
        delivery_after_rotate.id,
        transport=httpx.MockTransport(_capture_handler),
        resolver=_fake_getaddrinfo,
    )
    assert outcome.status == "succeeded"
    assert (
        verify_webhook_signature(
            raw_body=captured_body,
            secret=rotated_secret,
            signature_header=captured_sig,
        )
        is True
    )
    assert (
        verify_webhook_signature(
            raw_body=captured_body,
            secret=initial_secret,
            signature_header=captured_sig,
        )
        is False
    )

    # Livraison PENDING existante + soft-delete -> 0 appel HTTP et passage en FAILED.
    pending_before_delete = WebhookDelivery.objects.create(
        company=company,
        endpoint_id=endpoint_id,
        environment=APIKeyEnvironment.SANDBOX,
        event_id=uuid.uuid4(),
        event_type=WebhookEventType.VERIFICATION_COMPLETED,
        payload={"event_type": WebhookEventType.VERIFICATION_COMPLETED},
        status=WebhookDeliveryStatus.PENDING,
        max_attempts=3,
    )
    assert client.delete(f"{base_url}/{endpoint_id}").status_code == 200

    http_calls = 0

    def _must_not_send(req: httpx.Request) -> httpx.Response:
        nonlocal http_calls
        http_calls += 1
        return httpx.Response(200)

    stopped = run_webhook_delivery(
        pending_before_delete.id,
        transport=httpx.MockTransport(_must_not_send),
        resolver=_fake_getaddrinfo,
    )
    assert stopped.status == "skipped"
    assert http_calls == 0
    pending_before_delete.refresh_from_db()
    assert pending_before_delete.status == WebhookDeliveryStatus.FAILED
    assert pending_before_delete.last_error_code == ERROR_ENDPOINT_DISABLED

    # Le même (company, environment, url) peut être recréé librement après soft-delete.
    with patch(
        "apps.webhooks.services.endpoints.socket.getaddrinfo",
        side_effect=_fake_getaddrinfo,
    ):
        recreated = client.post(
            base_url,
            {
                "environment": APIKeyEnvironment.SANDBOX,
                "url": target_url,
                "events": [WebhookEventType.VERIFICATION_COMPLETED],
            },
            format="json",
        )
    assert recreated.status_code == 201
    assert recreated.json()["id"] != endpoint_id
    assert recreated.json()["url"] == target_url


@pytest.mark.django_db
def test_delivery_filters_invalid_values_return_400_and_pagination_applies_to_both_lists() -> None:
    """Les filtres invalides renvoient 400 (jamais 500) et la pagination couvre les deux listes."""
    company, owner, dash_client = _create_company_with_roles("flt-pg")
    for _ in range(3):
        _seed_endpoint_and_delivery(company, environment=APIKeyEnvironment.SANDBOX)

    api_key = create_api_key(
        company=company,
        actor=owner,
        name="Pagination B2B",
        environment=APIKeyEnvironment.SANDBOX,
        scope_codes=["webhooks:read"],
    )
    b2b_client = APIClient()
    b2b_auth = {"HTTP_AUTHORIZATION": f"Api-Key {api_key.raw_key}"}

    dash_base = f"/api/v1/companies/{company.id}/webhooks"

    # Filtres invalides -> 400 INVALID_FILTER_PARAMETER sur Dashboard et B2B (jamais 500).
    for query in (
        "status=unknown",
        "event_type=invalid.event",
        "verification_id=not-a-uuid",
        "endpoint_id=not-a-uuid",
    ):
        dash_bad = dash_client.get(f"{dash_base}/deliveries?{query}")
        assert dash_bad.status_code == 400
        assert dash_bad.json()["code"] == "INVALID_FILTER_PARAMETER"

        b2b_bad = b2b_client.get(f"/api/v1/webhooks/deliveries?{query}", **b2b_auth)
        assert b2b_bad.status_code == 400
        assert b2b_bad.json()["code"] == "INVALID_FILTER_PARAMETER"

    bad_env = dash_client.get(f"{dash_base}/deliveries?environment=staging")
    assert bad_env.status_code == 400
    assert bad_env.json()["code"] == "INVALID_FILTER_PARAMETER"

    # Pagination sur les deux listes (endpoints et livraisons), Dashboard et B2B.
    for path, client, extra in (
        (dash_base, dash_client, {}),
        (f"{dash_base}/deliveries", dash_client, {}),
        ("/api/v1/webhooks", b2b_client, b2b_auth),
        ("/api/v1/webhooks/deliveries", b2b_client, b2b_auth),
    ):
        page_1 = client.get(f"{path}?page=1&page_size=2", **extra)
        assert page_1.status_code == 200
        body_1 = page_1.json()
        assert body_1["count"] == 3
        assert len(body_1["results"]) == 2
        assert body_1["next"] is not None
        assert body_1["previous"] is None

        page_2 = client.get(f"{path}?page=2&page_size=2", **extra)
        assert page_2.status_code == 200
        body_2 = page_2.json()
        assert body_2["count"] == 3
        assert len(body_2["results"]) == 1
        assert body_2["next"] is None
        assert body_2["previous"] is not None
