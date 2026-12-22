"""Tests PostgreSQL 16 pour l'Étape 8bis : ApiKeyAuthentication, HasAPIKeyScope, /api-keys/me."""

import hmac
import json
import logging
import uuid
from datetime import timedelta
from unittest.mock import patch

import pyotp
import pytest
from django.core.cache import cache
from django.test import override_settings
from django.urls import path
from django.utils import timezone
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.test import APIClient

from apps.api_keys.models import (
    APIKey,
    APIKeyEnvironment,
    APIKeyScope,
    APIKeyStatus,
)
from apps.api_keys.permissions import HasAPIKeyScope, IsAPIKeyAuthenticated
from apps.api_keys.services.crypto import (
    GeneratedAPIKey,
    compute_api_key_hash,
)
from apps.api_keys.services.lifecycle import create_api_key
from apps.api_keys.services.seed import seed_api_key_scopes
from apps.api_keys.views import BaseB2BAPIView
from apps.audit_logs.models import AuditAction, AuditLog
from apps.companies.models import (
    Company,
    CompanyStatus,
    Membership,
    MembershipStatus,
)
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.services.mfa import encrypt_totp_secret, generate_totp_secret
from config.urls import urlpatterns as project_urlpatterns


def _noop_guard(_company: Company, _actor: User) -> None:
    """Garde post-verrou réservée aux tests pour les appels directs à create_api_key."""


def _create_company_and_owner(
    name: str,
    *,
    status: str = CompanyStatus.ACTIVE,
) -> tuple[Company, User, APIClient]:
    """Crée une entreprise, ses 4 rôles tenant et un Owner authentifié avec MFA."""
    seed_api_key_scopes()
    company = Company.objects.create(
        name=name,
        slug=f"{name.lower().replace(' ', '-')}-{uuid.uuid4().hex[:6]}",
        country_code="TG",
        status=status,
    )
    roles = create_tenant_system_roles(company)
    owner = User.objects.create_user(
        email=f"owner-{uuid.uuid4().hex[:8]}@sikaid.tg",
        password="StrongPass!2026",
        is_active=True,
        is_email_verified=True,
    )
    Membership.objects.create(
        user=owner,
        company=company,
        role=roles["owner"],
        status=MembershipStatus.ACTIVE,
    )
    secret = generate_totp_secret()
    UserMFA.objects.create(
        user=owner,
        status=MFAStatus.ENABLED,
        secret_encrypted=encrypt_totp_secret(secret),
        confirmed_at=timezone.now(),
    )
    client = APIClient()
    login_resp = client.post(
        "/api/v1/auth/login",
        {"email": owner.email, "password": "StrongPass!2026"},
        format="json",
    )
    assert login_resp.status_code == 200
    verify_resp = client.post(
        "/api/v1/auth/mfa/verify",
        {"code": pyotp.TOTP(secret).now()},
        format="json",
    )
    assert verify_resp.status_code == 200
    return company, owner, client


def _make_key(
    company: Company,
    actor: User,
    *,
    environment: str = APIKeyEnvironment.SANDBOX,
    scopes: list[str] | None = None,
    ttl_days: int | None = None,
) -> tuple[APIKey, str]:
    """Provisionne une vraie APIKey via create_api_key et retourne (api_key, raw_key)."""
    result = create_api_key(
        company=company,
        actor=actor,
        name=f"Key-{uuid.uuid4().hex[:6]}",
        environment=environment,
        scope_codes=scopes if scopes is not None else ["api_key:whoami"],
        ttl_days=ttl_days,
        post_lock_guard=_noop_guard,
    )
    return result.api_key, result.raw_key


class _Phase3ModelVerificationView(BaseB2BAPIView):
    """Endpoint B2B POST modèle Phase 3 protégé par HasAPIKeyScope('verifications:create')."""

    permission_classes = [IsAPIKeyAuthenticated, HasAPIKeyScope("verifications:create")]

    def post(self, request: Request) -> Response:
        """Retourne company et environment côté serveur, en ignorant les valeurs client."""
        api_key: APIKey = request.api_key  # type: ignore[attr-defined]
        return Response(
            {
                "company_id": str(api_key.company_id),
                "environment": api_key.environment,
                "api_key_id": str(api_key.id),
            },
            status=200,
        )


urlpatterns = [
    *project_urlpatterns,
    path(
        "api/v1/test-b2b/verifications",
        _Phase3ModelVerificationView.as_view(),
        name="test-b2b-verifications",
    ),
]


@pytest.fixture(autouse=True)
def _clear_cache():
    """Isole le cache de throttling entre les tests."""
    cache.clear()
    yield
    cache.clear()


# ---------------------------------------------------------------------------
# 1. Clé valide, payload /api/v1/api-keys/me, rotation pepper_version, préfixe avec _
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_valid_api_keys_me_payload_no_cookies_and_pepper_rotation(caplog):
    """Les clés sandbox/live valides renvoient /me, zéro Set-Cookie et aucune fuite de secret."""
    company, owner, _ = _create_company_and_owner("B2B Valid Corp", status=CompanyStatus.ACTIVE)
    peppers_v1 = {
        1: "test-self-contained-api-key-pepper-v1-value",
    }
    peppers_v1_and_v2 = {
        1: "test-self-contained-api-key-pepper-v1-value",
        2: "test-self-contained-api-key-pepper-v2-rotated",
    }

    client = APIClient()
    with override_settings(API_KEY_PEPPERS=peppers_v1, API_KEY_ACTIVE_PEPPER_VERSION=1):
        sandbox_key, sandbox_raw = _make_key(
            company,
            owner,
            environment=APIKeyEnvironment.SANDBOX,
            scopes=["api_key:whoami", "verifications:read"],
        )
        live_key, live_raw = _make_key(
            company,
            owner,
            environment=APIKeyEnvironment.LIVE,
            scopes=["api_key:whoami"],
        )

        with caplog.at_level(logging.DEBUG):
            resp_sb = client.get(
                "/api/v1/api-keys/me",
                HTTP_AUTHORIZATION=f"Api-Key {sandbox_raw}",
                REMOTE_ADDR="198.51.100.10",
            )
            resp_live = client.get(
                "/api/v1/api-keys/me",
                HTTP_AUTHORIZATION=f"Api-Key {live_raw}",
                REMOTE_ADDR="198.51.100.11",
            )

    assert resp_sb.status_code == 200
    assert "Set-Cookie" not in resp_sb
    assert resp_sb["Cache-Control"] == "no-store"
    body_sb = resp_sb.json()
    assert set(body_sb.keys()) == {
        "id",
        "prefix",
        "environment",
        "company_id",
        "scopes",
        "expires_at",
    }
    assert body_sb["id"] == str(sandbox_key.id)
    assert body_sb["prefix"] == sandbox_key.prefix
    assert body_sb["environment"] == "sandbox"
    assert body_sb["company_id"] == str(company.id)
    assert body_sb["scopes"] == ["api_key:whoami", "verifications:read"]
    assert sandbox_raw not in resp_sb.content.decode("utf-8")
    assert sandbox_key.key_hash not in resp_sb.content.decode("utf-8")

    assert resp_live.status_code == 200
    assert resp_live.json()["environment"] == "live"
    assert "Set-Cookie" not in resp_live

    # Une clé créée avec pepper_version=1 fonctionne après rotation du pepper actif vers v2,
    # et une nouvelle clé v2 s'authentifie aussi sans erreur.
    with override_settings(
        API_KEY_PEPPERS=peppers_v1_and_v2,
        API_KEY_ACTIVE_PEPPER_VERSION=2,
    ):
        with caplog.at_level(logging.DEBUG):
            rotated_resp = client.get(
                "/api/v1/api-keys/me",
                HTTP_AUTHORIZATION=f"Api-Key {sandbox_raw}",
            )
            assert rotated_resp.status_code == 200
            v2_key, v2_raw = _make_key(
                company,
                owner,
                environment=APIKeyEnvironment.SANDBOX,
                scopes=["api_key:whoami"],
            )
            assert v2_key.pepper_version == 2
            v2_resp = client.get(
                "/api/v1/api-keys/me",
                HTTP_AUTHORIZATION=f"Api-Key {v2_raw}",
            )
            assert v2_resp.status_code == 200

    # Aucune fuite du secret brut ou de key_hash dans les logs ou AuditLog.
    assert sandbox_raw not in caplog.text
    assert live_raw not in caplog.text
    assert v2_raw not in caplog.text
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "metadata")))
    assert sandbox_raw not in audit_blob
    assert live_raw not in audit_blob
    assert v2_raw not in audit_blob


@pytest.mark.django_db
def test_api_key_prefix_containing_underscore_parses_reliably():
    """L'analyse de préfixe à taille fixe gère les '_' base64 urlsafe dans prefix_id."""
    company, owner, _ = _create_company_and_owner("Underscore Corp", status=CompanyStatus.SANDBOX)
    prefix_with_underscore = "sk_test_ab_cd_ef_123"
    assert len(prefix_with_underscore) == 20
    raw_key = f"{prefix_with_underscore}_{'X' * 43}"

    with patch(
        "apps.api_keys.services.lifecycle.generate_api_key_material",
        return_value=GeneratedAPIKey(prefix=prefix_with_underscore, raw_key=raw_key),
    ):
        api_key, returned_raw = _make_key(company, owner, scopes=["api_key:whoami"])

    assert returned_raw == raw_key
    client = APIClient()
    resp = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {raw_key}")
    assert resp.status_code == 200
    assert resp.json()["id"] == str(api_key.id)


# ---------------------------------------------------------------------------
# 2. Mises à jour non bloquantes et limitées de last_used_at / last_used_ip
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_last_used_at_and_ip_updated_at_most_once_per_minute():
    """last_used_at/last_used_ip se mettent à jour au 1er appel, pas sous 60s, puis après 60s."""
    company, owner, _ = _create_company_and_owner("Touch Corp", status=CompanyStatus.SANDBOX)
    api_key, raw_key = _make_key(company, owner, scopes=["api_key:whoami"])
    assert api_key.last_used_at is None
    assert api_key.last_used_ip is None

    client = APIClient()
    t0 = timezone.now()
    with patch("apps.api_keys.authentication.timezone.now", return_value=t0):
        assert (
            client.get(
                "/api/v1/api-keys/me",
                HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
                REMOTE_ADDR="203.0.113.1",
            ).status_code
            == 200
        )
    api_key.refresh_from_db()
    assert api_key.last_used_at == t0
    assert api_key.last_used_ip == "203.0.113.1"

    # Sous 60s (+20s) : limité -> ni l'horodatage ni l'IP ne sont écrasés.
    t1 = t0 + timedelta(seconds=20)
    with patch("apps.api_keys.authentication.timezone.now", return_value=t1):
        assert (
            client.get(
                "/api/v1/api-keys/me",
                HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
                REMOTE_ADDR="203.0.113.2",
            ).status_code
            == 200
        )
    api_key.refresh_from_db()
    assert api_key.last_used_at == t0
    assert api_key.last_used_ip == "203.0.113.1"

    # Après 60s (+65s) : mis à jour proprement.
    t2 = t0 + timedelta(seconds=65)
    with patch("apps.api_keys.authentication.timezone.now", return_value=t2):
        assert (
            client.get(
                "/api/v1/api-keys/me",
                HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
                REMOTE_ADDR="203.0.113.3",
            ).status_code
            == 200
        )
    api_key.refresh_from_db()
    assert api_key.last_used_at == t2
    assert api_key.last_used_ip == "203.0.113.3"


# ---------------------------------------------------------------------------
# 3. Rejets 401 uniformes, mauvais pepper_version, expirée, révoquée, temps constant
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_invalid_unknown_malformed_expired_revoked_and_bad_pepper_return_uniform_401(caplog):
    """Tout identifiant invalide renvoie 401 INVALID_API_KEY identique via compare_digest."""
    company, owner, _ = _create_company_and_owner("Uniform 401 Corp", status=CompanyStatus.ACTIVE)

    # Clé valide (servira à tester un secret altéré).
    valid_key, valid_raw = _make_key(company, owner, scopes=["api_key:whoami"])
    tampered_raw = f"{valid_key.prefix}_{'Z' * 43}"

    # Clé révoquée.
    revoked_key, revoked_raw = _make_key(company, owner, scopes=["api_key:whoami"])
    APIKey.objects.filter(pk=revoked_key.pk).update(
        status=APIKeyStatus.REVOKED,
        revoked_at=timezone.now(),
        revoked_by=owner,
    )

    # Clé expirée (expires_at <= now même si le statut est encore active).
    expired_key, expired_raw = _make_key(company, owner, scopes=["api_key:whoami"])
    past_created = timezone.now() - timedelta(days=10)
    past_expired = timezone.now() - timedelta(minutes=5)
    APIKey.objects.filter(pk=expired_key.pk).update(
        created_at=past_created,
        expires_at=past_expired,
    )

    # Clé avec un pepper_version=99 non configuré.
    bad_pepper_key, bad_pepper_raw = _make_key(company, owner, scopes=["api_key:whoami"])
    APIKey.objects.filter(pk=bad_pepper_key.pk).update(pepper_version=99)

    unknown_raw = f"sk_test_Unknown12345_{'A' * 43}"

    client = APIClient()
    cases = [
        ("malformed_scheme", f"Bearer {valid_raw}"),
        ("lowercase_scheme", f"api-key {valid_raw}"),
        ("malformed_token", "Api-Key not-a-valid-key"),
        ("extra_whitespace", f"Api-Key  {valid_raw}"),
        ("unknown_key", f"Api-Key {unknown_raw}"),
        ("wrong_secret", f"Api-Key {tampered_raw}"),
        ("revoked_key", f"Api-Key {revoked_raw}"),
        ("expired_key", f"Api-Key {expired_raw}"),
        ("bad_pepper_version", f"Api-Key {bad_pepper_raw}"),
    ]

    expected_body = {"code": "INVALID_API_KEY", "detail": "Clé API invalide."}
    with caplog.at_level(logging.DEBUG):
        for label, header_value in cases:
            with patch(
                "hmac.compare_digest",
                wraps=hmac.compare_digest,
            ) as spy_compare:
                resp = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=header_value)
            assert resp.status_code == 401, f"Expected 401 for {label}, got {resp.status_code}"
            assert resp.json() == expected_body, f"Non-uniform body for {label}: {resp.json()}"
            assert "Set-Cookie" not in resp
            assert spy_compare.call_count >= 1, f"Short-branch detected for {label}!"

    # Un en-tête absent renvoie aussi 401 avec WWW-Authenticate et zéro Set-Cookie.
    missing_resp = client.get("/api/v1/api-keys/me")
    assert missing_resp.status_code == 401
    assert missing_resp["WWW-Authenticate"] == 'Api-Key realm="api"'
    assert "Set-Cookie" not in missing_resp

    # AuditLog enregistre les échecs d'authentification sans jamais exposer le secret brut.
    assert AuditLog.objects.filter(action=AuditAction.API_KEY_AUTH_FAILED).count() >= len(cases)
    audit_blob = json.dumps(list(AuditLog.objects.values("action", "metadata")))
    for secret in (valid_raw, tampered_raw, revoked_raw, expired_raw, bad_pepper_raw, unknown_raw):
        assert secret not in audit_blob
        assert secret not in caplog.text


# ---------------------------------------------------------------------------
# 4. Statut d'entreprise et cohérence d'environnement (403)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_company_status_and_environment_inconsistency_return_403():
    """Entreprises suspended/closed/pending_validation et clés live en sandbox renvoient 403."""
    company, owner, _ = _create_company_and_owner("Status Gate Corp", status=CompanyStatus.ACTIVE)
    sb_key, sb_raw = _make_key(
        company,
        owner,
        environment=APIKeyEnvironment.SANDBOX,
        scopes=["api_key:whoami"],
    )
    live_key, live_raw = _make_key(
        company,
        owner,
        environment=APIKeyEnvironment.LIVE,
        scopes=["api_key:whoami"],
    )
    client = APIClient()

    # Suspendue -> 403 COMPANY_SUSPENDED.
    Company.objects.filter(pk=company.pk).update(status=CompanyStatus.SUSPENDED)
    resp_susp = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {sb_raw}")
    assert resp_susp.status_code == 403
    assert resp_susp.json()["code"] == "COMPANY_SUSPENDED"
    assert "Set-Cookie" not in resp_susp

    # Fermée -> 403 COMPANY_CLOSED.
    Company.objects.filter(pk=company.pk).update(
        status=CompanyStatus.CLOSED,
        closed_at=timezone.now(),
    )
    resp_closed = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {sb_raw}")
    assert resp_closed.status_code == 403
    assert resp_closed.json()["code"] == "COMPANY_CLOSED"

    # En attente de validation -> 403 COMPANY_STATUS_FORBIDDEN.
    Company.objects.filter(pk=company.pk).update(
        status=CompanyStatus.PENDING_VALIDATION,
        closed_at=None,
    )
    resp_pending = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {sb_raw}")
    assert resp_pending.status_code == 403
    assert resp_pending.json()["code"] == "COMPANY_STATUS_FORBIDDEN"

    # Entreprise sandbox : clé sandbox acceptée (200), clé live rejetée (403).
    Company.objects.filter(pk=company.pk).update(status=CompanyStatus.SANDBOX)
    assert (
        client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {sb_raw}").status_code
        == 200
    )
    resp_live_in_sb = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {live_raw}")
    assert resp_live_in_sb.status_code == 403
    assert resp_live_in_sb.json()["code"] == "LIVE_KEY_FORBIDDEN_IN_SANDBOX"

    # Incohérence en base corrompue (clé sk_test_ stockée en environment=live) -> 403.
    Company.objects.filter(pk=company.pk).update(status=CompanyStatus.ACTIVE)
    APIKey.objects.filter(pk=sb_key.pk).update(environment=APIKeyEnvironment.LIVE)
    resp_mismatch = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {sb_raw}")
    assert resp_mismatch.status_code == 403
    assert resp_mismatch.json()["code"] == "ENVIRONMENT_MISMATCH"
    assert live_key.id != sb_key.id


# ---------------------------------------------------------------------------
# 5. HasAPIKeyScope + endpoint modèle Phase 3 (POST sans CSRF, env côté serveur)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
def test_scope_permission_and_phase3_model_post_endpoint_without_csrf():
    """HasAPIKeyScope impose les scopes actifs ; POST B2B ignore CSRF et dérive l'env serveur."""
    company, owner, _ = _create_company_and_owner("Scoped B2B Corp", status=CompanyStatus.ACTIVE)
    whoami_only_key, whoami_raw = _make_key(
        company,
        owner,
        environment=APIKeyEnvironment.SANDBOX,
        scopes=["api_key:whoami"],
    )
    verif_key, verif_raw = _make_key(
        company,
        owner,
        environment=APIKeyEnvironment.SANDBOX,
        scopes=["verifications:create"],
    )

    csrf_enforced_client = APIClient(enforce_csrf_checks=True)

    # Clé sans verifications:create -> 403 MISSING_API_KEY_SCOPE.
    denied = csrf_enforced_client.post(
        "/api/v1/test-b2b/verifications",
        {"environment": "live"},
        format="json",
        HTTP_AUTHORIZATION=f"Api-Key {whoami_raw}",
    )
    assert denied.status_code == 403
    assert denied.json()["code"] == "MISSING_API_KEY_SCOPE"
    assert "Set-Cookie" not in denied

    # Clé avec verifications:create -> 200 sans CSRF ; ignore environment='live' falsifié client.
    allowed = csrf_enforced_client.post(
        "/api/v1/test-b2b/verifications",
        {"environment": "live"},
        format="json",
        HTTP_AUTHORIZATION=f"Api-Key {verif_raw}",
    )
    assert allowed.status_code == 200
    assert "Set-Cookie" not in allowed
    assert allowed.json() == {
        "company_id": str(company.id),
        "environment": "sandbox",
        "api_key_id": str(verif_key.id),
    }

    # Désactiver le scope révoque immédiatement l'accès dès la requête suivante.
    APIKeyScope.objects.filter(code="verifications:create").update(is_active=False)
    revoked_scope = csrf_enforced_client.post(
        "/api/v1/test-b2b/verifications",
        {},
        format="json",
        HTTP_AUTHORIZATION=f"Api-Key {verif_raw}",
    )
    assert revoked_scope.status_code == 403
    assert revoked_scope.json()["code"] == "MISSING_API_KEY_SCOPE"
    assert whoami_only_key.id != verif_key.id


@pytest.mark.django_db
def test_api_key_without_whoami_scope_gets_403_on_me():
    """Une clé active valide sans api_key:whoami reçoit 403 sur GET /api/v1/api-keys/me."""
    company, owner, _ = _create_company_and_owner("No Whoami Corp", status=CompanyStatus.SANDBOX)
    _, raw_key = _make_key(company, owner, scopes=["verifications:read"])

    client = APIClient()
    resp = client.get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {raw_key}")
    assert resp.status_code == 403
    assert resp.json()["code"] == "MISSING_API_KEY_SCOPE"
    assert "Set-Cookie" not in resp


# ---------------------------------------------------------------------------
# 6. Surfaces disjointes + isolation SessionTimeoutMiddleware + scopes de création
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_surface_disjunction_and_session_timeout_middleware_isolation():
    """Sessions rejetées en B2B ; clés API rejetées sur endpoints session & hors middleware."""
    company, owner, owner_client = _create_company_and_owner(
        "Disjoint B2B Corp",
        status=CompanyStatus.ACTIVE,
    )
    _, raw_key = _make_key(company, owner, scopes=["api_key:whoami"])

    # 1. Une session Owner valide (sans en-tête Api-Key) est rejetée sur /api/v1/api-keys/me.
    initial_last_activity = owner_client.session["last_activity_at"]
    session_on_b2b = owner_client.get("/api/v1/api-keys/me")
    assert session_on_b2b.status_code == 401
    assert "Set-Cookie" not in session_on_b2b
    assert owner_client.session["last_activity_at"] == initial_last_activity

    # 2. Une Api-Key valide envoyée avec un cookie de session EXPIRÉ DOIT réussir (200)
    #    sans aucun Set-Cookie, prouvant que SessionTimeoutMiddleware ignore Api-Key.
    future = timezone.now() + timedelta(hours=10)
    with patch("apps.users.middleware.timezone.now", return_value=future):
        api_key_with_expired_cookie = owner_client.get(
            "/api/v1/api-keys/me",
            HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
        )
    assert api_key_with_expired_cookie.status_code == 200
    assert "Set-Cookie" not in api_key_with_expired_cookie

    # 3. Une Api-Key valide (sans session) est rejetée sur les endpoints tenant, interne et auth.
    api_client = APIClient()
    for session_url in (
        f"/api/v1/companies/{company.id}",
        f"/api/v1/companies/{company.id}/api-keys",
        "/api/v1/internal/companies",
        "/api/v1/internal/staff",
    ):
        resp = api_client.get(session_url, HTTP_AUTHORIZATION=f"Api-Key {raw_key}")
        assert resp.status_code in (401, 403), f"API key leaked onto {session_url}!"

    auth_resp = api_client.post(
        "/api/v1/auth/mfa/disable",
        {},
        format="json",
        HTTP_AUTHORIZATION=f"Api-Key {raw_key}",
    )
    assert auth_resp.status_code in (401, 403)


@pytest.mark.django_db
def test_create_api_key_endpoint_assigns_active_scopes_and_rejects_invalid_or_inactive_scopes():
    """POST /api/v1/companies/{id}/api-keys impose des APIKeyScope actifs sans escalade."""
    company, _, owner_client = _create_company_and_owner(
        "Scope Creation Corp",
        status=CompanyStatus.ACTIVE,
    )
    APIKeyScope.objects.create(
        code="deprecated:scope",
        description="Inactive scope",
        is_active=False,
    )

    # Des scopes actifs valides réussissent et fonctionnent immédiatement sur /api/v1/api-keys/me.
    create_resp = owner_client.post(
        f"/api/v1/companies/{company.id}/api-keys",
        {
            "name": "Production Integration",
            "environment": "live",
            "scopes": ["api_key:whoami", "verifications:create"],
        },
        format="json",
    )
    assert create_resp.status_code == 201
    raw_key = create_resp.json()["raw_key"]
    assert create_resp.json()["scopes"] == ["api_key:whoami", "verifications:create"]

    me_resp = APIClient().get("/api/v1/api-keys/me", HTTP_AUTHORIZATION=f"Api-Key {raw_key}")
    assert me_resp.status_code == 200
    assert me_resp.json()["scopes"] == ["api_key:whoami", "verifications:create"]
    assert me_resp.json()["environment"] == "live"

    # Les scopes inconnus, inactifs ou PlatformPermission du dashboard sont rejetés avec 400.
    for bad_scopes in (
        ["unknown:scope"],
        ["deprecated:scope"],
        ["company.close"],
        ["internal.staff.manage"],
    ):
        bad_resp = owner_client.post(
            f"/api/v1/companies/{company.id}/api-keys",
            {
                "name": "Bad Scopes Key",
                "environment": "sandbox",
                "scopes": bad_scopes,
            },
            format="json",
        )
        assert bad_resp.status_code == 400
        assert bad_resp.json()["code"] == "INVALID_API_KEY_PARAMETERS"

    # Vérification de calcul : le key_hash stocké correspond au HMAC du pepper actif.
    persisted = APIKey.objects.get(pk=create_resp.json()["id"])
    assert persisted.key_hash == compute_api_key_hash(
        raw_key,
        pepper_version=persisted.pepper_version,
    )
