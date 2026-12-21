"""Tests PostgreSQL 16 + Redis (Étape 6A) : sessions, timeouts, politique MFA, CSRF, login."""

import json
import uuid
from datetime import timedelta
from unittest.mock import patch

import pytest
import redis
from django.conf import settings
from django.contrib.sessions.serializers import JSONSerializer
from django.core.cache import cache
from django.http import HttpRequest, HttpResponse
from django.test import override_settings
from django.urls import include, path
from django.utils import timezone
from rest_framework.authentication import SessionAuthentication
from rest_framework.permissions import IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.test import APIClient
from rest_framework.views import APIView

from apps.audit_logs.models import AuditAction, AuditLog, AuditOutcome
from apps.companies.models import (
    Company,
    CompanyStatus,
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Membership,
    MembershipStatus,
    RBACScope,
    Role,
)
from apps.companies.services.mfa_policy import user_requires_mandatory_mfa
from apps.users.middleware import skip_idle_touch
from apps.users.models import MFAStatus, User, UserMFA
from apps.users.permissions import RequireMFAIfMandatory
from apps.users.services.auth import hash_email_for_audit
from apps.users.services.mfa_policy import is_mfa_mandatory_for_user
from apps.users.services.preauth import (
    build_preauth_redis_key,
    get_preauth_redis_client,
    hash_preauth_token,
)
from apps.users.services.sessions import SESSION_ABSOLUTE_TIMEOUT_SECONDS

# ---------------------------------------------------------------------------
# Vues sondes et URLconf réservées aux tests (jamais montées dans config.urls)
# ---------------------------------------------------------------------------


def _status_probe_view(request: HttpRequest, status_code: int) -> HttpResponse:
    """Retourne une réponse simple avec le code de statut HTTP demandé."""
    return HttpResponse(status=status_code)


@skip_idle_touch
def _skip_decorated_probe_view(request: HttpRequest) -> HttpResponse:
    """Vue fonction décorée avec @skip_idle_touch."""
    return HttpResponse(status=200)


class _SkipClassAttrProbeView(APIView):
    """APIView DRF déclarant skip_idle_touch = True comme attribut de classe."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated]
    skip_idle_touch = True

    def get(self, request: Request) -> Response:
        return Response({"ok": True}, status=200)


class _MfaProtectedProbeView(APIView):
    """APIView DRF protégée par IsAuthenticated + RequireMFAIfMandatory."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated, RequireMFAIfMandatory]

    def get(self, request: Request) -> Response:
        return Response({"protected": True}, status=200)


urlpatterns = [
    path("api/v1/", include("apps.common.urls")),
    path("api/v1/auth/", include("apps.users.urls")),
    path("test-probe/status/<int:status_code>/", _status_probe_view),
    path("test-probe/skip-func/", _skip_decorated_probe_view),
    path("test-probe/skip-class/", _SkipClassAttrProbeView.as_view()),
    path("test-probe/mfa-protected/", _MfaProtectedProbeView.as_view()),
]


# ---------------------------------------------------------------------------
# Fonctions utilitaires
# ---------------------------------------------------------------------------


def _create_user(
    prefix: str = "auth-user",
    *,
    password: str = "StrongPassphrase!123",
    is_active: bool = True,
) -> User:
    """Crée en base un User avec un email normalisé unique."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@example.com",
        password=password,
        is_active=is_active,
        is_email_verified=True,
    )


def _create_company(prefix: str = "auth-co", *, status: str = CompanyStatus.ACTIVE) -> Company:
    """Crée en base une Company avec le statut demandé."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Company {prefix} {suffix}",
        slug=f"{prefix}-{suffix}",
        status=status,
    )


def _assign_tenant_role(
    company: Company,
    user: User,
    *,
    code: str,
    status: str = MembershipStatus.ACTIVE,
) -> Membership:
    """Crée ou récupère un rôle tenant et l'associe à l'utilisateur."""
    role, _ = Role.objects.get_or_create(
        company=company,
        code=code,
        defaults={
            "scope": RBACScope.TENANT,
            "name": code.capitalize(),
            "is_system": True,
            "is_protected": True,
        },
    )
    removed_at = timezone.now() if status == MembershipStatus.REMOVED else None
    return Membership.objects.create(
        user=user,
        company=company,
        role=role,
        status=status,
        removed_at=removed_at,
    )


def _get_csrf_headers(client: APIClient) -> dict[str, str]:
    """Appelle GET /api/v1/auth/csrf et retourne le dictionnaire d'en-tête X-CSRFToken."""
    resp = client.get("/api/v1/auth/csrf")
    assert resp.status_code == 200
    assert resp["Cache-Control"] == "no-store"
    token = resp.json()["csrfToken"]
    assert token
    return {"HTTP_X_CSRFTOKEN": token}


def _login_session_user(client: APIClient, user: User, password: str) -> None:
    """Authentifie un utilisateur sans MFA via POST /api/v1/auth/login avec CSRF valide."""
    headers = _get_csrf_headers(client)
    resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": password},
        format="json",
        **headers,
    )
    assert resp.status_code == 200
    assert resp.json() == {"next_step": "authenticated"}


@pytest.fixture(autouse=True)
def _clear_throttle_cache() -> None:
    """Garantit des compteurs de throttle DRF vierges au début de chaque test."""
    cache.clear()


# ---------------------------------------------------------------------------
# §3.3 Politique MFA obligatoire (cas multi-entreprises et entreprise clôturée)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_user_requires_mandatory_mfa_all_multi_company_and_internal_cases() -> None:
    """Vérifie les règles MFA obligatoire §3.3 (rôles internes, tenant, entreprises closes)."""
    support_role = Role.objects.get(code="internal_support", company__isnull=True)

    # 1. Utilisateur simple sans rôle -> False.
    plain_user = _create_user("plain")
    assert user_requires_mandatory_mfa(plain_user) is False
    assert is_mfa_mandatory_for_user(plain_user) is False

    # 2. Rôle interne actif -> True ; rôle interne suspendu/révoqué -> False.
    internal_user = _create_user("internal")
    assignment = InternalRoleAssignment.objects.create(
        user=internal_user,
        role=support_role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )
    assert is_mfa_mandatory_for_user(internal_user) is True

    InternalRoleAssignment.objects.filter(pk=assignment.pk).update(
        status=InternalRoleAssignmentStatus.SUSPENDED,
        suspended_at=timezone.now(),
    )
    assert is_mfa_mandatory_for_user(internal_user) is False

    InternalRoleAssignment.objects.filter(pk=assignment.pk).update(
        status=InternalRoleAssignmentStatus.REVOKED,
        revoked_at=timezone.now(),
    )
    assert is_mfa_mandatory_for_user(internal_user) is False

    # 3. Owner sur tout statut non clôturé + Viewer sur B -> True.
    for status_val in (
        CompanyStatus.PENDING_VALIDATION,
        CompanyStatus.SANDBOX,
        CompanyStatus.ACTIVE,
        CompanyStatus.SUSPENDED,
    ):
        u = _create_user(f"owner-{status_val}")
        co_a = _create_company(f"a-{status_val}", status=status_val)
        co_b = _create_company(f"b-{status_val}", status=CompanyStatus.ACTIVE)
        _assign_tenant_role(co_a, u, code="owner")
        _assign_tenant_role(co_b, u, code="viewer")
        assert is_mfa_mandatory_for_user(u) is True

    # 4. Owner sur A clôturée + Viewer sur B active (sans rôle interne actif) -> False.
    closed_owner = _create_user("closed-owner")
    co_closed = _create_company("closed", status=CompanyStatus.CLOSED)
    co_active = _create_company("active-viewer", status=CompanyStatus.ACTIVE)
    _assign_tenant_role(co_closed, closed_owner, code="owner")
    _assign_tenant_role(co_active, closed_owner, code="viewer")
    assert is_mfa_mandatory_for_user(closed_owner) is False

    # 5. Owner sur A clôturée + Admin sur B sandbox -> True.
    co_sandbox = _create_company("sandbox-admin", status=CompanyStatus.SANDBOX)
    _assign_tenant_role(co_sandbox, closed_owner, code="admin")
    assert is_mfa_mandatory_for_user(closed_owner) is True

    # 6. Owner sur A clôturée + rôle interne actif -> True.
    closed_internal = _create_user("closed-internal")
    _assign_tenant_role(co_closed, closed_internal, code="owner")
    InternalRoleAssignment.objects.create(
        user=closed_internal,
        role=support_role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )
    assert is_mfa_mandatory_for_user(closed_internal) is True


# ---------------------------------------------------------------------------
# §6 Connexion (4 cas), CSRF, anti-énumération, throttling et Redis fail-closed
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_csrf_enforced_on_login_and_logout() -> None:
    """POST /api/v1/auth/login et logout exigent un jeton CSRF valide quand CSRF est actif."""
    client = APIClient(enforce_csrf_checks=True)
    user = _create_user("csrf-user", password="CsrfPassword!123")

    # Jeton CSRF absent -> 403.
    resp_login = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "CsrfPassword!123"},
        format="json",
    )
    assert resp_login.status_code == 403

    resp_logout = client.post("/api/v1/auth/logout")
    assert resp_logout.status_code == 403

    # Avec le jeton issu de GET /api/v1/auth/csrf -> succès.
    headers = _get_csrf_headers(client)
    ok_login = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "CsrfPassword!123"},
        format="json",
        **headers,
    )
    assert ok_login.status_code == 200
    assert ok_login.json() == {"next_step": "authenticated"}

    # Recharge le jeton CSRF après la rotation de session/CSRF par login().
    logout_headers = _get_csrf_headers(client)
    ok_logout = client.post("/api/v1/auth/logout", **logout_headers)
    assert ok_logout.status_code == 204


@pytest.mark.django_db
def test_login_case_1_anti_enumeration_audit_hash_only_and_throttling() -> None:
    """Mot de passe faux, email inconnu et compte inactif renvoient 401 sans fuite d'email."""
    client = APIClient()
    active_user = _create_user("victim", password="RealPassword!123", is_active=True)
    inactive_user = _create_user("inactive", password="RealPassword!123", is_active=False)
    unknown_email = f"Unknown.{uuid.uuid4().hex[:8]}@Example.COM"

    with patch("apps.users.services.auth.Argon2PasswordHasher.verify", return_value=False) as mock:
        resp_unknown = client.post(
            "/api/v1/auth/login",
            {"email": unknown_email, "password": "wrong"},
            format="json",
        )
        assert mock.called

    resp_wrong_pw = client.post(
        "/api/v1/auth/login",
        {"email": active_user.email.upper(), "password": "wrong"},
        format="json",
    )
    resp_inactive = client.post(
        "/api/v1/auth/login",
        {"email": inactive_user.email, "password": "RealPassword!123"},
        format="json",
    )

    for resp in (resp_unknown, resp_wrong_pw, resp_inactive):
        assert resp.status_code == 401
        assert resp.json()["code"] == "INVALID_CREDENTIALS"
        assert resp["Cache-Control"] == "no-store"
        assert settings.SESSION_COOKIE_NAME not in resp.cookies
        assert settings.PREAUTH_COOKIE_NAME not in resp.cookies

    # AuditLog ne doit JAMAIS contenir d'email brut ni mot de passe, seul SHA-256 normalisé.
    expected_hash = hash_email_for_audit(unknown_email.strip().lower())
    failed_audits = list(
        AuditLog.objects.filter(action=AuditAction.AUTH_LOGIN, outcome=AuditOutcome.FAILURE)
    )
    assert len(failed_audits) >= 3
    assert any(a.metadata.get("email_sha256") == expected_hash for a in failed_audits)
    for audit in failed_audits:
        raw_meta = str(audit.metadata).lower()
        assert unknown_email.strip().lower() not in raw_meta
        assert active_user.email not in raw_meta
        assert "realpassword" not in raw_meta

    # Throttle par email normalisé (casse mixte + espaces tombent dans le même seau -> 429).
    cache.clear()
    throttled_email = f"Throttle.{uuid.uuid4().hex[:6]}@Example.COM"
    statuses = []
    for idx in range(11):
        variant = f"  {throttled_email.lower()} " if idx % 2 == 0 else throttled_email.upper()
        r = client.post(
            "/api/v1/auth/login",
            {"email": variant, "password": "wrong"},
            format="json",
            REMOTE_ADDR=f"10.0.0.{idx + 1}",
        )
        statuses.append(r.status_code)
    assert statuses[:10] == [401] * 10
    assert statuses[10] == 429


@pytest.mark.django_db
def test_login_case_2_enabled_mfa_issues_preauth_verify_and_fails_closed_on_redis_error() -> None:
    """Cas 2 : MFA active sans session, Redis mfa_verify (300 s), fail-closed 503."""
    client = APIClient()
    user = _create_user("mfa-enabled", password="ValidPassword!123")
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted="encrypted-placeholder",
        confirmed_at=timezone.now(),
    )

    resp = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "ValidPassword!123"},
        format="json",
    )
    assert resp.status_code == 200
    assert resp.json() == {"next_step": "mfa_verification_required"}
    assert settings.SESSION_COOKIE_NAME not in resp.cookies

    cookie = resp.cookies[settings.PREAUTH_COOKIE_NAME]
    assert cookie["httponly"] is True
    assert cookie["samesite"] == "Lax"
    assert cookie["path"] == "/api/v1/auth/"

    redis_client = get_preauth_redis_client()
    redis_key = build_preauth_redis_key(hash_preauth_token(cookie.value))
    raw_payload = redis_client.get(redis_key)
    ttl = redis_client.ttl(redis_key)
    assert raw_payload is not None
    payload = json.loads(raw_payload)
    assert payload["user_id"] == str(user.id)
    assert payload["session_nonce"] == str(user.session_nonce)
    assert payload["purpose"] == "mfa_verify"
    assert payload["attempts"] == 0
    assert payload["expires_at"] - payload["created_at"] == 300
    assert 0 < ttl <= 300
    redis_client.delete(redis_key)

    # Panne Redis -> fail-closed 503, aucune session, aucun cookie pré-auth.
    fresh_client = APIClient()
    with patch(
        "apps.users.services.preauth.get_preauth_redis_client",
        side_effect=lambda: _FailingRedisClient(),
    ):
        err_resp = fresh_client.post(
            "/api/v1/auth/login",
            {"email": user.email, "password": "ValidPassword!123"},
            format="json",
        )
    assert err_resp.status_code == 503
    assert err_resp.json()["code"] == "SERVICE_UNAVAILABLE"
    assert settings.SESSION_COOKIE_NAME not in err_resp.cookies
    assert settings.PREAUTH_COOKIE_NAME not in err_resp.cookies


@pytest.mark.django_db
def test_login_case_3_mandatory_mfa_without_enabled_mfa_issues_enrollment_challenge() -> None:
    """Cas 3 : MFA obligatoire sans MFA active ouvre 0 session et émet enrollment 600 s."""
    client = APIClient()
    owner = _create_user("mandatory-owner", password="ValidPassword!123")
    company = _create_company("mandatory", status=CompanyStatus.ACTIVE)
    _assign_tenant_role(company, owner, code="owner")

    resp = client.post(
        "/api/v1/auth/login",
        {"email": owner.email, "password": "ValidPassword!123"},
        format="json",
    )
    assert resp.status_code == 200
    assert resp.json() == {"next_step": "mfa_enrollment_required"}
    assert settings.SESSION_COOKIE_NAME not in resp.cookies

    cookie = resp.cookies[settings.PREAUTH_COOKIE_NAME]
    redis_client = get_preauth_redis_client()
    redis_key = build_preauth_redis_key(hash_preauth_token(cookie.value))
    raw_payload = redis_client.get(redis_key)
    ttl = redis_client.ttl(redis_key)
    assert raw_payload is not None
    payload = json.loads(raw_payload)
    assert payload["purpose"] == "mfa_enrollment"
    assert payload["expires_at"] - payload["created_at"] == 600
    assert 300 < ttl <= 600
    redis_client.delete(redis_key)


class _FailingRedisClient:
    """Client Redis factice levant RedisError pour vérifier le comportement fail-closed 503."""

    def set(self, *args: object, **kwargs: object) -> None:
        raise redis.ConnectionError("Simulated Redis outage")


# ---------------------------------------------------------------------------
# §3.2 SessionTimeoutMiddleware, liste blanche, skip_idle_touch et déconnexion
# ---------------------------------------------------------------------------


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
def test_session_timeouts_throttling_json_serializer_and_logout_no_resurrection() -> None:
    """Vérifie plafond absolu 8 h, idle 30 min, throttle 60 s, JSONSerializer et logout."""
    client = APIClient()
    user = _create_user("sess-user", password="ValidPassword!123")
    base_time = timezone.now()

    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")

    session_data = dict(client.session)
    assert "mfa_verified_at" not in session_data
    assert isinstance(session_data["session_created_at"], int)
    assert isinstance(session_data["session_absolute_expires_at"], int)
    assert isinstance(session_data["last_activity_at"], int)
    assert (
        session_data["session_absolute_expires_at"] - session_data["session_created_at"]
        == SESSION_ABSOLUTE_TIMEOUT_SECONDS
    )
    # Vérifie une compatibilité totale avec JSONSerializer.
    serialized = JSONSerializer().dumps(session_data)
    assert JSONSerializer().loads(serialized) == session_data

    # +30 s : sous le throttle 60 s -> last_activity_at NE DOIT PAS changer.
    t_30 = base_time + timedelta(seconds=30)
    with patch("django.utils.timezone.now", return_value=t_30):
        r30 = client.get("/test-probe/status/200/")
    assert r30.status_code == 200
    assert client.session["last_activity_at"] == int(base_time.timestamp())

    # +65 s : >= throttle 60 s -> last_activity_at est rafraîchi.
    t_65 = base_time + timedelta(seconds=65)
    with patch("django.utils.timezone.now", return_value=t_65):
        r65 = client.get("/test-probe/status/200/")
    assert r65.status_code == 200
    assert client.session["last_activity_at"] == int(t_65.timestamp())

    # Les endpoints exemptés (/api/v1/health, /api/v1/auth/csrf) ne touchent pas l'activité.
    t_200 = base_time + timedelta(seconds=200)
    with patch("django.utils.timezone.now", return_value=t_200):
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/auth/csrf").status_code == 200
    assert client.session["last_activity_at"] == int(t_65.timestamp())

    # Logout à +200 s -> 204, session purgée, JAMAIS ressuscitée par le middleware.
    with patch("django.utils.timezone.now", return_value=t_200):
        logout_resp = client.post("/api/v1/auth/logout")
    assert logout_resp.status_code == 204
    assert "last_activity_at" not in client.session
    assert "_auth_user_id" not in client.session

    # Logout idempotent sur session déjà déconnectée -> 204.
    assert client.post("/api/v1/auth/logout").status_code == 204

    # Timeout d'inactivité (> 30 min = 1801 s) -> 401 SESSION_IDLE_TIMEOUT + no-store.
    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")
    with patch("django.utils.timezone.now", return_value=base_time + timedelta(seconds=1801)):
        idle_resp = client.get("/test-probe/status/200/")
    assert idle_resp.status_code == 401
    assert idle_resp.json()["code"] == "SESSION_IDLE_TIMEOUT"
    assert idle_resp["Cache-Control"] == "no-store"
    assert "_auth_user_id" not in client.session

    # Timeout absolu (8 h = 28800 s) même avec activité récente -> 401 SESSION_EXPIRED.
    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")
    session = client.session
    session["last_activity_at"] = int((base_time + timedelta(seconds=28790)).timestamp())
    session.save()

    with patch("django.utils.timezone.now", return_value=base_time + timedelta(seconds=28800)):
        # Logout reste idempotent (204) même expiré : on teste la sonde de statut d'abord.
        abs_resp = client.get("/test-probe/status/200/")
    assert abs_resp.status_code == 401
    assert abs_resp.json()["code"] == "SESSION_EXPIRED"
    assert abs_resp["Cache-Control"] == "no-store"
    assert "_auth_user_id" not in client.session


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
@pytest.mark.parametrize("status_code", [200, 201, 204, 302, 400, 404, 405, 409, 422])
def test_idle_touch_allowlist_refreshes_last_activity(status_code: int) -> None:
    """Tous les codes HTTP en liste blanche rafraîchissent last_activity_at après >= 60 s."""
    client = APIClient()
    user = _create_user(f"allow-{status_code}", password="ValidPassword!123")
    base_time = timezone.now()

    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")

    later = base_time + timedelta(seconds=90)
    with patch("django.utils.timezone.now", return_value=later):
        resp = client.get(f"/test-probe/status/{status_code}/")

    assert resp.status_code == status_code
    assert client.session["last_activity_at"] == int(later.timestamp())


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
@pytest.mark.parametrize(
    "status_code",
    [401, 403, 429, 500, 503, 402, 406, 415, 423, 451],
)
def test_idle_touch_non_allowlisted_status_never_refreshes_last_activity(
    status_code: int,
) -> None:
    """Refus par défaut : les codes HTTP hors liste blanche ne rafraîchissent JAMAIS."""
    client = APIClient()
    user = _create_user(f"deny-{status_code}", password="ValidPassword!123")
    base_time = timezone.now()

    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")

    later = base_time + timedelta(seconds=90)
    with patch("django.utils.timezone.now", return_value=later):
        resp = client.get(f"/test-probe/status/{status_code}/")

    assert resp.status_code == status_code
    assert client.session["last_activity_at"] == int(base_time.timestamp())


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
def test_skip_idle_touch_decorator_and_drf_class_attribute() -> None:
    """@skip_idle_touch et DRF skip_idle_touch = True empêchent la mise à jour d'activité."""
    client = APIClient()
    user = _create_user("skip-idle", password="ValidPassword!123")
    base_time = timezone.now()

    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")

    later = base_time + timedelta(seconds=120)
    with patch("django.utils.timezone.now", return_value=later):
        r_func = client.get("/test-probe/skip-func/")
        r_class = client.get("/test-probe/skip-class/")

    assert r_func.status_code == 200
    assert r_class.status_code == 200
    assert client.session["last_activity_at"] == int(base_time.timestamp())


# ---------------------------------------------------------------------------
# Permission DRF RequireMFAIfMandatory
# ---------------------------------------------------------------------------


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
def test_require_mfa_if_mandatory_permission_behavior() -> None:
    """Autorise hors MFA obligatoire ; exige MFA active + mfa_verified_at entier sinon."""
    client = APIClient()
    user = _create_user("mfa-perm", password="ValidPassword!123")
    company = _create_company("mfa-perm", status=CompanyStatus.ACTIVE)
    _assign_tenant_role(company, user, code="viewer")

    base_time = timezone.now()
    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")

    # Viewer (MFA non obligatoire) passe sans mfa_verified_at.
    assert client.get("/test-probe/mfa-protected/").status_code == 200

    # Promotion Owner -> MFA obligatoire ; session sans mfa_verified_at -> 403 MFA_REQUIRED
    # et NE DOIT PAS rafraîchir last_activity_at.
    owner_role, _ = Role.objects.get_or_create(
        company=company,
        code="owner",
        defaults={"scope": RBACScope.TENANT, "name": "Owner", "is_system": True},
    )
    Membership.objects.filter(user=user, company=company).update(role=owner_role)

    later = base_time + timedelta(seconds=120)
    with patch("django.utils.timezone.now", return_value=later):
        denied_resp = client.get("/test-probe/mfa-protected/")
    assert denied_resp.status_code == 403
    assert denied_resp.json()["code"] == "MFA_REQUIRED"
    assert client.session["last_activity_at"] == int(base_time.timestamp())

    # Un mfa_verified_at non entier (bool ou str) est rejeté.
    for bad_val in ("2026-12-20T00:00:00Z", True):
        sess = client.session
        sess["mfa_verified_at"] = bad_val
        sess.save()
        assert client.get("/test-probe/mfa-protected/").status_code == 403

    # mfa_verified_at entier sans UserMFA actif en base -> toujours 403 (défense en prof.).
    sess = client.session
    sess["mfa_verified_at"] = int(base_time.timestamp())
    sess.save()
    assert client.get("/test-probe/mfa-protected/").status_code == 403

    # Avec UserMFA(status="enabled") ET mfa_verified_at entier -> 200 OK.
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted="encrypted-placeholder",
        confirmed_at=base_time,
    )
    assert client.get("/test-probe/mfa-protected/").status_code == 200
