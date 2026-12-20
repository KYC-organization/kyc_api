"""PostgreSQL 16 + Redis tests for Étape 6A: sessions, timeouts, MFA policy, CSRF, and login."""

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
# Test-only probe views & URLconf (never mounted in production config.urls)
# ---------------------------------------------------------------------------


def _status_probe_view(request: HttpRequest, status_code: int) -> HttpResponse:
    """Return a plain response with the requested HTTP status code."""
    return HttpResponse(status=status_code)


@skip_idle_touch
def _skip_decorated_probe_view(request: HttpRequest) -> HttpResponse:
    """Function view decorated with @skip_idle_touch."""
    return HttpResponse(status=200)


class _SkipClassAttrProbeView(APIView):
    """DRF APIView declaring skip_idle_touch = True as a class attribute."""

    authentication_classes = [SessionAuthentication]
    permission_classes = [IsAuthenticated]
    skip_idle_touch = True

    def get(self, request: Request) -> Response:
        return Response({"ok": True}, status=200)


class _MfaProtectedProbeView(APIView):
    """DRF APIView protected by IsAuthenticated + RequireMFAIfMandatory."""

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
# Helpers
# ---------------------------------------------------------------------------


def _create_user(
    prefix: str = "auth-user",
    *,
    password: str = "StrongPassphrase!123",
    is_active: bool = True,
) -> User:
    """Create a persisted User with a unique normalized email."""
    return User.objects.create_user(
        email=f"{prefix}-{uuid.uuid4().hex[:8]}@example.com",
        password=password,
        is_active=is_active,
        is_email_verified=True,
    )


def _create_company(prefix: str = "auth-co", *, status: str = CompanyStatus.ACTIVE) -> Company:
    """Create a persisted Company with the requested status."""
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
    """Create or fetch a tenant role and bind it to the user."""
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
    """Fetch GET /api/v1/auth/csrf and return the X-CSRFToken header dict."""
    resp = client.get("/api/v1/auth/csrf")
    assert resp.status_code == 200
    assert resp["Cache-Control"] == "no-store"
    token = resp.json()["csrfToken"]
    assert token
    return {"HTTP_X_CSRFTOKEN": token}


def _login_session_user(client: APIClient, user: User, password: str) -> None:
    """Authenticate a non-MFA user via POST /api/v1/auth/login with valid CSRF."""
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
    """Ensure DRF throttle counters start clean for every test."""
    cache.clear()


# ---------------------------------------------------------------------------
# §3.3 Mandatory MFA Policy (multi-company & closed company cases)
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_user_requires_mandatory_mfa_all_multi_company_and_internal_cases() -> None:
    """Verify §3.3 mandatory MFA rules across internal roles, tenant roles, and closed companies."""
    support_role = Role.objects.get(code="internal_support", company__isnull=True)

    # 1. Plain user with no roles -> False.
    plain_user = _create_user("plain")
    assert user_requires_mandatory_mfa(plain_user) is False
    assert is_mfa_mandatory_for_user(plain_user) is False

    # 2. Active internal role -> True; suspended/revoked internal role -> False.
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

    # 3. Owner on any non-closed status + Viewer on B -> True.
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

    # 4. Owner on closed A + Viewer on active B (no active internal role) -> False.
    closed_owner = _create_user("closed-owner")
    co_closed = _create_company("closed", status=CompanyStatus.CLOSED)
    co_active = _create_company("active-viewer", status=CompanyStatus.ACTIVE)
    _assign_tenant_role(co_closed, closed_owner, code="owner")
    _assign_tenant_role(co_active, closed_owner, code="viewer")
    assert is_mfa_mandatory_for_user(closed_owner) is False

    # 5. Owner on closed A + Admin on sandbox B -> True.
    co_sandbox = _create_company("sandbox-admin", status=CompanyStatus.SANDBOX)
    _assign_tenant_role(co_sandbox, closed_owner, code="admin")
    assert is_mfa_mandatory_for_user(closed_owner) is True

    # 6. Owner on closed A + active internal role -> True.
    closed_internal = _create_user("closed-internal")
    _assign_tenant_role(co_closed, closed_internal, code="owner")
    InternalRoleAssignment.objects.create(
        user=closed_internal,
        role=support_role,
        status=InternalRoleAssignmentStatus.ACTIVE,
    )
    assert is_mfa_mandatory_for_user(closed_internal) is True


# ---------------------------------------------------------------------------
# §6 Login (4 cases), CSRF, Anti-Enumeration, Throttling & Fail-Closed Redis
# ---------------------------------------------------------------------------


@pytest.mark.django_db
def test_csrf_enforced_on_login_and_logout() -> None:
    """POST /api/v1/auth/login and logout require valid CSRF token when CSRF checks are enabled."""
    client = APIClient(enforce_csrf_checks=True)
    user = _create_user("csrf-user", password="CsrfPassword!123")

    # Missing CSRF token -> 403.
    resp_login = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "CsrfPassword!123"},
        format="json",
    )
    assert resp_login.status_code == 403

    resp_logout = client.post("/api/v1/auth/logout")
    assert resp_logout.status_code == 403

    # With token from GET /api/v1/auth/csrf -> succeeds.
    headers = _get_csrf_headers(client)
    ok_login = client.post(
        "/api/v1/auth/login",
        {"email": user.email, "password": "CsrfPassword!123"},
        format="json",
        **headers,
    )
    assert ok_login.status_code == 200
    assert ok_login.json() == {"next_step": "authenticated"}

    # Re-fetch CSRF token after login() rotated session/CSRF context.
    logout_headers = _get_csrf_headers(client)
    ok_logout = client.post("/api/v1/auth/logout", **logout_headers)
    assert ok_logout.status_code == 204


@pytest.mark.django_db
def test_login_case_1_anti_enumeration_audit_hash_only_and_throttling() -> None:
    """Invalid password, unknown email, and inactive user return 401 without leaking raw email."""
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

    # AuditLog must NEVER contain raw email or password, only SHA-256 of normalized email.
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

    # Throttling per normalized email (mixed case + whitespace hits the same bucket -> 429).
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
    """Case 2: enabled MFA opens NO session, stores Redis mfa_verify (300s), fails closed 503."""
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

    # Redis outage -> fail-closed 503, no session, no preauth cookie.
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
    """Case 3: mandatory MFA without enabled MFA opens no session and issues 600s enrollment."""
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
    """Stub Redis client raising RedisError to verify fail-closed 503 behavior."""

    def set(self, *args: object, **kwargs: object) -> None:
        raise redis.ConnectionError("Simulated Redis outage")


# ---------------------------------------------------------------------------
# §3.2 SessionTimeoutMiddleware, Allowlist, skip_idle_touch & Logout
# ---------------------------------------------------------------------------


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
def test_session_timeouts_throttling_json_serializer_and_logout_no_resurrection() -> None:
    """Verify 8h absolute cap, 30m idle timeout, 60s throttle, JSONSerializer, and logout."""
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
    # Verify 100% JSONSerializer compatibility.
    serialized = JSONSerializer().dumps(session_data)
    assert JSONSerializer().loads(serialized) == session_data

    # +30s: below 60s throttle -> last_activity_at MUST NOT change.
    t_30 = base_time + timedelta(seconds=30)
    with patch("django.utils.timezone.now", return_value=t_30):
        r30 = client.get("/test-probe/status/200/")
    assert r30.status_code == 200
    assert client.session["last_activity_at"] == int(base_time.timestamp())

    # +65s: >= 60s throttle -> last_activity_at refreshes.
    t_65 = base_time + timedelta(seconds=65)
    with patch("django.utils.timezone.now", return_value=t_65):
        r65 = client.get("/test-probe/status/200/")
    assert r65.status_code == 200
    assert client.session["last_activity_at"] == int(t_65.timestamp())

    # Exempt endpoints (/api/v1/health, /api/v1/auth/csrf) do NOT touch last_activity_at.
    t_200 = base_time + timedelta(seconds=200)
    with patch("django.utils.timezone.now", return_value=t_200):
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/auth/csrf").status_code == 200
    assert client.session["last_activity_at"] == int(t_65.timestamp())

    # Logout at +200s -> 204, session flushed, NEVER resurrected by middleware.
    with patch("django.utils.timezone.now", return_value=t_200):
        logout_resp = client.post("/api/v1/auth/logout")
    assert logout_resp.status_code == 204
    assert "last_activity_at" not in client.session
    assert "_auth_user_id" not in client.session

    # Idempotent logout on already logged-out session -> 204.
    assert client.post("/api/v1/auth/logout").status_code == 204

    # Idle timeout (> 30 min = 1801s) -> 401 SESSION_IDLE_TIMEOUT + no-store + flushed.
    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")
    with patch("django.utils.timezone.now", return_value=base_time + timedelta(seconds=1801)):
        idle_resp = client.get("/test-probe/status/200/")
    assert idle_resp.status_code == 401
    assert idle_resp.json()["code"] == "SESSION_IDLE_TIMEOUT"
    assert idle_resp["Cache-Control"] == "no-store"
    assert "_auth_user_id" not in client.session

    # Absolute timeout (8h = 28800s) even if last_activity_at was recent -> 401 SESSION_EXPIRED.
    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")
    session = client.session
    session["last_activity_at"] = int((base_time + timedelta(seconds=28790)).timestamp())
    session.save()

    with patch("django.utils.timezone.now", return_value=base_time + timedelta(seconds=28800)):
        # Logout remains idempotent (204) even on an expired session, so test status probe first.
        abs_resp = client.get("/test-probe/status/200/")
    assert abs_resp.status_code == 401
    assert abs_resp.json()["code"] == "SESSION_EXPIRED"
    assert abs_resp["Cache-Control"] == "no-store"
    assert "_auth_user_id" not in client.session


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
@pytest.mark.parametrize("status_code", [200, 201, 204, 302, 400, 404, 405, 409, 422])
def test_idle_touch_allowlist_refreshes_last_activity(status_code: int) -> None:
    """All allowlisted HTTP status codes refresh last_activity_at after >= 60s."""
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
    """Deny-by-default: non-allowlisted HTTP status codes NEVER refresh last_activity_at."""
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
    """Both @skip_idle_touch and DRF skip_idle_touch = True prevent last_activity_at updates."""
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
# RequireMFAIfMandatory DRF Permission
# ---------------------------------------------------------------------------


@pytest.mark.django_db
@override_settings(ROOT_URLCONF=__name__)
def test_require_mfa_if_mandatory_permission_behavior() -> None:
    """Allow non-mandatory users; require enabled MFA + integer mfa_verified_at when mandatory."""
    client = APIClient()
    user = _create_user("mfa-perm", password="ValidPassword!123")
    company = _create_company("mfa-perm", status=CompanyStatus.ACTIVE)
    _assign_tenant_role(company, user, code="viewer")

    base_time = timezone.now()
    with patch("django.utils.timezone.now", return_value=base_time):
        _login_session_user(client, user, "ValidPassword!123")

    # Viewer (MFA not mandatory) passes without mfa_verified_at.
    assert client.get("/test-probe/mfa-protected/").status_code == 200

    # Promote to Owner -> MFA now mandatory; session without mfa_verified_at gets 403 MFA_REQUIRED
    # and MUST NOT refresh last_activity_at.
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

    # Non-integer mfa_verified_at (bool or str) is rejected.
    for bad_val in ("2026-12-20T00:00:00Z", True):
        sess = client.session
        sess["mfa_verified_at"] = bad_val
        sess.save()
        assert client.get("/test-probe/mfa-protected/").status_code == 403

    # Integer mfa_verified_at without enabled UserMFA in DB -> still 403 (defense in depth).
    sess = client.session
    sess["mfa_verified_at"] = int(base_time.timestamp())
    sess.save()
    assert client.get("/test-probe/mfa-protected/").status_code == 403

    # With UserMFA(status="enabled") AND integer mfa_verified_at -> 200 OK.
    UserMFA.objects.create(
        user=user,
        status=MFAStatus.ENABLED,
        secret_encrypted="encrypted-placeholder",
        confirmed_at=base_time,
    )
    assert client.get("/test-probe/mfa-protected/").status_code == 200
