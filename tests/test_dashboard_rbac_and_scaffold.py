"""Tests Lot 1 Phase 8 : permissions Dashboard, migration RBAC, action d'audit et socle HTTP."""

import importlib
import uuid

import pytest
from django.apps import apps as django_apps
from django.db import connection
from rest_framework.response import Response
from rest_framework.test import APIRequestFactory

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.models import Company, PlatformPermission, RBACScope, Role, RolePermission
from apps.companies.services.seed import seed_rbac_reference_data
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.dashboard.exceptions import (
    DashboardExportLimitError,
    DashboardNotFoundError,
    DashboardValidationError,
)
from apps.dashboard.pagination import DashboardPagination
from apps.dashboard.views_helpers import (
    apply_dashboard_security_headers,
    extract_audit_request_meta,
    extract_query_mapping,
)

_MIGRATION_0005 = importlib.import_module(
    "apps.companies.migrations.0005_seed_dashboard_permissions"
)


def _create_company(prefix: str) -> Company:
    """Crée une entreprise synthétique unique."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(name=f"Dash {prefix} {suffix}", slug=f"dash-{prefix}-{suffix}")


def _role_permission_codes(company: Company) -> dict[str, set[str]]:
    """Retourne les codes de permission actifs par rôle système de l'entreprise."""
    return {
        role.code: set(role.role_permissions.values_list("permission__code", flat=True))
        for role in Role.objects.filter(company=company, scope=RBACScope.TENANT, is_system=True)
    }


@pytest.mark.django_db
def test_dashboard_permissions_matrix_for_system_roles() -> None:
    """Vérifie Owner/Admin/Analyst/Viewer sur les 5 permissions du Dashboard client."""
    company = _create_company("matrix")
    create_tenant_system_roles(company)
    perms = _role_permission_codes(company)

    all_dashboard = {
        "dashboard.read",
        "verifications.read",
        "audit_logs.read",
        "usage.read",
        "reports.export",
    }
    assert all_dashboard.issubset(perms["owner"])
    assert all_dashboard.issubset(perms["admin"])

    assert {"dashboard.read", "verifications.read", "audit_logs.read", "usage.read"}.issubset(
        perms["analyst"]
    )
    assert "reports.export" not in perms["analyst"]

    assert perms["viewer"].isdisjoint(all_dashboard)


@pytest.mark.django_db
def test_dashboard_permissions_migration_forward_and_reverse_idempotent() -> None:
    """La migration 0005 est idempotente sur rôles existants et réversible proprement."""
    company = _create_company("mig")
    create_tenant_system_roles(company)

    schema_editor = connection.schema_editor()
    # Rollback puis réapplication double pour prouver la réversibilité et l'idempotence.
    _MIGRATION_0005.seed_dashboard_permissions_reverse(django_apps, schema_editor)
    assert (
        PlatformPermission.objects.filter(
            code__in=("dashboard.read", "verifications.read", "reports.export")
        ).count()
        == 0
    )

    _MIGRATION_0005.seed_dashboard_permissions_forward(django_apps, schema_editor)
    _MIGRATION_0005.seed_dashboard_permissions_forward(django_apps, schema_editor)
    seed_rbac_reference_data()

    perms = _role_permission_codes(company)
    assert RolePermission.objects.filter(
        role__company=company,
        permission__code="reports.export",
    ).count() == 2  # owner et admin uniquement.
    assert "dashboard.read" in perms["analyst"]
    assert "verifications.read" in perms["analyst"]
    assert "reports.export" not in perms["analyst"]
    assert perms["viewer"].isdisjoint({"dashboard.read", "verifications.read", "reports.export"})


@pytest.mark.django_db
def test_dashboard_report_exported_audit_action_is_accepted() -> None:
    """AuditLog accepte dashboard.report_exported sans aucune PII dans les métadonnées."""
    company = _create_company("audit")
    entry = record_audit_event(
        action=AuditAction.DASHBOARD_REPORT_EXPORTED,
        actor_type=AuditActorType.SYSTEM,
        outcome=AuditOutcome.SUCCESS,
        company=company,
        target_type="dashboard_export",
        metadata={"dataset": "usage", "export_format": "csv", "row_count": 12},
    )
    assert entry.action == "dashboard.report_exported"
    assert entry.company_id == company.id


def test_dashboard_exceptions_pagination_and_security_headers() -> None:
    """Vérifie le format d'erreur uniforme, la pagination bornée et les en-têtes HTTP."""
    val_err = DashboardValidationError("bad param", code="BAD_FILTER")
    assert val_err.http_status == 400
    assert val_err.to_payload() == {"code": "BAD_FILTER", "detail": "bad param"}

    limit_err = DashboardExportLimitError()
    assert limit_err.http_status == 400
    assert limit_err.code == "EXPORT_LIMIT_EXCEEDED"

    not_found = DashboardNotFoundError()
    assert not_found.http_status == 404

    assert DashboardPagination.page_size == 20
    assert DashboardPagination.max_page_size == 100

    response = apply_dashboard_security_headers(Response({"ok": True}))
    assert response["Cache-Control"] == "no-store"
    assert response["Pragma"] == "no-cache"
    assert response["X-Content-Type-Options"] == "nosniff"

    raw_request = APIRequestFactory().get(
        "/api/v1/companies/1/dashboard/summary?environment=live",
        HTTP_X_REQUEST_ID="req-dash-01",
    )
    from rest_framework.request import Request

    drf_request = Request(raw_request)
    assert extract_query_mapping(drf_request) == {"environment": "live"}
    assert extract_audit_request_meta(drf_request) == {"request_id": "req-dash-01"}
