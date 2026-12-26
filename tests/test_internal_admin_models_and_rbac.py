"""Tests Lot 1 Phase 10 : InternalSupportNote append-only, triggers PG, RBAC et AuditAction."""

import uuid

import pytest
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.db.models.deletion import ProtectedError

from apps.audit_logs.models import AuditAction
from apps.companies.models import (
    Company,
    CompanyStatus,
    PlatformPermission,
    RBACScope,
    Role,
    RolePermission,
)
from apps.dashboard.services.activity import TENANT_VISIBLE_AUDIT_ACTIONS
from apps.internal_admin.exceptions import InternalAdminImmutabilityError
from apps.internal_admin.models import InternalSupportNote, InternalSupportNoteCategory

pytestmark = pytest.mark.django_db


def _create_company(prefix: str) -> Company:
    """Crée une entreprise active dédiée aux tests d'administration interne."""
    suffix = uuid.uuid4().hex[:8]
    return Company.objects.create(
        name=f"Internal Admin Co {prefix}-{suffix}",
        slug=f"int-admin-{prefix}-{suffix}",
        status=CompanyStatus.ACTIVE,
    )


def _create_note(company: Company, **overrides: object) -> InternalSupportNote:
    """Crée une note support interne valide pour les tests."""
    payload = {
        "company": company,
        "author_user_id": uuid.uuid4(),
        "author_role_code": "internal_support",
        "category": InternalSupportNoteCategory.WEBHOOK,
        "target_type": "webhook_delivery",
        "target_id": uuid.uuid4(),
        "body": "Vérification de l'échec de livraison webhook et relance contrôlée.",
    }
    payload.update(overrides)
    return InternalSupportNote.objects.create(**payload)


def test_internal_support_note_creation_checks_and_protect_on_company() -> None:
    """Vérifie les valeurs par défaut, contraintes CHECK et on_delete=PROTECT sur Company."""
    company = _create_company("checks")
    note = InternalSupportNote.objects.create(
        company=company,
        author_user_id=uuid.uuid4(),
        body="Note générale de suivi.",
    )
    assert note.category == InternalSupportNoteCategory.GENERAL
    assert note.target_type == ""
    assert note.target_id is None

    # Catégorie hors catalogue refusée par CHECK PostgreSQL.
    with pytest.raises(IntegrityError), transaction.atomic():
        InternalSupportNote.objects.create(
            company=company,
            author_user_id=uuid.uuid4(),
            category="invalid_category",
            body="Contenu invalide",
        )

    # Corps vide refusé par CHECK PostgreSQL.
    with pytest.raises(IntegrityError), transaction.atomic():
        InternalSupportNote.objects.create(
            company=company,
            author_user_id=uuid.uuid4(),
            body="",
        )

    # Un target_id sans target_type est refusé par CHECK de cohérence.
    with pytest.raises(IntegrityError), transaction.atomic():
        InternalSupportNote.objects.create(
            company=company,
            author_user_id=uuid.uuid4(),
            target_type="",
            target_id=uuid.uuid4(),
            body="Cible incohérente",
        )

    with pytest.raises(ProtectedError):
        company.delete()


def test_internal_support_note_orm_append_only_guards() -> None:
    """Vérifie que save(update), delete(), update(), bulk_update et bulk_create(upsert) échouent."""
    company = _create_company("orm")
    note = _create_note(company)

    note.body = "Tentative de modification"
    with pytest.raises(InternalAdminImmutabilityError):
        note.save()
    with pytest.raises(InternalAdminImmutabilityError):
        note.delete()
    with pytest.raises(InternalAdminImmutabilityError):
        InternalSupportNote.objects.filter(pk=note.pk).update(body="Modification en masse")
    with pytest.raises(InternalAdminImmutabilityError):
        InternalSupportNote.objects.bulk_update([note], ["body"])
    with pytest.raises(InternalAdminImmutabilityError):
        InternalSupportNote.objects.bulk_create(
            [note],
            update_conflicts=True,
            update_fields=["body"],
        )
    with pytest.raises(InternalAdminImmutabilityError):
        InternalSupportNote.objects.filter(pk=note.pk).delete()


def test_internal_support_note_postgres_triggers_block_mutations_and_truncate() -> None:
    """Vérifie en SQL brut que les triggers PostgreSQL bloquent UPDATE, DELETE et TRUNCATE."""
    if connection.vendor != "postgresql":
        pytest.skip("Triggers PostgreSQL uniquement.")

    company = _create_company("pg-trig")
    note = _create_note(company)

    with connection.cursor() as cursor:
        with (
            pytest.raises(DatabaseError, match="UPDATE and DELETE are forbidden"),
            transaction.atomic(),
        ):
            cursor.execute(
                "UPDATE internal_admin_internalsupportnote SET body = %s WHERE id = %s",
                ["SQL update", note.id],
            )
        with (
            pytest.raises(DatabaseError, match="UPDATE and DELETE are forbidden"),
            transaction.atomic(),
        ):
            cursor.execute(
                "DELETE FROM internal_admin_internalsupportnote WHERE id = %s",
                [note.id],
            )
        with pytest.raises(DatabaseError, match="TRUNCATE is forbidden"), transaction.atomic():
            cursor.execute("SET LOCAL sikaid.allow_audit_truncate = 'off'")
            cursor.execute("SET CONSTRAINTS ALL IMMEDIATE")
            cursor.execute("TRUNCATE TABLE internal_admin_internalsupportnote")


def test_internal_rbac_least_privilege_matrix_and_tenant_activity_isolation() -> None:
    """Vérifie le moindre privilège exact des 3 rôles internes et l'exclusion dashboard/activity."""
    expected = {
        "internal_super_admin": {
            "internal.companies.read",
            "internal.companies.validate_onboarding",
            "internal.companies.approve_production",
            "internal.companies.manage_status",
            "internal.staff.manage",
            "internal.audit.read",
            "internal.overview.read",
            "internal.support.read",
            "internal.support.manage",
            "internal.billing.read",
            "internal.billing.manage",
        },
        "internal_compliance_reviewer": {
            "internal.companies.read",
            "internal.companies.validate_onboarding",
            "internal.companies.approve_production",
            "internal.audit.read",
            "internal.overview.read",
        },
        "internal_support": {
            "internal.companies.read",
            "internal.audit.read",
            "internal.overview.read",
            "internal.support.read",
            "internal.support.manage",
        },
    }

    for role_code, expected_codes in expected.items():
        role = Role.objects.get(company__isnull=True, scope=RBACScope.INTERNAL, code=role_code)
        actual_codes = set(
            RolePermission.objects.filter(role=role, scope=RBACScope.INTERNAL).values_list(
                "permission__code",
                flat=True,
            )
        )
        assert actual_codes == expected_codes

    # internal.billing.* reste strictement réservé à internal_super_admin.
    assert "internal.billing.read" not in expected["internal_compliance_reviewer"]
    assert "internal.billing.manage" not in expected["internal_compliance_reviewer"]
    assert "internal.billing.read" not in expected["internal_support"]
    assert "internal.billing.manage" not in expected["internal_support"]

    # internal.overview.read et internal.support.manage sont bien absentes de la portée tenant.
    assert PlatformPermission.objects.filter(
        code__in=("internal.overview.read", "internal.support.manage"),
        scope=RBACScope.TENANT,
    ).count() == 0

    # Aucune action internal.* ni billing.* ne doit fuiter dans /dashboard/activity.
    internal_or_billing_actions = {
        action
        for action in AuditAction.values
        if action.startswith("internal.") or action.startswith("billing.")
    }
    assert AuditAction.INTERNAL_SUPPORT_NOTE_CREATED in internal_or_billing_actions
    assert AuditAction.INTERNAL_SUPPORT_WEBHOOK_REPLAYED in internal_or_billing_actions
    assert internal_or_billing_actions.isdisjoint(TENANT_VISIBLE_AUDIT_ACTIONS)
