"""Tests Lot 1 : modèle UsageRecord, immutabilité PostgreSQL, privilèges sikaid_app et RBAC."""

import uuid
from urllib.parse import urlparse

import psycopg
import pytest
from django.conf import settings
from django.db import DatabaseError, IntegrityError, connection, transaction
from django.db.models import ProtectedError
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment, APIKeyScope
from apps.companies.models import Company, CompanyStatus, RolePermission
from apps.companies.services.tenant_roles import create_tenant_system_roles
from apps.usage.exceptions import UsageRecordImmutabilityError
from apps.usage.models import (
    UsageBillingStatus,
    UsageOperationType,
    UsageRecord,
    UsageVerificationStatus,
)
from apps.verifications.models import VerificationComparisonResult, VerificationDocumentType


def _create_company(slug_suffix: str) -> Company:
    """Crée une entreprise de test minimale."""
    return Company.objects.create(
        name=f"Usage Co {slug_suffix}",
        slug=f"usage-co-{slug_suffix}-{uuid.uuid4().hex[:6]}",
        status=CompanyStatus.ACTIVE,
    )


def _create_usage_record(company: Company, **overrides: object) -> UsageRecord:
    """Insère un UsageRecord valide avec valeurs par défaut non sensibles."""
    verification_id = overrides.pop("verification_id", uuid.uuid4())
    defaults: dict[str, object] = {
        "company": company,
        "environment": APIKeyEnvironment.LIVE,
        "verification_id": verification_id,
        "api_key_id": uuid.uuid4(),
        "idempotency_key": f"verification:{verification_id}:terminal",
        "operation_type": UsageOperationType.DOCUMENT_VERIFICATION,
        "document_type": VerificationDocumentType.NATIONAL_ID,
        "country": "TG",
        "verification_status": UsageVerificationStatus.COMPLETED,
        "comparison_result": VerificationComparisonResult.MATCH,
        "error_code": "",
        "is_simulated": False,
        "units": 1,
        "billing_status": UsageBillingStatus.COUNTED,
        "occurred_at": timezone.now(),
    }
    defaults.update(overrides)
    return UsageRecord.objects.create(**defaults)


def _open_sikaid_app_connection() -> psycopg.Connection:
    """Ouvre une connexion psycopg réelle en tant que sikaid_app sur la base de test active."""
    raw_url = getattr(settings, "TEST_APP_DATABASE_URL", "")
    if not raw_url:
        pytest.fail(
            "TEST_APP_DATABASE_URL doit être défini pour vérifier les privilèges sikaid_app."
        )
    parsed = urlparse(raw_url)
    return psycopg.connect(
        host=parsed.hostname,
        port=parsed.port or 5432,
        dbname=connection.settings_dict["NAME"],
        user=parsed.username,
        password=parsed.password,
        autocommit=True,
    )


@pytest.mark.django_db
def test_usage_record_schema_has_no_pricing_fields_and_protects_company() -> None:
    """UsageRecord expose billing_status (sans is_billable ni tarif) et protège company."""
    field_names = {field.name for field in UsageRecord._meta.fields}
    assert "billing_status" in field_names
    assert set(UsageBillingStatus.values) == {"counted", "not_counted", "pending_rule"}
    for forbidden in ("is_billable", "price", "amount", "currency", "tax", "cost", "rate"):
        assert forbidden not in field_names

    # Seule relation FK : company avec on_delete=PROTECT (aucune suppression en cascade).
    relation_fields = [field for field in UsageRecord._meta.fields if field.is_relation]
    assert [field.name for field in relation_fields] == ["company"]

    company = _create_company("protect")
    _create_usage_record(company)

    with pytest.raises(ProtectedError):
        company.delete()


@pytest.mark.django_db
def test_usage_record_orm_immutability_blocks_update_and_delete() -> None:
    """L'ORM interdit toute mutation/suppression, y compris bulk_update et bulk_create upsert."""
    company = _create_company("orm-imm")
    record = _create_usage_record(company)

    with pytest.raises(UsageRecordImmutabilityError):
        record.units = 2
        record.save()

    with pytest.raises(UsageRecordImmutabilityError):
        record.save(update_fields=["units"])

    with pytest.raises(UsageRecordImmutabilityError):
        record.delete()

    with pytest.raises(UsageRecordImmutabilityError):
        UsageRecord.objects.filter(pk=record.pk).update(units=99)

    with pytest.raises(UsageRecordImmutabilityError):
        UsageRecord.objects.bulk_update([record], ["units"])

    with pytest.raises(UsageRecordImmutabilityError):
        UsageRecord.objects.bulk_create(
            [record],
            update_conflicts=True,
            unique_fields=["idempotency_key"],
            update_fields=["units"],
        )

    with pytest.raises(UsageRecordImmutabilityError):
        UsageRecord.objects.filter(pk=record.pk).delete()

    # bulk_create en insertion pure avec ignore_conflicts n'écrase jamais une ligne existante.
    duplicate_attempt = UsageRecord(
        company=company,
        environment=APIKeyEnvironment.LIVE,
        verification_id=record.verification_id,
        api_key_id=record.api_key_id,
        idempotency_key=record.idempotency_key,
        operation_type=UsageOperationType.DOCUMENT_VERIFICATION,
        document_type=VerificationDocumentType.NATIONAL_ID,
        country="TG",
        verification_status=UsageVerificationStatus.COMPLETED,
        comparison_result=VerificationComparisonResult.MATCH,
        error_code="",
        is_simulated=False,
        units=99,
        billing_status=UsageBillingStatus.NOT_COUNTED,
        occurred_at=timezone.now(),
    )
    UsageRecord.objects.bulk_create([duplicate_attempt], ignore_conflicts=True)

    # Vérifie que l'enregistrement initial est resté strictement intact.
    fresh = UsageRecord.objects.get(pk=record.pk)
    assert fresh.units == 1
    assert fresh.billing_status == UsageBillingStatus.COUNTED


@pytest.mark.django_db
def test_usage_record_database_unique_and_check_constraints() -> None:
    """PostgreSQL applique les contraintes UNIQUE (idempotence) et CHECK métier."""
    company = _create_company("constraints")
    first = _create_usage_record(company)

    # Doublon d'idempotency_key rejeté par PostgreSQL.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_usage_record(company, idempotency_key=first.idempotency_key)

    # Doublon de verification_id rejeté par PostgreSQL.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_usage_record(
                company,
                verification_id=first.verification_id,
                idempotency_key=f"other-key-{uuid.uuid4()}",
            )

    # Contrainte CHECK : units >= 1.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_usage_record(company, units=0)

    # Contrainte CHECK : pays en majuscules.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_usage_record(company, country="tg")

    # Contrainte CHECK : billing_status valide uniquement.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_usage_record(company, billing_status="free")

    # Contrainte CHECK : completed ne peut pas porter d'error_code.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_usage_record(
                company,
                verification_status=UsageVerificationStatus.COMPLETED,
                error_code="PROCESSING_TIMEOUT",
            )

    # Contrainte CHECK : failed ne peut pas porter de comparison_result.
    with pytest.raises(IntegrityError):
        with transaction.atomic():
            _create_usage_record(
                company,
                verification_status=UsageVerificationStatus.FAILED,
                comparison_result=VerificationComparisonResult.MATCH,
                error_code="PROCESSING_TIMEOUT",
                billing_status=UsageBillingStatus.PENDING_RULE,
            )


@pytest.mark.django_db(transaction=True)
def test_usage_record_triggers_block_raw_sql_update_delete_and_truncate_by_default() -> None:
    """Les triggers PostgreSQL bloquent UPDATE, DELETE et TRUNCATE sans GUC de test."""
    company = _create_company("triggers")
    record = _create_usage_record(company)

    with pytest.raises(DatabaseError, match="UPDATE and DELETE are forbidden"):
        with transaction.atomic():
            with connection.cursor() as cur:
                cur.execute(
                    "UPDATE usage_usagerecord SET units = 2 WHERE id = %s",
                    [record.id],
                )

    with pytest.raises(DatabaseError, match="UPDATE and DELETE are forbidden"):
        with transaction.atomic():
            with connection.cursor() as cur:
                cur.execute("DELETE FROM usage_usagerecord WHERE id = %s", [record.id])

    # Hors GUC de test (comportement par défaut en prod/migrator), TRUNCATE est bloqué par trigger.
    with pytest.raises(DatabaseError, match="TRUNCATE is forbidden"):
        with transaction.atomic():
            with connection.cursor() as cur:
                cur.execute("SET LOCAL sikaid.allow_audit_truncate = 'off'")
                cur.execute("TRUNCATE TABLE usage_usagerecord")


@pytest.mark.django_db(transaction=True)
def test_sikaid_app_privileges_and_guc_cannot_bypass_usage_immutability() -> None:
    """sikaid_app n'a que SELECT/INSERT ; TRUNCATE reste impossible même avec la GUC de test."""
    company = _create_company("app-priv")
    seed_record = _create_usage_record(company)

    with _open_sikaid_app_connection() as app_conn:
        with app_conn.cursor() as cur:
            cur.execute("SELECT current_user")
            assert cur.fetchone()[0] == "sikaid_app"

            # SELECT autorisé.
            cur.execute("SELECT id FROM usage_usagerecord WHERE id = %s", [seed_record.id])
            assert cur.fetchone()[0] == seed_record.id

            # INSERT autorisé.
            inserted_id = uuid.uuid4()
            verif_id = uuid.uuid4()
            cur.execute(
                """
                INSERT INTO usage_usagerecord (
                    id, company_id, environment, verification_id, api_key_id,
                    idempotency_key, operation_type, document_type, country,
                    verification_status, comparison_result, error_code,
                    is_simulated, units, billing_status, occurred_at, created_at
                )
                VALUES (
                    %s, %s, 'live', %s, %s,
                    %s, 'document_extraction', 'national_id', 'TG',
                    'completed', '', '',
                    false, 1, 'counted', NOW(), NOW()
                )
                """,
                [
                    inserted_id,
                    company.id,
                    verif_id,
                    uuid.uuid4(),
                    f"verification:{verif_id}:terminal",
                ],
            )
            cur.execute("SELECT id FROM usage_usagerecord WHERE id = %s", [inserted_id])
            assert cur.fetchone()[0] == inserted_id

            # UPDATE, DELETE et TRUNCATE rejetés par privilèges PostgreSQL.
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute(
                    "UPDATE usage_usagerecord SET units = 9 WHERE id = %s",
                    [seed_record.id],
                )

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM usage_usagerecord WHERE id = %s", [seed_record.id])

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE usage_usagerecord")

            # Preuve clé : même si sikaid_app tente d'activer la GUC en session,
            # PostgreSQL bloque TRUNCATE et DELETE en amont par REVOKE.
            cur.execute("SET sikaid.allow_audit_truncate = 'on'")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE usage_usagerecord")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM usage_usagerecord WHERE id = %s", [seed_record.id])

    # Inspecte les triggers, les privilèges de table et la configuration des rôles PostgreSQL.
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT tgname
            FROM pg_trigger
            WHERE tgrelid = to_regclass('public.usage_usagerecord') AND NOT tgisinternal
            """
        )
        trigger_names = {row[0] for row in cursor.fetchall()}
        assert "trg_usage_records_prevent_mutation" in trigger_names
        assert "trg_usage_records_prevent_truncate" in trigger_names

        cursor.execute(
            """
            SELECT privilege_type
            FROM information_schema.role_table_grants
            WHERE table_schema = 'public'
              AND table_name = 'usage_usagerecord'
              AND grantee = 'sikaid_app'
            """
        )
        assert {row[0] for row in cursor.fetchall()} == {"SELECT", "INSERT"}

        cursor.execute(
            """
            SELECT privilege_type
            FROM information_schema.role_table_grants
            WHERE table_schema = 'public'
              AND table_name = 'usage_usagerecord'
              AND grantee = 'PUBLIC'
            """
        )
        assert {row[0] for row in cursor.fetchall()}.isdisjoint(
            {"UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
        )

        # Ni sikaid_app ni sikaid_migrator ne portent sikaid.allow_audit_truncate=on.
        cursor.execute(
            """
            SELECT r.rolname, s.setconfig
            FROM pg_roles r
            LEFT JOIN pg_db_role_setting s ON s.setrole = r.oid
            WHERE r.rolname IN ('sikaid_app', 'sikaid_migrator')
            """
        )
        for role_name, role_config in cursor.fetchall():
            config_entries = role_config or []
            assert not any("allow_audit_truncate=on" in entry for entry in config_entries), (
                f"Le rôle {role_name} ne doit jamais porter allow_audit_truncate=on."
            )


@pytest.mark.django_db
def test_usage_rbac_and_api_key_scope_exclude_viewer() -> None:
    """Owner/Admin/Analyst reçoivent usage.read, Viewer est exclu, et usage:read est actif."""
    company = _create_company("rbac")
    roles = create_tenant_system_roles(company)

    perms_by_role = {
        role_code: set(
            RolePermission.objects.filter(role=role).values_list("permission__code", flat=True)
        )
        for role_code, role in roles.items()
    }
    assert "usage.read" in perms_by_role["owner"]
    assert "usage.read" in perms_by_role["admin"]
    assert "usage.read" in perms_by_role["analyst"]
    assert "usage.read" not in perms_by_role["viewer"]

    assert APIKeyScope.objects.filter(code="usage:read", is_active=True).exists()
