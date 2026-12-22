"""Tests unitaires, triggers d'immutabilité et privilèges PostgreSQL pour apps.audit_logs."""

import json
import uuid
from urllib.parse import urlparse

import psycopg
import pytest
from django.conf import settings
from django.db import DatabaseError, IntegrityError, connection, transaction

from apps.audit_logs.models import (
    AuditAction,
    AuditActorType,
    AuditLog,
    AuditOutcome,
)
from apps.audit_logs.services import REDACTED_VALUE, record_audit_event, sanitize_audit_metadata
from apps.users.models import User


def _open_sikaid_app_connection() -> psycopg.Connection:
    """Ouvre une connexion psycopg dédiée en tant que sikaid_app sur la base de test active."""
    raw_url = getattr(settings, "TEST_APP_DATABASE_URL", "")
    if not raw_url:
        pytest.fail(
            "TEST_APP_DATABASE_URL must be set to verify real sikaid_app PostgreSQL privileges."
        )

    parsed = urlparse(raw_url)
    active_db_name = connection.settings_dict["NAME"]
    return psycopg.connect(
        host=parsed.hostname,
        port=parsed.port or 5432,
        dbname=active_db_name,
        user=parsed.username,
        password=parsed.password,
        autocommit=True,
    )


@pytest.mark.django_db
def test_audit_log_has_no_foreign_keys_and_enforces_strict_choices() -> None:
    """AuditLog stocke des UUID bruts sans clé étrangère et valide strictement les TextChoices."""
    relation_fields = [field for field in AuditLog._meta.fields if field.is_relation]
    assert relation_fields == []

    user = User.objects.create_user(email="audit-user@example.com", password="Password!123")
    unsaved_user = User(email="unsaved@example.com")

    with pytest.raises(ValueError, match="persisted"):
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.USER,
            outcome=AuditOutcome.SUCCESS,
            actor_user=unsaved_user,
        )

    with pytest.raises(ValueError, match="AuditAction"):
        record_audit_event(
            action="nonexistent.action",
            actor_type=AuditActorType.SYSTEM,
            outcome=AuditOutcome.SUCCESS,
        )

    with pytest.raises(ValueError, match="AuditActorType"):
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type="robot",
            outcome=AuditOutcome.SUCCESS,
        )

    with pytest.raises(ValueError, match="AuditOutcome"):
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.SYSTEM,
            outcome="maybe",
        )

    entry = record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.USER,
        outcome=AuditOutcome.SUCCESS,
        actor_user=user,
        target_type="user",
        target=user,
        ip_address="127.0.0.1",
        user_agent="pytest-agent",
        request_id="req-123",
    )
    assert entry.actor_user_id == user.id
    assert entry.target_id == user.id


def test_sanitize_audit_metadata_recursively_redacts_sensitive_keys() -> None:
    """Les clés sensibles à tout niveau d'imbrication sont masquées, le reste est conservé."""
    target_uuid = uuid.uuid4()
    raw_metadata = {
        "password": "SuperSecretPassword!",
        "reset_token": "tok_live_secret_123",
        "totp_secret": "JBSWY3DPEHPK3PXP",
        "api_key": "sk_live_very_secret",
        "recovery_code": "ABCD-1234",
        "email": "raw@example.com",
        "email_sha256": "a" * 64,
        "incident_ref": "INC-2026-001",
        "entity_id": target_uuid,
        "nested": {
            "authorization": "Bearer secret",
            "inner_list": [
                {"otp_code": "654321", "note": "kept"},
                {"private_key": "pem-data"},
            ],
        },
    }

    sanitized = sanitize_audit_metadata(raw_metadata)
    serialized = json.dumps(sanitized)

    for forbidden in (
        "SuperSecretPassword!",
        "tok_live_secret_123",
        "JBSWY3DPEHPK3PXP",
        "sk_live_very_secret",
        "ABCD-1234",
        "raw@example.com",
        "Bearer secret",
        "654321",
        "pem-data",
    ):
        assert forbidden not in serialized

    assert sanitized["password"] == REDACTED_VALUE
    assert sanitized["reset_token"] == REDACTED_VALUE
    assert sanitized["totp_secret"] == REDACTED_VALUE
    assert sanitized["api_key"] == REDACTED_VALUE
    assert sanitized["recovery_code"] == REDACTED_VALUE
    assert sanitized["email"] == REDACTED_VALUE
    assert sanitized["email_sha256"] == "a" * 64
    assert sanitized["incident_ref"] == "INC-2026-001"
    assert sanitized["entity_id"] == str(target_uuid)
    assert sanitized["nested"]["authorization"] == REDACTED_VALUE
    assert sanitized["nested"]["inner_list"][0] == {"otp_code": REDACTED_VALUE, "note": "kept"}
    assert sanitized["nested"]["inner_list"][1] == {"private_key": REDACTED_VALUE}


@pytest.mark.django_db
def test_audit_log_actor_consistency_check_constraint() -> None:
    """PostgreSQL ck_audit_log_actor_consistency impose les invariants exacts des UUID acteur."""
    assert connection.vendor == "postgresql"
    company_uuid = uuid.uuid4()
    user_uuid = uuid.uuid4()
    key_uuid = uuid.uuid4()

    # Entrées valides pour les trois types d'acteurs.
    record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.USER,
        outcome=AuditOutcome.SUCCESS,
        actor_user=user_uuid,
    )
    record_audit_event(
        action=AuditAction.API_KEY_CREATED,
        actor_type=AuditActorType.API_KEY,
        outcome=AuditOutcome.SUCCESS,
        actor_api_key=key_uuid,
        company=company_uuid,
    )
    record_audit_event(
        action=AuditAction.API_KEY_EXPIRED,
        actor_type=AuditActorType.SYSTEM,
        outcome=AuditOutcome.SUCCESS,
    )

    # Acteur user invalide : actor_user_id manquant ou combiné avec actor_api_key_id.
    with pytest.raises(IntegrityError), transaction.atomic():
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.USER,
            outcome=AuditOutcome.FAILURE,
        )
    with pytest.raises(IntegrityError), transaction.atomic():
        record_audit_event(
            action=AuditAction.AUTH_LOGIN,
            actor_type=AuditActorType.USER,
            outcome=AuditOutcome.FAILURE,
            actor_user=user_uuid,
            actor_api_key=key_uuid,
        )

    # Acteur api_key invalide : company_id ou actor_api_key_id manquant.
    with pytest.raises(IntegrityError), transaction.atomic():
        record_audit_event(
            action=AuditAction.API_KEY_AUTH_FAILED,
            actor_type=AuditActorType.API_KEY,
            outcome=AuditOutcome.DENIED,
            actor_api_key=key_uuid,
        )
    with pytest.raises(IntegrityError), transaction.atomic():
        record_audit_event(
            action=AuditAction.API_KEY_AUTH_FAILED,
            actor_type=AuditActorType.API_KEY,
            outcome=AuditOutcome.DENIED,
            company=company_uuid,
        )

    # Acteur system invalide : contient un UUID utilisateur.
    with pytest.raises(IntegrityError), transaction.atomic():
        record_audit_event(
            action=AuditAction.API_KEY_EXPIRED,
            actor_type=AuditActorType.SYSTEM,
            outcome=AuditOutcome.SUCCESS,
            actor_user=user_uuid,
        )


@pytest.mark.django_db
def test_audit_log_triggers_block_update_delete_and_unguarded_truncate() -> None:
    """UPDATE et DELETE sont toujours bloqués ; TRUNCATE est bloqué sans garde de session."""
    assert connection.vendor == "postgresql"
    entry = record_audit_event(
        action=AuditAction.AUTH_LOGIN,
        actor_type=AuditActorType.SYSTEM,
        outcome=AuditOutcome.SUCCESS,
        metadata={"password": "must-be-scrubbed", "reason": "trigger-test"},
    )
    assert entry.metadata == {"password": REDACTED_VALUE, "reason": "trigger-test"}

    with pytest.raises(DatabaseError, match="UPDATE and DELETE are forbidden"):
        with transaction.atomic():
            AuditLog.objects.filter(pk=entry.pk).update(outcome=AuditOutcome.DENIED)

    with pytest.raises(DatabaseError, match="UPDATE and DELETE are forbidden"):
        with transaction.atomic():
            AuditLog.objects.filter(pk=entry.pk).delete()

    with connection.cursor() as cursor:
        cursor.execute("SELECT current_setting('sikaid.allow_audit_truncate', true)")
        original_setting = cursor.fetchone()[0]
        try:
            cursor.execute("SET sikaid.allow_audit_truncate = 'off'")
            with pytest.raises(DatabaseError, match="TRUNCATE is forbidden"):
                with transaction.atomic():
                    cursor.execute("TRUNCATE TABLE audit_logs_auditlog")
        finally:
            if original_setting == "on":
                cursor.execute("SET sikaid.allow_audit_truncate = 'on'")
            else:
                cursor.execute("RESET sikaid.allow_audit_truncate")


@pytest.mark.django_db(transaction=True)
def test_transaction_flush_succeeds_under_sikaid_test_role() -> None:
    """Le flush TRUNCATE de TransactionTestCase/transaction=True réussit sous sikaid_test."""
    assert connection.vendor == "postgresql"
    with connection.cursor() as cursor:
        cursor.execute("SELECT current_user, current_setting('sikaid.allow_audit_truncate', true)")
        current_user, allow_truncate = cursor.fetchone()

    assert current_user == "sikaid_test"
    assert allow_truncate == "on"

    entry = record_audit_event(
        action=AuditAction.INTERNAL_SUPER_ADMIN_BOOTSTRAPPED,
        actor_type=AuditActorType.SYSTEM,
        outcome=AuditOutcome.SUCCESS,
    )
    assert AuditLog.objects.filter(pk=entry.pk).exists()
    # Le teardown exécute le flush Django (TRUNCATE ... CASCADE), validant ALTER ROLE sikaid_test.


@pytest.mark.django_db(transaction=True)
def test_sikaid_app_role_privileges_and_catalog_audit_via_dedicated_psycopg_connection() -> None:
    """Vérifie les droits minimaux de sikaid_app via une seconde connexion psycopg dédiée."""
    assert connection.vendor == "postgresql"

    seed_entry = record_audit_event(
        action=AuditAction.AUTH_REGISTER,
        actor_type=AuditActorType.SYSTEM,
        outcome=AuditOutcome.SUCCESS,
        metadata={"note": "visible-to-sikaid-app"},
    )

    with _open_sikaid_app_connection() as app_conn:
        with app_conn.cursor() as cur:
            cur.execute("SELECT current_user")
            assert cur.fetchone()[0] == "sikaid_app"

            # SELECT sur audit_logs_auditlog est autorisé.
            cur.execute("SELECT id FROM audit_logs_auditlog WHERE id = %s", [seed_entry.id])
            assert cur.fetchone()[0] == seed_entry.id

            # INSERT sur audit_logs_auditlog est autorisé.
            inserted_id = uuid.uuid4()
            cur.execute(
                """
                INSERT INTO audit_logs_auditlog (
                    id, company_id, actor_type, actor_user_id, actor_api_key_id,
                    action, target_type, target_id, outcome, metadata,
                    ip_address, user_agent, request_id, created_at
                )
                VALUES (
                    %s, NULL, 'system', NULL, NULL,
                    'auth.login', '', NULL, 'success', '{}'::jsonb,
                    NULL, '', '', NOW()
                )
                """,
                [inserted_id],
            )
            cur.execute("SELECT id FROM audit_logs_auditlog WHERE id = %s", [inserted_id])
            assert cur.fetchone()[0] == inserted_id

            # UPDATE, DELETE et TRUNCATE sont rejetés par les privilèges PostgreSQL.
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute(
                    "UPDATE audit_logs_auditlog SET outcome = 'denied' WHERE id = %s",
                    [seed_entry.id],
                )

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM audit_logs_auditlog WHERE id = %s", [seed_entry.id])

            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE audit_logs_auditlog")

            # Même si sikaid_app active la GUC en session, REVOKE TRUNCATE bloque en premier.
            cur.execute("SET sikaid.allow_audit_truncate = 'on'")
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("TRUNCATE TABLE audit_logs_auditlog")

            # django_migrations est en lecture seule (SELECT) pour sikaid_app.
            cur.execute("SELECT COUNT(*) FROM django_migrations")
            assert cur.fetchone()[0] > 0
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("DELETE FROM django_migrations WHERE id = -1")

            # Le schéma public est uniquement USAGE (CREATE TABLE rejeté).
            with pytest.raises(psycopg.errors.InsufficientPrivilege):
                cur.execute("CREATE TABLE public.forbidden_app_table (id int)")

    # Inspecte pg_trigger et role_table_grants pour toutes les tables audit_logs_*.
    with connection.cursor() as cursor:
        cursor.execute(
            """
            SELECT table_name
            FROM information_schema.tables
            WHERE table_schema = 'public' AND table_name LIKE 'audit_logs_%'
            """
        )
        audit_tables = [row[0] for row in cursor.fetchall()]
        assert "audit_logs_auditlog" in audit_tables

        for table_name in audit_tables:
            cursor.execute(
                """
                SELECT tgname
                FROM pg_trigger
                WHERE tgrelid = to_regclass(%s) AND NOT tgisinternal
                """,
                [f"public.{table_name}"],
            )
            trigger_names = {row[0] for row in cursor.fetchall()}
            assert "trg_audit_logs_prevent_mutation" in trigger_names
            assert "trg_audit_logs_prevent_truncate" in trigger_names

            cursor.execute(
                """
                SELECT privilege_type
                FROM information_schema.role_table_grants
                WHERE table_schema = 'public'
                  AND table_name = %s
                  AND grantee = 'sikaid_app'
                """,
                [table_name],
            )
            app_privileges = {row[0] for row in cursor.fetchall()}
            assert app_privileges == {"SELECT", "INSERT"}

            cursor.execute(
                """
                SELECT privilege_type
                FROM information_schema.role_table_grants
                WHERE table_schema = 'public'
                  AND table_name = %s
                  AND grantee = 'PUBLIC'
                """,
                [table_name],
            )
            public_privileges = {row[0] for row in cursor.fetchall()}
            assert public_privileges.isdisjoint(
                {"UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"}
            )
