# Généré par Django 5.2.20 et complété avec les triggers PostgreSQL d'immutabilité.

import uuid

import django.db.models.deletion
import django.db.models.functions.text
import django.utils.timezone
from django.db import migrations, models

FORWARD_SQL = [
    """
    CREATE OR REPLACE FUNCTION prevent_usage_record_mutation()
    RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'UPDATE and DELETE are forbidden on usage_usagerecord';
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_usage_records_prevent_mutation ON usage_usagerecord;
    CREATE TRIGGER trg_usage_records_prevent_mutation
        BEFORE UPDATE OR DELETE ON usage_usagerecord
        FOR EACH ROW
        EXECUTE FUNCTION prevent_usage_record_mutation();
    """,
    """
    CREATE OR REPLACE FUNCTION prevent_usage_record_truncate()
    RETURNS trigger AS $$
    BEGIN
        -- Réservé au rôle sikaid_test (provisionné uniquement en dev/CI, jamais en prod).
        IF current_setting('sikaid.allow_audit_truncate', true) = 'on' THEN
            RETURN NULL;
        END IF;
        RAISE EXCEPTION 'TRUNCATE is forbidden on usage_usagerecord';
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_usage_records_prevent_truncate ON usage_usagerecord;
    CREATE TRIGGER trg_usage_records_prevent_truncate
        BEFORE TRUNCATE ON usage_usagerecord
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_usage_record_truncate();
    """,
    """
    DO $$
    BEGIN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE usage_usagerecord FROM PUBLIC;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sikaid_app') THEN
            REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
                ON TABLE usage_usagerecord FROM sikaid_app;
            GRANT SELECT, INSERT ON TABLE usage_usagerecord TO sikaid_app;
        END IF;
    END;
    $$;
    """,
]

REVERSE_SQL = [
    "DROP TRIGGER IF EXISTS trg_usage_records_prevent_truncate ON usage_usagerecord;",
    "DROP TRIGGER IF EXISTS trg_usage_records_prevent_mutation ON usage_usagerecord;",
    "DROP FUNCTION IF EXISTS prevent_usage_record_truncate();",
    "DROP FUNCTION IF EXISTS prevent_usage_record_mutation();",
]


def apply_usage_record_immutability(apps, schema_editor):
    """Installe les triggers PostgreSQL d'ajout seul et verrouille les privilèges sikaid_app."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in FORWARD_SQL:
        schema_editor.execute(statement)


def reverse_usage_record_immutability(apps, schema_editor):
    """Supprime les triggers et fonctions PostgreSQL d'ajout seul lors d'un rollback."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in REVERSE_SQL:
        schema_editor.execute(statement)


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        ("companies", "0003_seed_webhook_permissions"),
    ]

    operations = [
        migrations.CreateModel(
            name="UsageRecord",
            fields=[
                (
                    "id",
                    models.UUIDField(
                        default=uuid.uuid4,
                        editable=False,
                        primary_key=True,
                        serialize=False,
                    ),
                ),
                (
                    "environment",
                    models.CharField(
                        choices=[("sandbox", "Sandbox"), ("live", "Live")],
                        max_length=16,
                    ),
                ),
                ("verification_id", models.UUIDField()),
                ("api_key_id", models.UUIDField()),
                ("idempotency_key", models.CharField(max_length=128)),
                (
                    "operation_type",
                    models.CharField(
                        choices=[
                            ("document_extraction", "Document extraction"),
                            ("document_verification", "Document verification"),
                        ],
                        max_length=32,
                    ),
                ),
                (
                    "document_type",
                    models.CharField(
                        choices=[("national_id", "National ID")],
                        default="national_id",
                        max_length=32,
                    ),
                ),
                ("country", models.CharField(default="TG", max_length=2)),
                (
                    "verification_status",
                    models.CharField(
                        choices=[("completed", "Completed"), ("failed", "Failed")],
                        max_length=16,
                    ),
                ),
                (
                    "comparison_result",
                    models.CharField(
                        blank=True,
                        choices=[
                            ("match", "Match"),
                            ("mismatch", "Mismatch"),
                            ("inconclusive", "Inconclusive"),
                        ],
                        default="",
                        max_length=16,
                    ),
                ),
                ("error_code", models.CharField(blank=True, default="", max_length=64)),
                ("is_simulated", models.BooleanField(default=False)),
                ("units", models.PositiveIntegerField(default=1)),
                (
                    "billing_status",
                    models.CharField(
                        choices=[
                            ("counted", "Counted"),
                            ("not_counted", "Not counted"),
                            ("pending_rule", "Pending rule"),
                        ],
                        max_length=16,
                    ),
                ),
                ("occurred_at", models.DateTimeField()),
                ("created_at", models.DateTimeField(default=django.utils.timezone.now, editable=False)),
                (
                    "company",
                    models.ForeignKey(
                        on_delete=django.db.models.deletion.PROTECT,
                        related_name="usage_records",
                        to="companies.company",
                    ),
                ),
            ],
            options={
                "ordering": ("-occurred_at", "-created_at"),
                "indexes": [
                    models.Index(
                        fields=["company", "environment", "occurred_at"],
                        name="idx_usage_tenant_occurred",
                    ),
                    models.Index(
                        fields=["company", "occurred_at"],
                        name="idx_usage_company_occurred",
                    ),
                    models.Index(
                        fields=["company", "environment", "billing_status", "occurred_at"],
                        name="idx_usage_tenant_billing",
                    ),
                    models.Index(
                        fields=["company", "environment", "verification_status", "occurred_at"],
                        name="idx_usage_tenant_status",
                    ),
                    models.Index(
                        fields=["company", "environment", "operation_type", "occurred_at"],
                        name="idx_usage_tenant_op",
                    ),
                    models.Index(
                        fields=["company", "environment", "api_key_id", "occurred_at"],
                        name="idx_usage_tenant_apikey",
                    ),
                ],
                "constraints": [
                    models.UniqueConstraint(
                        fields=("idempotency_key",),
                        name="uq_usage_record_idempotency_key",
                    ),
                    models.UniqueConstraint(
                        fields=("verification_id",),
                        name="uq_usage_record_verification_id",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("environment__in", ["sandbox", "live"])),
                        name="ck_usage_env_valid",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(
                            ("operation_type__in", ["document_extraction", "document_verification"])
                        ),
                        name="ck_usage_operation_valid",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("document_type__in", ["national_id"])),
                        name="ck_usage_doc_type_valid",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("verification_status__in", ["completed", "failed"])),
                        name="ck_usage_verif_status_valid",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(
                            ("billing_status__in", ["counted", "not_counted", "pending_rule"])
                        ),
                        name="ck_usage_billing_status_valid",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("units__gte", 1)),
                        name="ck_usage_units_positive",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(("idempotency_key", ""), _negated=True),
                        name="ck_usage_idempotency_non_empty",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(
                            ("country", django.db.models.functions.text.Upper("country")),
                            models.Q(("country", ""), _negated=True),
                        ),
                        name="ck_usage_country_upper",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(
                            ("comparison_result", ""),
                            ("comparison_result__in", ["match", "mismatch", "inconclusive"]),
                            _connector="OR",
                        ),
                        name="ck_usage_comp_result_valid",
                    ),
                    models.CheckConstraint(
                        condition=models.Q(
                            models.Q(("error_code", ""), ("verification_status", "completed")),
                            models.Q(("comparison_result", ""), ("verification_status", "failed")),
                            _connector="OR",
                        ),
                        name="ck_usage_terminal_consistency",
                    ),
                ],
            },
        ),
        migrations.RunPython(
            apply_usage_record_immutability,
            reverse_code=reverse_usage_record_immutability,
        ),
    ]
