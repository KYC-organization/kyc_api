"""Triggers PostgreSQL d'immutabilité et privilèges sikaid_app pour InternalSupportNote."""

from django.db import migrations

FORWARD_SQL = [
    """
    CREATE OR REPLACE FUNCTION prevent_internal_support_note_mutation()
    RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'UPDATE and DELETE are forbidden on %%', TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_int_note_prevent_mutation ON internal_admin_internalsupportnote;
    CREATE TRIGGER trg_int_note_prevent_mutation
        BEFORE UPDATE OR DELETE ON internal_admin_internalsupportnote
        FOR EACH ROW
        EXECUTE FUNCTION prevent_internal_support_note_mutation();
    """,
    """
    CREATE OR REPLACE FUNCTION prevent_internal_support_note_truncate()
    RETURNS trigger AS $$
    BEGIN
        -- Même garde GUC que audit_logs_auditlog, usage_usagerecord et billing (dev/CI).
        IF current_setting('sikaid.allow_audit_truncate', true) = 'on' THEN
            RETURN NULL;
        END IF;
        RAISE EXCEPTION 'TRUNCATE is forbidden on %%', TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_int_note_prevent_truncate ON internal_admin_internalsupportnote;
    CREATE TRIGGER trg_int_note_prevent_truncate
        BEFORE TRUNCATE ON internal_admin_internalsupportnote
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_internal_support_note_truncate();
    """,
    """
    DO $$
    BEGIN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE internal_admin_internalsupportnote FROM PUBLIC;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sikaid_app') THEN
            REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
                ON TABLE internal_admin_internalsupportnote FROM sikaid_app;
            GRANT SELECT, INSERT ON TABLE internal_admin_internalsupportnote TO sikaid_app;
        END IF;
    END;
    $$;
    """,
]

REVERSE_SQL = [
    "DROP TRIGGER IF EXISTS trg_int_note_prevent_truncate ON internal_admin_internalsupportnote;",
    "DROP FUNCTION IF EXISTS prevent_internal_support_note_truncate();",
    "DROP TRIGGER IF EXISTS trg_int_note_prevent_mutation ON internal_admin_internalsupportnote;",
    "DROP FUNCTION IF EXISTS prevent_internal_support_note_mutation();",
]


def apply_support_note_immutability(apps, schema_editor):
    """Installe les triggers append-only sur internal_admin_internalsupportnote."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in FORWARD_SQL:
        schema_editor.execute(statement)


def reverse_support_note_immutability(apps, schema_editor):
    """Supprime les triggers et fonctions PostgreSQL lors d'un rollback."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in REVERSE_SQL:
        schema_editor.execute(statement)


class Migration(migrations.Migration):
    """Ajoute les garde-fous PostgreSQL append-only sans extension SUPERUSER."""

    dependencies = [
        ("internal_admin", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(
            apply_support_note_immutability,
            reverse_code=reverse_support_note_immutability,
        ),
    ]
