"""Triggers PostgreSQL d'immutabilité et privilèges sikaid_app pour apps.billing."""

from django.db import migrations

FORWARD_SQL = [
    """
    CREATE OR REPLACE FUNCTION prevent_billing_invoice_delete()
    RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'DELETE is forbidden on billing_invoice';
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_billing_invoice_prevent_delete ON billing_invoice;
    CREATE TRIGGER trg_billing_invoice_prevent_delete
        BEFORE DELETE ON billing_invoice
        FOR EACH ROW
        EXECUTE FUNCTION prevent_billing_invoice_delete();
    """,
    """
    CREATE OR REPLACE FUNCTION enforce_billing_invoice_immutability()
    RETURNS trigger AS $$
    BEGIN
        IF OLD.status = 'draft' THEN
            RETURN NEW;
        END IF;

        IF OLD.status IN ('paid', 'voided') THEN
            RAISE EXCEPTION 'UPDATE is forbidden on %% billing_invoice', OLD.status;
        END IF;

        IF NEW.status NOT IN ('issued', 'partially_paid', 'paid', 'voided')
           OR (OLD.status = 'partially_paid' AND NEW.status = 'issued') THEN
            RAISE EXCEPTION 'Invalid billing_invoice status transition: %% -> %%',
                OLD.status, NEW.status;
        END IF;

        IF NEW.company_id IS DISTINCT FROM OLD.company_id
           OR NEW.invoice_number IS DISTINCT FROM OLD.invoice_number
           OR NEW.period_start IS DISTINCT FROM OLD.period_start
           OR NEW.period_end IS DISTINCT FROM OLD.period_end
           OR NEW.currency IS DISTINCT FROM OLD.currency
           OR NEW.tax_rate_percent IS DISTINCT FROM OLD.tax_rate_percent
           OR NEW.subtotal_amount IS DISTINCT FROM OLD.subtotal_amount
           OR NEW.tax_amount IS DISTINCT FROM OLD.tax_amount
           OR NEW.total_amount IS DISTINCT FROM OLD.total_amount
           OR NEW.plan_snapshot IS DISTINCT FROM OLD.plan_snapshot
           OR NEW.billable_units IS DISTINCT FROM OLD.billable_units
           OR NEW.issued_at IS DISTINCT FROM OLD.issued_at
           OR NEW.due_at IS DISTINCT FROM OLD.due_at
           OR NEW.created_by_user_id IS DISTINCT FROM OLD.created_by_user_id
           OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
            RAISE EXCEPTION 'Frozen fields cannot be modified on issued billing_invoice';
        END IF;

        RETURN NEW;
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_billing_invoice_enforce_immutability ON billing_invoice;
    CREATE TRIGGER trg_billing_invoice_enforce_immutability
        BEFORE UPDATE ON billing_invoice
        FOR EACH ROW
        EXECUTE FUNCTION enforce_billing_invoice_immutability();
    """,
    """
    CREATE OR REPLACE FUNCTION prevent_billing_append_only_mutation()
    RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'UPDATE and DELETE are forbidden on %%', TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_billing_invoiceline_prevent_mutation ON billing_invoiceline;
    CREATE TRIGGER trg_billing_invoiceline_prevent_mutation
        BEFORE UPDATE OR DELETE ON billing_invoiceline
        FOR EACH ROW
        EXECUTE FUNCTION prevent_billing_append_only_mutation();
    """,
    """
    DROP TRIGGER IF EXISTS trg_billing_paymentrecord_prevent_mutation ON billing_paymentrecord;
    CREATE TRIGGER trg_billing_paymentrecord_prevent_mutation
        BEFORE UPDATE OR DELETE ON billing_paymentrecord
        FOR EACH ROW
        EXECUTE FUNCTION prevent_billing_append_only_mutation();
    """,
    """
    CREATE OR REPLACE FUNCTION prevent_billing_truncate()
    RETURNS trigger AS $$
    BEGIN
        -- Même garde GUC que audit_logs_auditlog et usage_usagerecord (dev/CI uniquement).
        IF current_setting('sikaid.allow_audit_truncate', true) = 'on' THEN
            RETURN NULL;
        END IF;
        RAISE EXCEPTION 'TRUNCATE is forbidden on %%', TG_TABLE_NAME;
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_billing_invoice_prevent_truncate ON billing_invoice;
    CREATE TRIGGER trg_billing_invoice_prevent_truncate
        BEFORE TRUNCATE ON billing_invoice
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_billing_truncate();
    """,
    """
    DROP TRIGGER IF EXISTS trg_billing_invoiceline_prevent_truncate ON billing_invoiceline;
    CREATE TRIGGER trg_billing_invoiceline_prevent_truncate
        BEFORE TRUNCATE ON billing_invoiceline
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_billing_truncate();
    """,
    """
    DROP TRIGGER IF EXISTS trg_billing_paymentrecord_prevent_truncate ON billing_paymentrecord;
    CREATE TRIGGER trg_billing_paymentrecord_prevent_truncate
        BEFORE TRUNCATE ON billing_paymentrecord
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_billing_truncate();
    """,
    """
    DO $$
    BEGIN
        REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER ON TABLE billing_invoice FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_invoiceline FROM PUBLIC;
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE billing_paymentrecord FROM PUBLIC;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sikaid_app') THEN
            REVOKE DELETE, TRUNCATE, REFERENCES, TRIGGER
                ON TABLE billing_invoice FROM sikaid_app;
            GRANT SELECT, INSERT, UPDATE ON TABLE billing_invoice TO sikaid_app;

            REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
                ON TABLE billing_invoiceline FROM sikaid_app;
            GRANT SELECT, INSERT ON TABLE billing_invoiceline TO sikaid_app;

            REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
                ON TABLE billing_paymentrecord FROM sikaid_app;
            GRANT SELECT, INSERT ON TABLE billing_paymentrecord TO sikaid_app;
        END IF;
    END;
    $$;
    """,
]

REVERSE_SQL = [
    "DROP TRIGGER IF EXISTS trg_billing_paymentrecord_prevent_truncate ON billing_paymentrecord;",
    "DROP TRIGGER IF EXISTS trg_billing_invoiceline_prevent_truncate ON billing_invoiceline;",
    "DROP TRIGGER IF EXISTS trg_billing_invoice_prevent_truncate ON billing_invoice;",
    "DROP FUNCTION IF EXISTS prevent_billing_truncate();",
    "DROP TRIGGER IF EXISTS trg_billing_paymentrecord_prevent_mutation ON billing_paymentrecord;",
    "DROP TRIGGER IF EXISTS trg_billing_invoiceline_prevent_mutation ON billing_invoiceline;",
    "DROP FUNCTION IF EXISTS prevent_billing_append_only_mutation();",
    "DROP TRIGGER IF EXISTS trg_billing_invoice_enforce_immutability ON billing_invoice;",
    "DROP FUNCTION IF EXISTS enforce_billing_invoice_immutability();",
    "DROP TRIGGER IF EXISTS trg_billing_invoice_prevent_delete ON billing_invoice;",
    "DROP FUNCTION IF EXISTS prevent_billing_invoice_delete();",
]


def apply_billing_immutability(apps, schema_editor):
    """Installe les triggers d'immutabilité billing et restreint les privilèges sikaid_app."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in FORWARD_SQL:
        schema_editor.execute(statement)


def reverse_billing_immutability(apps, schema_editor):
    """Supprime les triggers et fonctions PostgreSQL de facturation lors d'un rollback."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in REVERSE_SQL:
        schema_editor.execute(statement)


class Migration(migrations.Migration):
    """Ajoute les garde-fous PostgreSQL d'immutabilité sans extension SUPERUSER."""

    dependencies = [
        ("billing", "0001_initial"),
    ]

    operations = [
        migrations.RunPython(
            apply_billing_immutability,
            reverse_code=reverse_billing_immutability,
        ),
    ]
