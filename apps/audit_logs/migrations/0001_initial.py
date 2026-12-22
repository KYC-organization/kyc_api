# Généré par Django 5.2.20 le 2026-12-20 08:44

import uuid

from django.db import migrations, models
import django.utils.timezone


FORWARD_SQL = [
    """
    CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
    RETURNS trigger AS $$
    BEGIN
        RAISE EXCEPTION 'UPDATE and DELETE are forbidden on audit_logs tables';
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_audit_logs_prevent_mutation ON audit_logs_auditlog;
    CREATE TRIGGER trg_audit_logs_prevent_mutation
        BEFORE UPDATE OR DELETE ON audit_logs_auditlog
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_log_mutation();
    """,
    """
    CREATE OR REPLACE FUNCTION prevent_audit_log_truncate()
    RETURNS trigger AS $$
    BEGIN
        IF current_setting('sikaid.allow_audit_truncate', true) = 'on' THEN
            RETURN NULL;
        END IF;
        RAISE EXCEPTION 'TRUNCATE is forbidden on audit_logs tables';
    END;
    $$ LANGUAGE plpgsql;
    """,
    """
    DROP TRIGGER IF EXISTS trg_audit_logs_prevent_truncate ON audit_logs_auditlog;
    CREATE TRIGGER trg_audit_logs_prevent_truncate
        BEFORE TRUNCATE ON audit_logs_auditlog
        FOR EACH STATEMENT
        EXECUTE FUNCTION prevent_audit_log_truncate();
    """,
    """
    DO $$
    BEGIN
        REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
            ON TABLE audit_logs_auditlog FROM PUBLIC;

        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'sikaid_app') THEN
            REVOKE UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
                ON TABLE audit_logs_auditlog FROM sikaid_app;
            GRANT SELECT, INSERT ON TABLE audit_logs_auditlog TO sikaid_app;

            IF to_regclass('public.django_migrations') IS NOT NULL THEN
                REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
                    ON TABLE django_migrations FROM PUBLIC;
                REVOKE INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER
                    ON TABLE django_migrations FROM sikaid_app;
                GRANT SELECT ON TABLE django_migrations TO sikaid_app;
            END IF;
        END IF;
    END;
    $$;
    """,
]

REVERSE_SQL = [
    "DROP TRIGGER IF EXISTS trg_audit_logs_prevent_truncate ON audit_logs_auditlog;",
    "DROP TRIGGER IF EXISTS trg_audit_logs_prevent_mutation ON audit_logs_auditlog;",
    "DROP FUNCTION IF EXISTS prevent_audit_log_truncate();",
    "DROP FUNCTION IF EXISTS prevent_audit_log_mutation();",
]


def apply_audit_log_immutability(apps, schema_editor):
    """Installe les triggers PostgreSQL d'ajout seul et révoque les privilèges non sûrs."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in FORWARD_SQL:
        schema_editor.execute(statement)


def reverse_audit_log_immutability(apps, schema_editor):
    """Supprime les triggers et fonctions PostgreSQL d'ajout seul lors d'un rollback."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in REVERSE_SQL:
        schema_editor.execute(statement)


class Migration(migrations.Migration):

    initial = True

    dependencies = [
    ]

    operations = [
        migrations.CreateModel(
            name='AuditLog',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('company_id', models.UUIDField(blank=True, null=True)),
                ('actor_type', models.CharField(choices=[('user', 'User'), ('api_key', 'API Key'), ('system', 'System')], max_length=16)),
                ('actor_user_id', models.UUIDField(blank=True, null=True)),
                ('actor_api_key_id', models.UUIDField(blank=True, null=True)),
                ('action', models.CharField(choices=[('auth.register', 'Auth register'), ('auth.email_verified', 'Auth email verified'), ('auth.login', 'Auth login'), ('auth.logout', 'Auth logout'), ('auth.preauth_logout', 'Auth pre-auth logout'), ('auth.password_changed', 'Auth password changed'), ('auth.password_reset_requested', 'Auth password reset requested'), ('auth.password_reset_completed', 'Auth password reset completed'), ('mfa.enroll_started', 'MFA enrollment started'), ('mfa.enrolled', 'MFA enrolled'), ('mfa.verified', 'MFA verified'), ('mfa.recovery_used', 'MFA recovery code used'), ('mfa.locked', 'MFA locked'), ('mfa.disabled', 'MFA disabled'), ('company.onboarding_submitted', 'Company onboarding submitted'), ('company.onboarding_approved', 'Company onboarding approved'), ('company.onboarding_rejected', 'Company onboarding rejected'), ('company.production_submitted', 'Company production upgrade submitted'), ('company.production_approved', 'Company production upgrade approved'), ('company.production_rejected', 'Company production upgrade rejected'), ('company.suspended', 'Company suspended'), ('company.reactivated', 'Company reactivated'), ('company.closed', 'Company closed'), ('company.ownership_transferred', 'Company ownership transferred'), ('membership.invited', 'Membership invited'), ('membership.invitation_revoked', 'Membership invitation revoked'), ('membership.joined', 'Membership joined'), ('membership.role_changed', 'Membership role changed'), ('membership.suspended', 'Membership suspended'), ('membership.reactivated', 'Membership reactivated'), ('membership.removed', 'Membership removed'), ('role.created', 'Role created'), ('role.updated', 'Role updated'), ('role.deleted', 'Role deleted'), ('internal.super_admin_bootstrapped', 'Internal super admin bootstrapped'), ('internal.recovery_reset_mfa', 'Internal recovery MFA reset'), ('internal.recovery_replace_admin', 'Internal recovery admin replaced'), ('internal.role_assigned', 'Internal role assigned'), ('internal.role_changed', 'Internal role changed'), ('internal.role_suspended', 'Internal role suspended'), ('internal.role_reactivated', 'Internal role reactivated'), ('internal.role_revoked', 'Internal role revoked'), ('api_key.created', 'API key created'), ('api_key.rotated', 'API key rotated'), ('api_key.revoked', 'API key revoked'), ('api_key.expired', 'API key expired'), ('api_key.auth_failed', 'API key auth failed')], max_length=64)),
                ('target_type', models.CharField(blank=True, default='', max_length=64)),
                ('target_id', models.UUIDField(blank=True, null=True)),
                ('outcome', models.CharField(choices=[('success', 'Success'), ('failure', 'Failure'), ('denied', 'Denied')], max_length=16)),
                ('metadata', models.JSONField(blank=True, default=dict)),
                ('ip_address', models.GenericIPAddressField(blank=True, null=True)),
                ('user_agent', models.CharField(blank=True, default='', max_length=512)),
                ('request_id', models.CharField(blank=True, default='', max_length=128)),
                ('created_at', models.DateTimeField(default=django.utils.timezone.now, editable=False)),
            ],
            options={
                'ordering': ('-created_at',),
                'indexes': [models.Index(fields=['company_id', 'created_at'], name='idx_audit_company_created'), models.Index(fields=['actor_user_id', 'created_at'], name='idx_audit_user_created'), models.Index(fields=['actor_api_key_id', 'created_at'], name='idx_audit_apikey_created'), models.Index(fields=['action', 'created_at'], name='idx_audit_action_created'), models.Index(fields=['created_at'], name='idx_audit_created_at')],
                'constraints': [models.CheckConstraint(condition=models.Q(models.Q(('actor_api_key_id__isnull', True), ('actor_type', 'user'), ('actor_user_id__isnull', False)), models.Q(('actor_api_key_id__isnull', False), ('actor_type', 'api_key'), ('actor_user_id__isnull', True), ('company_id__isnull', False)), models.Q(('actor_api_key_id__isnull', True), ('actor_type', 'system'), ('actor_user_id__isnull', True)), _connector='OR'), name='ck_audit_log_actor_consistency')],
            },
        ),
        migrations.RunPython(
            apply_audit_log_immutability,
            reverse_code=reverse_audit_log_immutability,
        ),
    ]

