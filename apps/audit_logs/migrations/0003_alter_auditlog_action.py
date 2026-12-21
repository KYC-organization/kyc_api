# Généré par Django 5.2.20 — ajoute les actions d'audit de traitement asynchrone (Phase 4).

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('audit_logs', '0002_alter_auditlog_action'),
    ]

    operations = [
        migrations.AlterField(
            model_name='auditlog',
            name='action',
            field=models.CharField(choices=[('auth.register', 'Auth register'), ('auth.email_verified', 'Auth email verified'), ('auth.login', 'Auth login'), ('auth.logout', 'Auth logout'), ('auth.preauth_logout', 'Auth pre-auth logout'), ('auth.password_changed', 'Auth password changed'), ('auth.password_reset_requested', 'Auth password reset requested'), ('auth.password_reset_completed', 'Auth password reset completed'), ('mfa.enroll_started', 'MFA enrollment started'), ('mfa.enrolled', 'MFA enrolled'), ('mfa.verified', 'MFA verified'), ('mfa.recovery_used', 'MFA recovery code used'), ('mfa.locked', 'MFA locked'), ('mfa.disabled', 'MFA disabled'), ('company.onboarding_submitted', 'Company onboarding submitted'), ('company.onboarding_approved', 'Company onboarding approved'), ('company.onboarding_rejected', 'Company onboarding rejected'), ('company.production_submitted', 'Company production upgrade submitted'), ('company.production_approved', 'Company production upgrade approved'), ('company.production_rejected', 'Company production upgrade rejected'), ('company.suspended', 'Company suspended'), ('company.reactivated', 'Company reactivated'), ('company.closed', 'Company closed'), ('company.ownership_transferred', 'Company ownership transferred'), ('membership.invited', 'Membership invited'), ('membership.invitation_revoked', 'Membership invitation revoked'), ('membership.joined', 'Membership joined'), ('membership.role_changed', 'Membership role changed'), ('membership.suspended', 'Membership suspended'), ('membership.reactivated', 'Membership reactivated'), ('membership.removed', 'Membership removed'), ('role.created', 'Role created'), ('role.updated', 'Role updated'), ('role.deleted', 'Role deleted'), ('internal.super_admin_bootstrapped', 'Internal super admin bootstrapped'), ('internal.recovery_reset_mfa', 'Internal recovery MFA reset'), ('internal.recovery_replace_admin', 'Internal recovery admin replaced'), ('internal.role_assigned', 'Internal role assigned'), ('internal.role_changed', 'Internal role changed'), ('internal.role_suspended', 'Internal role suspended'), ('internal.role_reactivated', 'Internal role reactivated'), ('internal.role_revoked', 'Internal role revoked'), ('api_key.created', 'API key created'), ('api_key.rotated', 'API key rotated'), ('api_key.revoked', 'API key revoked'), ('api_key.expired', 'API key expired'), ('api_key.auth_failed', 'API key auth failed'), ('verification.created', 'Verification created'), ('verification.document_stored', 'Verification document stored'), ('verification.rejected', 'Verification rejected'), ('verification.processing_started', 'Verification processing started'), ('verification.completed', 'Verification completed'), ('verification.failed', 'Verification failed'), ('verification.recovered', 'Verification recovered'), ('verification.documents_purged', 'Verification documents purged')], max_length=64),
        ),
    ]
