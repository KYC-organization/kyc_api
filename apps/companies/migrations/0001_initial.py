# Généré par Django 5.2.20 le 2026-12-20 09:10

import django.db.models.deletion
import django.db.models.functions.text
import django.utils.timezone
import uuid
from django.conf import settings
from django.db import migrations, models


FORWARD_COMPOSITE_FK_SQL = [
    """
    ALTER TABLE companies_membership
        ADD CONSTRAINT fk_membership_role_company
        FOREIGN KEY (role_id, company_id)
        REFERENCES companies_role (id, company_id)
        ON DELETE NO ACTION
        ON UPDATE RESTRICT;
    """,
    """
    ALTER TABLE companies_invitation
        ADD CONSTRAINT fk_invitation_role_company
        FOREIGN KEY (role_id, company_id)
        REFERENCES companies_role (id, company_id)
        ON DELETE NO ACTION
        ON UPDATE RESTRICT;
    """,
    """
    ALTER TABLE companies_internalroleassignment
        ADD CONSTRAINT fk_internal_assignment_role_scope
        FOREIGN KEY (role_id, role_scope)
        REFERENCES companies_role (id, scope)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT;
    """,
    """
    ALTER TABLE companies_rolepermission
        ADD CONSTRAINT fk_role_permission_role_scope
        FOREIGN KEY (role_id, scope)
        REFERENCES companies_role (id, scope)
        ON DELETE CASCADE
        ON UPDATE RESTRICT;
    """,
    """
    ALTER TABLE companies_rolepermission
        ADD CONSTRAINT fk_role_permission_perm_scope
        FOREIGN KEY (permission_id, scope)
        REFERENCES companies_platformpermission (id, scope)
        ON DELETE RESTRICT
        ON UPDATE RESTRICT;
    """,
]

REVERSE_COMPOSITE_FK_SQL = [
    """
    ALTER TABLE companies_rolepermission
        DROP CONSTRAINT IF EXISTS fk_role_permission_perm_scope;
    """,
    """
    ALTER TABLE companies_rolepermission
        DROP CONSTRAINT IF EXISTS fk_role_permission_role_scope;
    """,
    """
    ALTER TABLE companies_internalroleassignment
        DROP CONSTRAINT IF EXISTS fk_internal_assignment_role_scope;
    """,
    """
    ALTER TABLE companies_invitation
        DROP CONSTRAINT IF EXISTS fk_invitation_role_company;
    """,
    """
    ALTER TABLE companies_membership
        DROP CONSTRAINT IF EXISTS fk_membership_role_company;
    """,
]


def add_composite_foreign_keys(apps, schema_editor):
    """Installe les 5 clés étrangères composites PostgreSQL après création des contraintes."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in FORWARD_COMPOSITE_FK_SQL:
        schema_editor.execute(statement)


def drop_composite_foreign_keys(apps, schema_editor):
    """Supprime les 5 clés étrangères composites PostgreSQL lors du rollback de migration."""
    if schema_editor.connection.vendor != "postgresql":
        return
    for statement in REVERSE_COMPOSITE_FK_SQL:
        schema_editor.execute(statement)


class Migration(migrations.Migration):

    initial = True

    dependencies = [
        migrations.swappable_dependency(settings.AUTH_USER_MODEL),
    ]

    operations = [
        migrations.CreateModel(
            name='Company',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('name', models.CharField(max_length=255)),
                ('slug', models.SlugField(max_length=120, unique=True)),
                ('country_code', models.CharField(default='TG', max_length=2)),
                ('status', models.CharField(choices=[('pending_validation', 'Pending validation'), ('sandbox', 'Sandbox'), ('active', 'Active'), ('suspended', 'Suspended'), ('closed', 'Closed')], default='pending_validation', max_length=32)),
                ('closed_at', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('closed_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='closed_companies', to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name='CompanyApplication',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('application_type', models.CharField(choices=[('onboarding', 'Onboarding'), ('production_upgrade', 'Production upgrade'), ('kyb_renewal', 'KYB renewal')], max_length=32)),
                ('legal_name', models.CharField(blank=True, default='', max_length=255)),
                ('registration_number', models.CharField(blank=True, default='', max_length=128)),
                ('tax_id', models.CharField(blank=True, default='', max_length=128)),
                ('registered_address', models.TextField(blank=True, default='')),
                ('business_sector', models.CharField(blank=True, default='', max_length=128)),
                ('contact_email', models.EmailField(blank=True, default='', max_length=254)),
                ('contact_phone', models.CharField(blank=True, default='', max_length=32)),
                ('status', models.CharField(choices=[('draft', 'Draft'), ('submitted', 'Submitted'), ('under_review', 'Under review'), ('changes_requested', 'Changes requested'), ('approved', 'Approved'), ('rejected', 'Rejected'), ('withdrawn', 'Withdrawn')], default='draft', max_length=32)),
                ('reviewed_at', models.DateTimeField(blank=True, null=True)),
                ('rejection_reason', models.TextField(blank=True, default='')),
                ('submitted_at', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('company', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='applications', to='companies.company')),
                ('reviewed_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='reviewed_company_applications', to=settings.AUTH_USER_MODEL)),
                ('submitted_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='submitted_company_applications', to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name='PlatformPermission',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('code', models.CharField(max_length=128, unique=True)),
                ('name', models.CharField(max_length=150)),
                ('description', models.TextField(blank=True, default='')),
                ('scope', models.CharField(choices=[('tenant', 'Tenant'), ('internal', 'Internal')], max_length=16)),
                ('is_owner_exclusive', models.BooleanField(default=False)),
                ('is_active', models.BooleanField(default=True)),
            ],
            options={
                'constraints': [models.UniqueConstraint(fields=('id', 'scope'), name='uq_permission_id_scope'), models.CheckConstraint(condition=models.Q(models.Q(('is_owner_exclusive', True), _negated=True), ('scope', 'tenant'), _connector='OR'), name='ck_owner_exclusive_permission_tenant_only')],
            },
        ),
        migrations.CreateModel(
            name='Role',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('scope', models.CharField(choices=[('tenant', 'Tenant'), ('internal', 'Internal')], max_length=16)),
                ('code', models.CharField(blank=True, max_length=64, null=True)),
                ('name', models.CharField(max_length=120)),
                ('description', models.TextField(blank=True, default='')),
                ('is_system', models.BooleanField(default=False)),
                ('is_protected', models.BooleanField(default=False)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('company', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.CASCADE, related_name='roles', to='companies.company')),
                ('created_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='created_roles', to=settings.AUTH_USER_MODEL)),
            ],
        ),
        migrations.CreateModel(
            name='Membership',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('status', models.CharField(choices=[('active', 'Active'), ('suspended', 'Suspended'), ('removed', 'Removed')], default='active', max_length=16)),
                ('joined_at', models.DateTimeField(default=django.utils.timezone.now)),
                ('removed_at', models.DateTimeField(blank=True, null=True)),
                ('removal_reason', models.CharField(blank=True, default='', max_length=64)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('company', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='memberships', to='companies.company')),
                ('invited_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='invited_memberships', to=settings.AUTH_USER_MODEL)),
                ('user', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='memberships', to=settings.AUTH_USER_MODEL)),
                ('role', models.ForeignKey(on_delete=django.db.models.deletion.RESTRICT, related_name='memberships', to='companies.role')),
            ],
        ),
        migrations.CreateModel(
            name='Invitation',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('email', models.EmailField(max_length=254)),
                ('token_hash', models.CharField(max_length=64, unique=True)),
                ('status', models.CharField(choices=[('pending', 'Pending'), ('accepted', 'Accepted'), ('revoked', 'Revoked'), ('expired', 'Expired')], default='pending', max_length=16)),
                ('expires_at', models.DateTimeField()),
                ('accepted_at', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('accepted_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='accepted_invitations', to=settings.AUTH_USER_MODEL)),
                ('company', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='invitations', to='companies.company')),
                ('invited_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='sent_invitations', to=settings.AUTH_USER_MODEL)),
                ('role', models.ForeignKey(on_delete=django.db.models.deletion.RESTRICT, related_name='invitations', to='companies.role')),
            ],
        ),
        migrations.CreateModel(
            name='InternalRoleAssignment',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('role_scope', models.CharField(choices=[('tenant', 'Tenant'), ('internal', 'Internal')], default='internal', editable=False, max_length=16)),
                ('status', models.CharField(choices=[('active', 'Active'), ('suspended', 'Suspended'), ('revoked', 'Revoked')], default='active', max_length=16)),
                ('suspended_at', models.DateTimeField(blank=True, null=True)),
                ('revoked_at', models.DateTimeField(blank=True, null=True)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('updated_at', models.DateTimeField(auto_now=True)),
                ('assigned_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='assigned_internal_roles', to=settings.AUTH_USER_MODEL)),
                ('revoked_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='revoked_internal_roles', to=settings.AUTH_USER_MODEL)),
                ('suspended_by', models.ForeignKey(blank=True, null=True, on_delete=django.db.models.deletion.SET_NULL, related_name='suspended_internal_roles', to=settings.AUTH_USER_MODEL)),
                ('user', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='internal_role_assignments', to=settings.AUTH_USER_MODEL)),
                ('role', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='internal_role_assignments', to='companies.role')),
            ],
        ),
        migrations.CreateModel(
            name='RolePermission',
            fields=[
                ('id', models.UUIDField(default=uuid.uuid4, editable=False, primary_key=True, serialize=False)),
                ('scope', models.CharField(choices=[('tenant', 'Tenant'), ('internal', 'Internal')], max_length=16)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
                ('permission', models.ForeignKey(on_delete=django.db.models.deletion.PROTECT, related_name='role_permissions', to='companies.platformpermission')),
                ('role', models.ForeignKey(on_delete=django.db.models.deletion.CASCADE, related_name='role_permissions', to='companies.role')),
            ],
        ),
        migrations.AddIndex(
            model_name='company',
            index=models.Index(fields=['status'], name='idx_company_status'),
        ),
        migrations.AddIndex(
            model_name='companyapplication',
            index=models.Index(fields=['company', 'status'], name='idx_comp_app_company_status'),
        ),
        migrations.AddConstraint(
            model_name='companyapplication',
            constraint=models.UniqueConstraint(condition=models.Q(('status__in', ['draft', 'submitted', 'under_review', 'changes_requested'])), fields=('company',), name='uq_open_application_per_company'),
        ),
        migrations.AddConstraint(
            model_name='role',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('company__isnull', False), ('scope', 'tenant')), models.Q(('company__isnull', True), ('scope', 'internal')), _connector='OR'), name='ck_role_scope_company_consistency'),
        ),
        migrations.AddConstraint(
            model_name='role',
            constraint=models.UniqueConstraint(models.F('company'), django.db.models.functions.text.Lower('name'), condition=models.Q(('company__isnull', False)), name='uq_role_company_name_lower'),
        ),
        migrations.AddConstraint(
            model_name='role',
            constraint=models.UniqueConstraint(condition=models.Q(('code__isnull', False), ('company__isnull', False)), fields=('company', 'code'), name='uq_role_company_code'),
        ),
        migrations.AddConstraint(
            model_name='role',
            constraint=models.UniqueConstraint(condition=models.Q(('code__isnull', False), ('company__isnull', True)), fields=('code',), name='uq_internal_role_code'),
        ),
        migrations.AddConstraint(
            model_name='role',
            constraint=models.UniqueConstraint(fields=('id', 'company'), name='uq_role_id_company'),
        ),
        migrations.AddConstraint(
            model_name='role',
            constraint=models.UniqueConstraint(fields=('id', 'scope'), name='uq_role_id_scope'),
        ),
        migrations.AddIndex(
            model_name='membership',
            index=models.Index(fields=['company', 'status'], name='idx_membership_company_status'),
        ),
        migrations.AddConstraint(
            model_name='membership',
            constraint=models.UniqueConstraint(fields=('user', 'company'), name='uq_membership_user_company'),
        ),
        migrations.AddConstraint(
            model_name='membership',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('removed_at__isnull', False), ('status', 'removed')), models.Q(models.Q(('status', 'removed'), _negated=True), ('removed_at__isnull', True)), _connector='OR'), name='ck_membership_removed_at_bidirectional'),
        ),
        migrations.AddIndex(
            model_name='invitation',
            index=models.Index(fields=['company', 'status'], name='idx_invitation_company_status'),
        ),
        migrations.AddConstraint(
            model_name='invitation',
            constraint=models.CheckConstraint(condition=models.Q(('email', django.db.models.functions.text.Lower('email'))), name='ck_invitation_email_lowercase'),
        ),
        migrations.AddConstraint(
            model_name='invitation',
            constraint=models.UniqueConstraint(condition=models.Q(('status', 'pending')), fields=('company', 'email'), name='uq_pending_invitation_company_email'),
        ),
        migrations.AddConstraint(
            model_name='internalroleassignment',
            constraint=models.CheckConstraint(condition=models.Q(('role_scope', 'internal')), name='ck_internal_assignment_scope_internal'),
        ),
        migrations.AddConstraint(
            model_name='internalroleassignment',
            constraint=models.CheckConstraint(condition=models.Q(('status__in', ['active', 'suspended', 'revoked'])), name='ck_internal_assignment_status_valid'),
        ),
        migrations.AddConstraint(
            model_name='internalroleassignment',
            constraint=models.UniqueConstraint(condition=models.Q(('status__in', ['active', 'suspended'])), fields=('user',), name='uq_non_revoked_internal_role_per_user'),
        ),
        migrations.AddConstraint(
            model_name='internalroleassignment',
            constraint=models.CheckConstraint(condition=models.Q(models.Q(('revoked_at__isnull', True), ('revoked_by__isnull', True), ('status', 'active'), ('suspended_at__isnull', True), ('suspended_by__isnull', True)), models.Q(('revoked_at__isnull', True), ('revoked_by__isnull', True), ('status', 'suspended'), ('suspended_at__isnull', False)), models.Q(('revoked_at__isnull', False), ('status', 'revoked')), _connector='OR'), name='ck_internal_assignment_lifecycle_consistency'),
        ),
        migrations.AddConstraint(
            model_name='rolepermission',
            constraint=models.UniqueConstraint(fields=('role', 'permission'), name='uq_role_permission'),
        ),
        migrations.RunPython(
            add_composite_foreign_keys,
            reverse_code=drop_composite_foreign_keys,
        ),
    ]
