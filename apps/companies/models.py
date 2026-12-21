"""Modèles d'organisation, de dossier d'onboarding et de RBAC tenant et interne."""

import uuid
from typing import Any

from django.conf import settings
from django.db import models
from django.db.models import F, Q
from django.db.models.functions import Lower
from django.utils import timezone

from apps.users.models import normalize_email_address


class CompanyStatus(models.TextChoices):
    """États du cycle de vie d'une entreprise cliente B2B."""

    PENDING_VALIDATION = "pending_validation", "Pending validation"
    SANDBOX = "sandbox", "Sandbox"
    ACTIVE = "active", "Active"
    SUSPENDED = "suspended", "Suspended"
    CLOSED = "closed", "Closed"


class CompanyApplicationType(models.TextChoices):
    """Types de dossiers d'onboarding et de conformité d'une entreprise."""

    ONBOARDING = "onboarding", "Onboarding"
    PRODUCTION_UPGRADE = "production_upgrade", "Production upgrade"
    KYB_RENEWAL = "kyb_renewal", "KYB renewal"


class CompanyApplicationStatus(models.TextChoices):
    """États de traitement d'un dossier d'entreprise."""

    DRAFT = "draft", "Draft"
    SUBMITTED = "submitted", "Submitted"
    UNDER_REVIEW = "under_review", "Under review"
    CHANGES_REQUESTED = "changes_requested", "Changes requested"
    APPROVED = "approved", "Approved"
    REJECTED = "rejected", "Rejected"
    WITHDRAWN = "withdrawn", "Withdrawn"


class RBACScope(models.TextChoices):
    """Périmètres d'autorisation disjoints séparant le RBAC tenant B2B et interne SikaID."""

    TENANT = "tenant", "Tenant"
    INTERNAL = "internal", "Internal"


class MembershipStatus(models.TextChoices):
    """États du cycle de vie de l'adhésion d'un utilisateur dans une entreprise cliente."""

    ACTIVE = "active", "Active"
    SUSPENDED = "suspended", "Suspended"
    REMOVED = "removed", "Removed"


class InvitationStatus(models.TextChoices):
    """États du cycle de vie d'une invitation d'équipe d'entreprise."""

    PENDING = "pending", "Pending"
    ACCEPTED = "accepted", "Accepted"
    REVOKED = "revoked", "Revoked"
    EXPIRED = "expired", "Expired"


class InternalRoleAssignmentStatus(models.TextChoices):
    """États du cycle de vie d'une affectation de rôle du personnel interne SikaID."""

    ACTIVE = "active", "Active"
    SUSPENDED = "suspended", "Suspended"
    REVOKED = "revoked", "Revoked"


class Company(models.Model):
    """Organisation cliente B2B (tenant)."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=255)
    slug = models.SlugField(max_length=120, unique=True)
    country_code = models.CharField(max_length=2, default="TG")
    status = models.CharField(
        max_length=32,
        choices=CompanyStatus.choices,
        default=CompanyStatus.PENDING_VALIDATION,
    )
    closed_at = models.DateTimeField(null=True, blank=True)
    closed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="closed_companies",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=("status",), name="idx_company_status"),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.status})"


class CompanyApplication(models.Model):
    """Dossier d'onboarding, de passage en production ou de renouvellement KYB d'une entreprise."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        Company,
        on_delete=models.PROTECT,
        related_name="applications",
    )
    application_type = models.CharField(
        max_length=32,
        choices=CompanyApplicationType.choices,
    )
    submitted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="submitted_company_applications",
    )
    legal_name = models.CharField(max_length=255, blank=True, default="")
    registration_number = models.CharField(max_length=128, blank=True, default="")
    tax_id = models.CharField(max_length=128, blank=True, default="")
    registered_address = models.TextField(blank=True, default="")
    business_sector = models.CharField(max_length=128, blank=True, default="")
    contact_email = models.EmailField(blank=True, default="")
    contact_phone = models.CharField(max_length=32, blank=True, default="")
    status = models.CharField(
        max_length=32,
        choices=CompanyApplicationStatus.choices,
        default=CompanyApplicationStatus.DRAFT,
    )
    reviewed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="reviewed_company_applications",
    )
    reviewed_at = models.DateTimeField(null=True, blank=True)
    rejection_reason = models.TextField(blank=True, default="")
    submitted_at = models.DateTimeField(null=True, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=("company", "status"), name="idx_comp_app_company_status"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=("company",),
                condition=Q(
                    status__in=[
                        CompanyApplicationStatus.DRAFT,
                        CompanyApplicationStatus.SUBMITTED,
                        CompanyApplicationStatus.UNDER_REVIEW,
                        CompanyApplicationStatus.CHANGES_REQUESTED,
                    ]
                ),
                name="uq_open_application_per_company",
            ),
        ]

    def __str__(self) -> str:
        return f"CompanyApplication(company_id={self.company_id}, type={self.application_type})"


class PlatformPermission(models.Model):
    """Permission RBAC canonique rattachée strictement au périmètre tenant ou interne."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    code = models.CharField(max_length=128, unique=True)
    name = models.CharField(max_length=150)
    description = models.TextField(blank=True, default="")
    scope = models.CharField(max_length=16, choices=RBACScope.choices)
    is_owner_exclusive = models.BooleanField(default=False)
    is_active = models.BooleanField(default=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("id", "scope"), name="uq_permission_id_scope"),
            models.CheckConstraint(
                condition=(~Q(is_owner_exclusive=True) | Q(scope=RBACScope.TENANT)),
                name="ck_owner_exclusive_permission_tenant_only",
            ),
        ]

    def __str__(self) -> str:
        return self.code


class Role(models.Model):
    """Rôle RBAC de périmètre tenant (système ou personnalisé) ou interne SikaID."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        Company,
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="roles",
    )
    scope = models.CharField(max_length=16, choices=RBACScope.choices)
    code = models.CharField(max_length=64, null=True, blank=True)
    name = models.CharField(max_length=120)
    description = models.TextField(blank=True, default="")
    is_system = models.BooleanField(default=False)
    is_protected = models.BooleanField(default=False)
    created_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="created_roles",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=(
                    Q(scope=RBACScope.TENANT, company__isnull=False)
                    | Q(scope=RBACScope.INTERNAL, company__isnull=True)
                ),
                name="ck_role_scope_company_consistency",
            ),
            models.UniqueConstraint(
                F("company"),
                Lower("name"),
                condition=Q(company__isnull=False),
                name="uq_role_company_name_lower",
            ),
            models.UniqueConstraint(
                fields=("company", "code"),
                condition=Q(company__isnull=False, code__isnull=False),
                name="uq_role_company_code",
            ),
            models.UniqueConstraint(
                fields=("code",),
                condition=Q(company__isnull=True, code__isnull=False),
                name="uq_internal_role_code",
            ),
            models.UniqueConstraint(fields=("id", "company"), name="uq_role_id_company"),
            models.UniqueConstraint(fields=("id", "scope"), name="uq_role_id_scope"),
        ]

    def __str__(self) -> str:
        return f"{self.name} ({self.scope})"


class RolePermission(models.Model):
    """Association entre un Role et une PlatformPermission contrainte au même périmètre."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    role = models.ForeignKey(
        Role,
        on_delete=models.CASCADE,
        related_name="role_permissions",
    )
    permission = models.ForeignKey(
        PlatformPermission,
        on_delete=models.PROTECT,
        related_name="role_permissions",
    )
    scope = models.CharField(max_length=16, choices=RBACScope.choices)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        constraints = [
            models.UniqueConstraint(fields=("role", "permission"), name="uq_role_permission"),
        ]

    def __str__(self) -> str:
        return f"RolePermission(role_id={self.role_id}, permission_id={self.permission_id})"


class Membership(models.Model):
    """Association entre un utilisateur et une entreprise cliente B2B avec un rôle tenant."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name="memberships",
    )
    company = models.ForeignKey(
        Company,
        on_delete=models.CASCADE,
        related_name="memberships",
    )
    # RESTRICT bloque role.delete() direct tout en autorisant la cascade en diamant de Company.
    role = models.ForeignKey(
        Role,
        on_delete=models.RESTRICT,
        related_name="memberships",
    )
    status = models.CharField(
        max_length=16,
        choices=MembershipStatus.choices,
        default=MembershipStatus.ACTIVE,
    )
    joined_at = models.DateTimeField(default=timezone.now)
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="invited_memberships",
    )
    removed_at = models.DateTimeField(null=True, blank=True)
    removal_reason = models.CharField(max_length=64, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=("company", "status"), name="idx_membership_company_status"),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=("user", "company"),
                name="uq_membership_user_company",
            ),
            models.CheckConstraint(
                condition=(
                    Q(status=MembershipStatus.REMOVED, removed_at__isnull=False)
                    | (~Q(status=MembershipStatus.REMOVED) & Q(removed_at__isnull=True))
                ),
                name="ck_membership_removed_at_bidirectional",
            ),
        ]

    def __str__(self) -> str:
        return f"Membership(user_id={self.user_id}, company_id={self.company_id})"


class Invitation(models.Model):
    """Invitation par email attribuant un rôle tenant dans une entreprise cliente."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company = models.ForeignKey(
        Company,
        on_delete=models.CASCADE,
        related_name="invitations",
    )
    email = models.EmailField()
    # RESTRICT bloque role.delete() direct tout en autorisant la cascade en diamant de Company.
    role = models.ForeignKey(
        Role,
        on_delete=models.RESTRICT,
        related_name="invitations",
    )
    invited_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="sent_invitations",
    )
    token_hash = models.CharField(max_length=64, unique=True)
    status = models.CharField(
        max_length=16,
        choices=InvitationStatus.choices,
        default=InvitationStatus.PENDING,
    )
    expires_at = models.DateTimeField()
    accepted_at = models.DateTimeField(null=True, blank=True)
    accepted_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="accepted_invitations",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        indexes = [
            models.Index(fields=("company", "status"), name="idx_invitation_company_status"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=Q(email=Lower("email")),
                name="ck_invitation_email_lowercase",
            ),
            models.UniqueConstraint(
                fields=("company", "email"),
                condition=Q(status=InvitationStatus.PENDING),
                name="uq_pending_invitation_company_email",
            ),
        ]

    def clean(self) -> None:
        """Normalise l'email invité avant la validation du modèle."""
        super().clean()
        self.email = normalize_email_address(self.email)

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Persiste toujours les adresses email d'invitation normalisées en minuscules."""
        self.email = normalize_email_address(self.email)
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"Invitation(company_id={self.company_id}, status={self.status})"


class InternalRoleAssignment(models.Model):
    """Source de vérité faisant autorité pour les rôles du personnel interne SikaID."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    user = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.PROTECT,
        related_name="internal_role_assignments",
    )
    role = models.ForeignKey(
        Role,
        on_delete=models.PROTECT,
        related_name="internal_role_assignments",
    )
    role_scope = models.CharField(
        max_length=16,
        choices=RBACScope.choices,
        default=RBACScope.INTERNAL,
        editable=False,
    )
    status = models.CharField(
        max_length=16,
        choices=InternalRoleAssignmentStatus.choices,
        default=InternalRoleAssignmentStatus.ACTIVE,
    )
    assigned_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="assigned_internal_roles",
    )
    suspended_at = models.DateTimeField(null=True, blank=True)
    suspended_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="suspended_internal_roles",
    )
    revoked_at = models.DateTimeField(null=True, blank=True)
    revoked_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="revoked_internal_roles",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        constraints = [
            models.CheckConstraint(
                condition=Q(role_scope=RBACScope.INTERNAL),
                name="ck_internal_assignment_scope_internal",
            ),
            models.CheckConstraint(
                condition=Q(
                    status__in=[
                        InternalRoleAssignmentStatus.ACTIVE,
                        InternalRoleAssignmentStatus.SUSPENDED,
                        InternalRoleAssignmentStatus.REVOKED,
                    ]
                ),
                name="ck_internal_assignment_status_valid",
            ),
            models.UniqueConstraint(
                fields=("user",),
                condition=Q(
                    status__in=[
                        InternalRoleAssignmentStatus.ACTIVE,
                        InternalRoleAssignmentStatus.SUSPENDED,
                    ]
                ),
                name="uq_non_revoked_internal_role_per_user",
            ),
            models.CheckConstraint(
                condition=(
                    Q(
                        status=InternalRoleAssignmentStatus.ACTIVE,
                        suspended_at__isnull=True,
                        suspended_by__isnull=True,
                        revoked_at__isnull=True,
                        revoked_by__isnull=True,
                    )
                    | Q(
                        status=InternalRoleAssignmentStatus.SUSPENDED,
                        suspended_at__isnull=False,
                        revoked_at__isnull=True,
                        revoked_by__isnull=True,
                    )
                    | Q(
                        status=InternalRoleAssignmentStatus.REVOKED,
                        revoked_at__isnull=False,
                    )
                ),
                name="ck_internal_assignment_lifecycle_consistency",
            ),
        ]

    def __str__(self) -> str:
        return f"InternalRoleAssignment(user_id={self.user_id}, status={self.status})"
