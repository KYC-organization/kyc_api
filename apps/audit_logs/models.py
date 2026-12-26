"""Modèle de journal d'audit en ajout seul avec TextChoices stricts et sans clés étrangères."""

import uuid

from django.db import models
from django.db.models import Q
from django.utils import timezone


class AuditActorType(models.TextChoices):
    """Catégories d'acteurs autorisées pour une entrée de journal d'audit."""

    USER = "user", "User"
    API_KEY = "api_key", "API Key"
    SYSTEM = "system", "System"


class AuditOutcome(models.TextChoices):
    """Issue d'une opération auditée."""

    SUCCESS = "success", "Success"
    FAILURE = "failure", "Failure"
    DENIED = "denied", "Denied"


class AuditAction(models.TextChoices):
    """Catalogue initial de phase 2 des actions de sécurité et cycle de vie auditables."""

    AUTH_REGISTER = "auth.register", "Auth register"
    AUTH_EMAIL_VERIFIED = "auth.email_verified", "Auth email verified"
    AUTH_LOGIN = "auth.login", "Auth login"
    AUTH_LOGOUT = "auth.logout", "Auth logout"
    AUTH_PREAUTH_LOGOUT = "auth.preauth_logout", "Auth pre-auth logout"
    AUTH_PASSWORD_CHANGED = "auth.password_changed", "Auth password changed"
    AUTH_PASSWORD_RESET_REQUESTED = (
        "auth.password_reset_requested",
        "Auth password reset requested",
    )
    AUTH_PASSWORD_RESET_COMPLETED = (
        "auth.password_reset_completed",
        "Auth password reset completed",
    )

    MFA_ENROLL_STARTED = "mfa.enroll_started", "MFA enrollment started"
    MFA_ENROLLED = "mfa.enrolled", "MFA enrolled"
    MFA_VERIFIED = "mfa.verified", "MFA verified"
    MFA_RECOVERY_USED = "mfa.recovery_used", "MFA recovery code used"
    MFA_LOCKED = "mfa.locked", "MFA locked"
    MFA_DISABLED = "mfa.disabled", "MFA disabled"

    COMPANY_ONBOARDING_SUBMITTED = (
        "company.onboarding_submitted",
        "Company onboarding submitted",
    )
    COMPANY_ONBOARDING_APPROVED = (
        "company.onboarding_approved",
        "Company onboarding approved",
    )
    COMPANY_ONBOARDING_REJECTED = (
        "company.onboarding_rejected",
        "Company onboarding rejected",
    )
    COMPANY_PRODUCTION_SUBMITTED = (
        "company.production_submitted",
        "Company production upgrade submitted",
    )
    COMPANY_PRODUCTION_APPROVED = (
        "company.production_approved",
        "Company production upgrade approved",
    )
    COMPANY_PRODUCTION_REJECTED = (
        "company.production_rejected",
        "Company production upgrade rejected",
    )
    COMPANY_SUSPENDED = "company.suspended", "Company suspended"
    COMPANY_REACTIVATED = "company.reactivated", "Company reactivated"
    COMPANY_CLOSED = "company.closed", "Company closed"
    COMPANY_OWNERSHIP_TRANSFERRED = (
        "company.ownership_transferred",
        "Company ownership transferred",
    )

    MEMBERSHIP_INVITED = "membership.invited", "Membership invited"
    MEMBERSHIP_INVITATION_REVOKED = (
        "membership.invitation_revoked",
        "Membership invitation revoked",
    )
    MEMBERSHIP_JOINED = "membership.joined", "Membership joined"
    MEMBERSHIP_ROLE_CHANGED = "membership.role_changed", "Membership role changed"
    MEMBERSHIP_SUSPENDED = "membership.suspended", "Membership suspended"
    MEMBERSHIP_REACTIVATED = "membership.reactivated", "Membership reactivated"
    MEMBERSHIP_REMOVED = "membership.removed", "Membership removed"

    ROLE_CREATED = "role.created", "Role created"
    ROLE_UPDATED = "role.updated", "Role updated"
    ROLE_DELETED = "role.deleted", "Role deleted"

    INTERNAL_SUPER_ADMIN_BOOTSTRAPPED = (
        "internal.super_admin_bootstrapped",
        "Internal super admin bootstrapped",
    )
    INTERNAL_RECOVERY_RESET_MFA = (
        "internal.recovery_reset_mfa",
        "Internal recovery MFA reset",
    )
    INTERNAL_RECOVERY_REPLACE_ADMIN = (
        "internal.recovery_replace_admin",
        "Internal recovery admin replaced",
    )
    INTERNAL_ROLE_ASSIGNED = "internal.role_assigned", "Internal role assigned"
    INTERNAL_ROLE_CHANGED = "internal.role_changed", "Internal role changed"
    INTERNAL_ROLE_SUSPENDED = "internal.role_suspended", "Internal role suspended"
    INTERNAL_ROLE_REACTIVATED = "internal.role_reactivated", "Internal role reactivated"
    INTERNAL_ROLE_REVOKED = "internal.role_revoked", "Internal role revoked"

    API_KEY_CREATED = "api_key.created", "API key created"
    API_KEY_ROTATED = "api_key.rotated", "API key rotated"
    API_KEY_REVOKED = "api_key.revoked", "API key revoked"
    API_KEY_EXPIRED = "api_key.expired", "API key expired"
    API_KEY_AUTH_FAILED = "api_key.auth_failed", "API key auth failed"

    VERIFICATION_CREATED = "verification.created", "Verification created"
    VERIFICATION_DOCUMENT_STORED = (
        "verification.document_stored",
        "Verification document stored",
    )
    VERIFICATION_REJECTED = "verification.rejected", "Verification rejected"
    VERIFICATION_PROCESSING_STARTED = (
        "verification.processing_started",
        "Verification processing started",
    )
    VERIFICATION_COMPLETED = "verification.completed", "Verification completed"
    VERIFICATION_FAILED = "verification.failed", "Verification failed"
    VERIFICATION_RECOVERED = "verification.recovered", "Verification recovered"
    VERIFICATION_DOCUMENTS_PURGED = (
        "verification.documents_purged",
        "Verification documents purged",
    )

    WEBHOOK_CREATED = "webhook.created", "Webhook endpoint created"
    WEBHOOK_UPDATED = "webhook.updated", "Webhook endpoint updated"
    WEBHOOK_SECRET_ROTATED = "webhook.secret_rotated", "Webhook secret rotated"
    WEBHOOK_DELETED = "webhook.deleted", "Webhook endpoint deleted"
    WEBHOOK_DELIVERY_SUCCEEDED = (
        "webhook.delivery_succeeded",
        "Webhook delivery succeeded",
    )
    WEBHOOK_DELIVERY_FAILED = (
        "webhook.delivery_failed",
        "Webhook delivery failed",
    )

    DASHBOARD_REPORT_EXPORTED = (
        "dashboard.report_exported",
        "Dashboard report exported",
    )

    BILLING_PLAN_CREATED = "billing.plan_created", "Billing plan created"
    BILLING_PLAN_RATE_ADDED = "billing.plan_rate_added", "Billing plan rate added"
    BILLING_COMPANY_PLAN_ASSIGNED = (
        "billing.company_plan_assigned",
        "Billing company plan assigned",
    )
    BILLING_INVOICE_DRAFT_CREATED = (
        "billing.invoice_draft_created",
        "Billing invoice draft created",
    )
    BILLING_INVOICE_ISSUED = "billing.invoice_issued", "Billing invoice issued"
    BILLING_INVOICE_VOIDED = "billing.invoice_voided", "Billing invoice voided"
    BILLING_PAYMENT_RECORDED = "billing.payment_recorded", "Billing payment recorded"

    INTERNAL_SUPPORT_NOTE_CREATED = (
        "internal.support_note_created",
        "Internal support note created",
    )
    INTERNAL_SUPPORT_WEBHOOK_REPLAYED = (
        "internal.support_webhook_replayed",
        "Internal support webhook replayed",
    )


class AuditLog(models.Model):
    """Événement d'audit immuable en ajout seul stockant des UUID bruts sans clés étrangères."""

    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    company_id = models.UUIDField(null=True, blank=True)
    actor_type = models.CharField(max_length=16, choices=AuditActorType.choices)
    actor_user_id = models.UUIDField(null=True, blank=True)
    actor_api_key_id = models.UUIDField(null=True, blank=True)
    action = models.CharField(max_length=64, choices=AuditAction.choices)
    target_type = models.CharField(max_length=64, blank=True, default="")
    target_id = models.UUIDField(null=True, blank=True)
    outcome = models.CharField(max_length=16, choices=AuditOutcome.choices)
    metadata = models.JSONField(default=dict, blank=True)
    ip_address = models.GenericIPAddressField(null=True, blank=True)
    user_agent = models.CharField(max_length=512, blank=True, default="")
    request_id = models.CharField(max_length=128, blank=True, default="")
    created_at = models.DateTimeField(default=timezone.now, editable=False)

    class Meta:
        ordering = ("-created_at",)
        indexes = [
            models.Index(fields=("company_id", "created_at"), name="idx_audit_company_created"),
            models.Index(fields=("actor_user_id", "created_at"), name="idx_audit_user_created"),
            models.Index(
                fields=("actor_api_key_id", "created_at"),
                name="idx_audit_apikey_created",
            ),
            models.Index(fields=("action", "created_at"), name="idx_audit_action_created"),
            models.Index(fields=("created_at",), name="idx_audit_created_at"),
        ]
        constraints = [
            models.CheckConstraint(
                condition=(
                    Q(
                        actor_type=AuditActorType.USER,
                        actor_user_id__isnull=False,
                        actor_api_key_id__isnull=True,
                    )
                    | Q(
                        actor_type=AuditActorType.API_KEY,
                        actor_api_key_id__isnull=False,
                        actor_user_id__isnull=True,
                        company_id__isnull=False,
                    )
                    | Q(
                        actor_type=AuditActorType.SYSTEM,
                        actor_user_id__isnull=True,
                        actor_api_key_id__isnull=True,
                    )
                ),
                name="ck_audit_log_actor_consistency",
            ),
        ]

    def __str__(self) -> str:
        return f"AuditLog(action={self.action}, outcome={self.outcome})"
