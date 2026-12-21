"""Commande CLI break-glass de récupération d'accès internal_super_admin SikaID (§5.4 B)."""

import os
import uuid
from typing import Any

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.management.commands._secure_input import (
    lock_super_admin_role_or_fail,
    normalize_and_validate_email,
    read_secure_password,
    resolve_os_operator,
)
from apps.companies.models import (
    InternalRoleAssignment,
    InternalRoleAssignmentStatus,
    Role,
)
from apps.users.models import MFAStatus, RecoveryCode, User, UserMFA

BREAK_GLASS_ENV_VAR = "SIKAID_BREAK_GLASS_ENABLED"


def _assert_break_glass_enabled() -> None:
    """Exige explicitement la variable d'environnement SIKAID_BREAK_GLASS_ENABLED=true (§5.4 B)."""
    flag = os.environ.get(BREAK_GLASS_ENV_VAR, "").strip().lower()
    if flag != "true":
        raise CommandError(
            f"Procédure break-glass désactivée : définissez {BREAK_GLASS_ENV_VAR}=true "
            "de manière éphémère pour autoriser cette commande."
        )


def _assert_bootstrap_already_completed(super_admin_role: Role) -> None:
    """Refuse la récupération si le bootstrap initial n'a jamais été exécuté (§5.4 B)."""
    if not InternalRoleAssignment.objects.filter(role=super_admin_role).exists():
        raise CommandError(
            "Le bootstrap initial n'a jamais été exécuté. "
            "Utilisez bootstrap_internal_super_admin à la place."
        )


def _execute_reset_mfa(
    *,
    email: str,
    incident_ref: str,
    reason: str,
    os_operator: str,
) -> User:
    """Réinitialise le MFA, invalide les codes de secours et fait tourner session_nonce."""
    normalized_email = normalize_and_validate_email(email)
    now = timezone.now()

    with transaction.atomic():
        super_admin_role = lock_super_admin_role_or_fail()
        _assert_bootstrap_already_completed(super_admin_role)

        target_user = User.objects.select_for_update().filter(email=normalized_email).first()
        if target_user is None or not target_user.is_active:
            raise CommandError("Compte internal_super_admin actif introuvable.")

        assignment = (
            InternalRoleAssignment.objects.select_for_update()
            .filter(
                user=target_user,
                role=super_admin_role,
                status=InternalRoleAssignmentStatus.ACTIVE,
            )
            .order_by("id")
            .first()
        )
        if assignment is None:
            raise CommandError(
                "L'utilisateur cible ne détient pas d'affectation internal_super_admin active."
            )

        user_mfa = UserMFA.objects.select_for_update().filter(user=target_user).first()
        if user_mfa is not None:
            user_mfa.status = MFAStatus.DISABLED
            user_mfa.secret_encrypted = ""
            user_mfa.confirmed_at = None
            user_mfa.failed_attempts = 0
            user_mfa.locked_until = None
            user_mfa.save(
                update_fields=[
                    "status",
                    "secret_encrypted",
                    "confirmed_at",
                    "failed_attempts",
                    "locked_until",
                    "updated_at",
                ]
            )

        unused_codes = list(
            RecoveryCode.objects.select_for_update()
            .filter(user=target_user, used_at__isnull=True)
            .order_by("id")
        )
        for recovery_code in unused_codes:
            recovery_code.used_at = now
            recovery_code.save(update_fields=["used_at"])

        target_user.session_nonce = uuid.uuid4()
        target_user.save(update_fields=["session_nonce"])

        record_audit_event(
            action=AuditAction.INTERNAL_RECOVERY_RESET_MFA,
            actor_type=AuditActorType.SYSTEM,
            target_type="user",
            target=target_user,
            outcome=AuditOutcome.SUCCESS,
            metadata={
                "incident_ref": incident_ref,
                "reason": reason,
                "os_operator": os_operator,
                "mode": "reset-mfa",
                "source": "management_command",
            },
        )

    return target_user


def _execute_replace_admin(
    *,
    new_email: str,
    revoke_email: str | None,
    deactivate_old: bool,
    password_stdin: bool,
    password_env: str | None,
    incident_ref: str,
    reason: str,
    os_operator: str,
) -> User:
    """Crée d'abord un internal_super_admin de remplacement, puis révoque l'ancien si demandé."""
    normalized_new_email = normalize_and_validate_email(new_email)
    normalized_old_email = (
        normalize_and_validate_email(revoke_email) if revoke_email else None
    )
    if deactivate_old and not normalized_old_email:
        raise CommandError("--deactivate-old requiert --revoke-email.")
    if normalized_old_email and normalized_old_email == normalized_new_email:
        raise CommandError("--new-email et --revoke-email doivent être différents.")

    raw_password: str | None = read_secure_password(
        password_stdin=password_stdin,
        password_env=password_env,
    )
    now = timezone.now()

    try:
        with transaction.atomic():
            super_admin_role = lock_super_admin_role_or_fail()
            _assert_bootstrap_already_completed(super_admin_role)

            old_user: User | None = None
            if normalized_old_email:
                old_user = (
                    User.objects.select_for_update()
                    .filter(email=normalized_old_email)
                    .first()
                )
                if old_user is None:
                    raise CommandError("Ancien compte internal_super_admin introuvable.")

            if User.objects.filter(email=normalized_new_email).exists():
                raise CommandError(
                    "Un compte utilisateur existe déjà avec l'adresse --new-email."
                )

            new_user = User(
                email=normalized_new_email,
                is_active=True,
                is_email_verified=True,
                is_internal_staff=True,
                is_staff=False,
                is_superuser=False,
            )
            try:
                validate_password(raw_password, user=new_user)
            except ValidationError as exc:
                raise CommandError(" ".join(exc.messages)) from exc

            new_user.set_password(raw_password)
            new_user.save()

            # Écritures ordonnées : activer le remplaçant AVANT de révoquer l'ancien (§5.4 B).
            InternalRoleAssignment.objects.create(
                user=new_user,
                role=super_admin_role,
                status=InternalRoleAssignmentStatus.ACTIVE,
                assigned_by=None,
            )

            revoked_user_id: str | None = None
            if old_user is not None:
                old_assignment = (
                    InternalRoleAssignment.objects.select_for_update()
                    .filter(
                        user=old_user,
                        role=super_admin_role,
                        status__in=(
                            InternalRoleAssignmentStatus.ACTIVE,
                            InternalRoleAssignmentStatus.SUSPENDED,
                        ),
                    )
                    .order_by("id")
                    .first()
                )
                if old_assignment is None:
                    raise CommandError(
                        "L'utilisateur --revoke-email n'a pas d'affectation "
                        "internal_super_admin active ou suspendue."
                    )

                old_assignment.status = InternalRoleAssignmentStatus.REVOKED
                old_assignment.revoked_at = now
                old_assignment.revoked_by = None
                old_assignment.save(
                    update_fields=["status", "revoked_at", "revoked_by", "updated_at"]
                )

                old_user.is_internal_staff = False
                old_user.session_nonce = uuid.uuid4()
                old_update_fields = ["is_internal_staff", "session_nonce"]
                if deactivate_old:
                    old_user.is_active = False
                    old_update_fields.append("is_active")
                old_user.save(update_fields=old_update_fields)
                revoked_user_id = str(old_user.id)

            record_audit_event(
                action=AuditAction.INTERNAL_RECOVERY_REPLACE_ADMIN,
                actor_type=AuditActorType.SYSTEM,
                target_type="user",
                target=new_user,
                outcome=AuditOutcome.SUCCESS,
                metadata={
                    "incident_ref": incident_ref,
                    "reason": reason,
                    "os_operator": os_operator,
                    "mode": "replace-admin",
                    "revoked_user_id": revoked_user_id,
                    "deactivated_old": bool(deactivate_old),
                    "source": "management_command",
                },
            )
    finally:
        del raw_password

    return new_user


class Command(BaseCommand):
    """Commande CLI break-glass de récupération des comptes internal_super_admin (§5.4 B)."""

    help = (
        "Break-glass recovery for internal_super_admin (requires SIKAID_BREAK_GLASS_ENABLED=true, "
        "--incident-ref, and --reason). Modes: reset-mfa or replace-admin."
    )

    def add_arguments(self, parser: CommandParser) -> None:
        """Définit les modes break-glass mutuellement exclusifs sans jamais exposer --password."""
        parser.add_argument(
            "--mode",
            required=True,
            choices=("reset-mfa", "replace-admin"),
            help="Break-glass recovery mode: reset-mfa or replace-admin.",
        )
        parser.add_argument(
            "--incident-ref",
            required=True,
            help="Mandatory incident ticket reference recorded in AuditLog.",
        )
        parser.add_argument(
            "--reason",
            required=True,
            help="Mandatory justification recorded in AuditLog.",
        )
        parser.add_argument(
            "--email",
            default=None,
            help="Target internal_super_admin email (required for --mode reset-mfa).",
        )
        parser.add_argument(
            "--new-email",
            default=None,
            help="Replacement internal_super_admin email (required for --mode replace-admin).",
        )
        parser.add_argument(
            "--revoke-email",
            default=None,
            help="Optional old internal_super_admin email to revoke in replace-admin mode.",
        )
        parser.add_argument(
            "--deactivate-old",
            action="store_true",
            default=False,
            help="Also set is_active=False on --revoke-email (requires --revoke-email).",
        )
        parser.add_argument(
            "--password-stdin",
            action="store_true",
            default=False,
            help="Read replacement admin password from stdin (replace-admin mode only).",
        )
        parser.add_argument(
            "--password-env",
            default=None,
            help="Env var name holding replacement admin password (replace-admin mode only).",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        """Valide les préconditions break-glass et exécute le mode de récupération choisi."""
        _assert_break_glass_enabled()

        incident_ref = (options.get("incident_ref") or "").strip()
        reason = (options.get("reason") or "").strip()
        if not incident_ref or not reason:
            raise CommandError("Les paramètres --incident-ref et --reason sont obligatoires.")

        mode = options["mode"]
        os_operator = resolve_os_operator()

        if mode == "reset-mfa":
            if (
                options.get("new_email")
                or options.get("revoke_email")
                or options.get("deactivate_old")
                or options.get("password_stdin")
                or options.get("password_env")
            ):
                raise CommandError(
                    "Les options replace-admin ne sont pas autorisées avec --mode reset-mfa."
                )
            if not options.get("email"):
                raise CommandError("--email est obligatoire avec --mode reset-mfa.")
            target_user = _execute_reset_mfa(
                email=options["email"],
                incident_ref=incident_ref,
                reason=reason,
                os_operator=os_operator,
            )
            self.stdout.write(
                self.style.SUCCESS(
                    f"MFA reset completed for internal_super_admin (user_id={target_user.id})."
                )
            )
            return

        if options.get("email"):
            raise CommandError("--email n'est pas autorisé avec --mode replace-admin.")
        if not options.get("new_email"):
            raise CommandError("--new-email est obligatoire avec --mode replace-admin.")

        new_user = _execute_replace_admin(
            new_email=options["new_email"],
            revoke_email=options.get("revoke_email"),
            deactivate_old=bool(options.get("deactivate_old")),
            password_stdin=bool(options.get("password_stdin")),
            password_env=options.get("password_env"),
            incident_ref=incident_ref,
            reason=reason,
            os_operator=os_operator,
        )
        self.stdout.write(
            self.style.SUCCESS(
                f"Replacement internal_super_admin created (user_id={new_user.id}). "
                "MFA enrollment will be mandatory at first login."
            )
        )
