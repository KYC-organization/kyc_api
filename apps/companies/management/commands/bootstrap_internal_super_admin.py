"""Commande CLI à usage unique pour initialiser l'internal_super_admin SikaID (§5.4 A)."""

from typing import Any

from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError, CommandParser
from django.db import transaction

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.management.commands._secure_input import (
    INTERNAL_SUPER_ADMIN_CODE,
    lock_super_admin_role_or_fail,
    normalize_and_validate_email,
    read_secure_password,
)
from apps.companies.models import InternalRoleAssignment, InternalRoleAssignmentStatus
from apps.users.models import User


class Command(BaseCommand):
    """Initialise le premier internal_super_admin une seule fois puis verrouille (§5.4 A)."""

    help = (
        "Create the initial SikaID internal_super_admin account (one-shot). "
        "Password is read via getpass, --password-stdin, or --password-env (never --password)."
    )

    def add_arguments(self, parser: CommandParser) -> None:
        """Définit les options CLI sans jamais exposer d'argument --password non sécurisé."""
        parser.add_argument(
            "--email",
            required=True,
            help="Email address of the initial internal_super_admin account.",
        )
        parser.add_argument(
            "--password-stdin",
            action="store_true",
            default=False,
            help="Read the password from a single line on standard input.",
        )
        parser.add_argument(
            "--password-env",
            default=None,
            help="Name of the environment variable containing the password.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        """Exécute le bootstrap atomique à usage unique de l'internal_super_admin."""
        normalized_email = normalize_and_validate_email(options["email"])
        raw_password: str | None = read_secure_password(
            password_stdin=bool(options["password_stdin"]),
            password_env=options.get("password_env"),
        )

        try:
            with transaction.atomic():
                super_admin_role = lock_super_admin_role_or_fail()

                # Garde permanent : refuse si une affectation super admin a déjà existé.
                if InternalRoleAssignment.objects.filter(role=super_admin_role).exists():
                    raise CommandError(
                        "Bootstrap déjà effectué : un internal_super_admin a déjà été créé. "
                        "Utilisez recover_internal_super_admin en cas d'incident break-glass."
                    )

                if User.objects.filter(email=normalized_email).exists():
                    raise CommandError(
                        "Un compte utilisateur existe déjà avec cette adresse email."
                    )

                user = User(
                    email=normalized_email,
                    is_active=True,
                    is_email_verified=True,
                    is_internal_staff=True,
                    is_staff=False,
                    is_superuser=False,
                )
                try:
                    validate_password(raw_password, user=user)
                except ValidationError as exc:
                    raise CommandError(" ".join(exc.messages)) from exc

                user.set_password(raw_password)
                user.save()

                InternalRoleAssignment.objects.create(
                    user=user,
                    role=super_admin_role,
                    status=InternalRoleAssignmentStatus.ACTIVE,
                    assigned_by=None,
                )

                record_audit_event(
                    action=AuditAction.INTERNAL_SUPER_ADMIN_BOOTSTRAPPED,
                    actor_type=AuditActorType.SYSTEM,
                    target_type="user",
                    target=user,
                    outcome=AuditOutcome.SUCCESS,
                    metadata={
                        "role_code": INTERNAL_SUPER_ADMIN_CODE,
                        "source": "management_command",
                    },
                )
        finally:
            del raw_password

        self.stdout.write(
            self.style.SUCCESS(
                f"Initial internal_super_admin created (user_id={user.id}). "
                "MFA enrollment will be mandatory at first login."
            )
        )
