"""Shared secure CLI helpers for bootstrap and break-glass recovery commands (§5.4)."""

import getpass
import os
import sys

from django.core.exceptions import ValidationError
from django.core.management.base import CommandError
from django.core.validators import validate_email

from apps.companies.models import RBACScope, Role
from apps.users.models import normalize_email_address

INTERNAL_SUPER_ADMIN_CODE = "internal_super_admin"


def normalize_and_validate_email(raw_email: str) -> str:
    """Normalize and validate an email address, raising CommandError on invalid input."""
    normalized = normalize_email_address(raw_email)
    if not normalized:
        raise CommandError("Une adresse email valide est obligatoire.")
    try:
        validate_email(normalized)
    except ValidationError as exc:
        raise CommandError("Adresse email invalide.") from exc
    return normalized


def read_secure_password(
    *,
    password_stdin: bool,
    password_env: str | None,
) -> str:
    """Read a password securely without ever accepting a CLI --password flag (§5.4)."""
    if password_stdin and password_env:
        raise CommandError(
            "Les options --password-stdin et --password-env sont mutuellement exclusives."
        )

    if password_stdin:
        raw_password = sys.stdin.readline().rstrip("\r\n")
        if not raw_password:
            raise CommandError("Aucun mot de passe reçu sur stdin.")
        return raw_password

    if password_env:
        env_var_name = password_env.strip()
        if not env_var_name:
            raise CommandError("Le nom de variable d'environnement --password-env est invalide.")
        raw_password = os.environ.get(env_var_name, "")
        if not raw_password:
            raise CommandError(
                f"La variable d'environnement '{env_var_name}' est absente ou vide."
            )
        return raw_password

    first = getpass.getpass("Password: ")
    second = getpass.getpass("Confirm password: ")
    if not first or first != second:
        raise CommandError("Les mots de passe saisis sont vides ou ne correspondent pas.")
    return first


def resolve_os_operator() -> str:
    """Return the current OS operator username safely even inside minimal containers."""
    try:
        operator = getpass.getuser()
        if operator:
            return operator
    except (KeyError, OSError):
        pass
    return os.environ.get("USER") or os.environ.get("USERNAME") or "unknown"


def lock_super_admin_role_or_fail() -> Role:
    """Lock the seeded internal_super_admin Role row inside an active transaction."""
    role = (
        Role.objects.select_for_update()
        .filter(
            code=INTERNAL_SUPER_ADMIN_CODE,
            scope=RBACScope.INTERNAL,
            company__isnull=True,
        )
        .first()
    )
    if role is None:
        raise CommandError(
            "Le rôle système 'internal_super_admin' est introuvable. "
            "Exécutez le seed des permissions/rôles internes avant cette commande."
        )
    return role
