"""Services d'inscription, vérification d'email et réinitialisation de mot de passe (§3.6, §7.1)."""

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta

from django.contrib.auth.hashers import Argon2PasswordHasher
from django.contrib.auth.password_validation import validate_password
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import IntegrityError, transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.users.exceptions import InvalidAccountTokenError, PasswordValidationError
from apps.users.models import (
    EmailVerificationToken,
    PasswordResetToken,
    User,
    normalize_email_address,
)
from apps.users.services.auth import get_dummy_argon2_hash, hash_email_for_audit
from apps.users.tasks import send_email_verification_email, send_password_reset_email

EMAIL_VERIFICATION_TTL = timedelta(hours=24)
PASSWORD_RESET_TTL = timedelta(minutes=30)
ACCOUNT_TOKEN_BYTES = 32


def hash_account_token(raw_token: str) -> str:
    """Retourne le condensat hex SHA-256 stocké pour les jetons de vérification/réinitialisation."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def _validate_password_policy(raw_password: str, *, user: User) -> None:
    """Exécute les validateurs de mot de passe Django et convertit en PasswordValidationError."""
    try:
        validate_password(raw_password, user=user)
    except DjangoValidationError as exc:
        raise PasswordValidationError(list(exc.messages)) from exc


def register_user(
    *,
    email: str,
    password: str,
    first_name: str = "",
    last_name: str = "",
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> User | None:
    """Inscrit un utilisateur non vérifié avec anti-énumération et envoi email Celery (§7.1).

    Retourne le nouvel objet User ou ``None`` si l'email est déjà inscrit
    (sans exposer l'existence du compte à l'appelant).
    """
    current_time = now or timezone.now()
    normalized_email = normalize_email_address(email)
    email_sha256 = hash_email_for_audit(normalized_email)

    candidate_user = User(
        email=normalized_email,
        first_name=first_name.strip(),
        last_name=last_name.strip(),
        is_active=True,
        is_email_verified=False,
        is_internal_staff=False,
        is_staff=False,
        is_superuser=False,
    )
    _validate_password_policy(password, user=candidate_user)

    try:
        with transaction.atomic():
            existing = User.objects.select_for_update().filter(email=normalized_email).first()
            if existing is not None:
                Argon2PasswordHasher().verify(password, get_dummy_argon2_hash())
                record_audit_event(
                    action=AuditAction.AUTH_REGISTER,
                    actor_type=AuditActorType.SYSTEM,
                    outcome=AuditOutcome.DENIED,
                    metadata={"email_sha256": email_sha256, "reason": "already_registered"},
                    **request_meta,
                )
                return None

            candidate_user.set_password(password)
            candidate_user.save()

            raw_token = secrets.token_urlsafe(ACCOUNT_TOKEN_BYTES)
            EmailVerificationToken.objects.create(
                user=candidate_user,
                token_hash=hash_account_token(raw_token),
                expires_at=current_time + EMAIL_VERIFICATION_TTL,
            )
            record_audit_event(
                action=AuditAction.AUTH_REGISTER,
                actor_type=AuditActorType.USER,
                actor_user=candidate_user,
                outcome=AuditOutcome.SUCCESS,
                **request_meta,
            )
            user_id_str = str(candidate_user.id)
            transaction.on_commit(
                lambda: send_email_verification_email.delay(user_id_str, raw_token)
            )
            return candidate_user
    except IntegrityError:
        Argon2PasswordHasher().verify(password, get_dummy_argon2_hash())
        return None


def verify_email_token(
    *,
    raw_token: str,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> User:
    """Valide et consomme un EmailVerificationToken à usage unique sous verrous User -> Token."""
    current_time = now or timezone.now()
    cleaned = raw_token.strip()
    if not cleaned:
        raise InvalidAccountTokenError()

    token_hash = hash_account_token(cleaned)
    meta = (
        EmailVerificationToken.objects.filter(token_hash=token_hash)
        .values("id", "user_id")
        .first()
    )
    if meta is None:
        raise InvalidAccountTokenError()

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=meta["user_id"])
        token = EmailVerificationToken.objects.select_for_update().get(pk=meta["id"])

        if (
            not locked_user.is_active
            or token.used_at is not None
            or token.revoked_at is not None
            or token.expires_at <= current_time
        ):
            raise InvalidAccountTokenError()

        token.used_at = current_time
        token.save(update_fields=["used_at"])
        EmailVerificationToken.objects.filter(
            user=locked_user,
            used_at__isnull=True,
            revoked_at__isnull=True,
        ).exclude(pk=token.pk).update(revoked_at=current_time)

        if not locked_user.is_email_verified:
            locked_user.is_email_verified = True
            locked_user.save(update_fields=["is_email_verified"])

        record_audit_event(
            action=AuditAction.AUTH_EMAIL_VERIFIED,
            actor_type=AuditActorType.USER,
            actor_user=locked_user,
            outcome=AuditOutcome.SUCCESS,
            **request_meta,
        )
        return locked_user


def request_password_reset(
    *,
    email: str,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> None:
    """Émet un PasswordResetToken (30 min, usage unique) via Celery avec anti-énumération (§3.6)."""
    current_time = now or timezone.now()
    normalized_email = normalize_email_address(email)
    email_sha256 = hash_email_for_audit(normalized_email)

    with transaction.atomic():
        locked_user = User.objects.select_for_update().filter(email=normalized_email).first()
        if locked_user is None or not locked_user.is_active:
            record_audit_event(
                action=AuditAction.AUTH_PASSWORD_RESET_REQUESTED,
                actor_type=AuditActorType.SYSTEM,
                outcome=AuditOutcome.FAILURE,
                metadata={"email_sha256": email_sha256},
                **request_meta,
            )
            return

        PasswordResetToken.objects.filter(
            user=locked_user,
            used_at__isnull=True,
            revoked_at__isnull=True,
        ).update(revoked_at=current_time)

        raw_token = secrets.token_urlsafe(ACCOUNT_TOKEN_BYTES)
        PasswordResetToken.objects.create(
            user=locked_user,
            token_hash=hash_account_token(raw_token),
            expires_at=current_time + PASSWORD_RESET_TTL,
        )
        record_audit_event(
            action=AuditAction.AUTH_PASSWORD_RESET_REQUESTED,
            actor_type=AuditActorType.USER,
            actor_user=locked_user,
            outcome=AuditOutcome.SUCCESS,
            **request_meta,
        )
        user_id_str = str(locked_user.id)
        transaction.on_commit(lambda: send_password_reset_email.delay(user_id_str, raw_token))


def confirm_password_reset(
    *,
    raw_token: str,
    new_password: str,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> User:
    """Consomme un PasswordResetToken, définit le mot de passe Argon2id et tourne session_nonce."""
    current_time = now or timezone.now()
    cleaned = raw_token.strip()
    if not cleaned:
        raise InvalidAccountTokenError()

    token_hash = hash_account_token(cleaned)
    meta = (
        PasswordResetToken.objects.filter(token_hash=token_hash)
        .values("id", "user_id")
        .first()
    )
    if meta is None:
        raise InvalidAccountTokenError()

    with transaction.atomic():
        locked_user = User.objects.select_for_update().get(pk=meta["user_id"])
        token = PasswordResetToken.objects.select_for_update().get(pk=meta["id"])

        if (
            not locked_user.is_active
            or token.used_at is not None
            or token.revoked_at is not None
            or token.expires_at <= current_time
        ):
            raise InvalidAccountTokenError()

        _validate_password_policy(new_password, user=locked_user)
        locked_user.set_password(new_password)
        locked_user.session_nonce = uuid.uuid4()
        locked_user.password_changed_at = current_time
        locked_user.save(update_fields=["password", "session_nonce", "password_changed_at"])

        token.used_at = current_time
        token.save(update_fields=["used_at"])
        PasswordResetToken.objects.filter(
            user=locked_user,
            used_at__isnull=True,
            revoked_at__isnull=True,
        ).exclude(pk=token.pk).update(revoked_at=current_time)

        record_audit_event(
            action=AuditAction.AUTH_PASSWORD_RESET_COMPLETED,
            actor_type=AuditActorType.USER,
            actor_user=locked_user,
            outcome=AuditOutcome.SUCCESS,
            **request_meta,
        )
        return locked_user
