"""Services MFA autoritaires sur PostgreSQL, consommation de challenges et blocage (§3.4–§3.6)."""

import math
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

from django.db import connection, transaction
from django.utils import timezone

from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.users.exceptions import (
    InvalidCredentialsError,
    InvalidMFACodeError,
    MFAAlreadyEnabledError,
    MFALockedError,
    MFAMandatoryCannotDisableError,
    MFANotEnabledError,
    MFANotPendingError,
    PreAuthAlreadyUsedError,
    PreAuthExpiredError,
    PreAuthInvalidError,
    SessionInvalidError,
)
from apps.users.models import (
    ConsumedMFAChallenge,
    MFAChallengePurpose,
    MFAMethod,
    MFAStatus,
    RecoveryCode,
    User,
    UserMFA,
)
from apps.users.services.mfa_crypto import (
    MFA_TOTP_ISSUER,
    RECOVERY_CODE_COUNT,
    build_provisioning_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_recovery_code,
    verify_recovery_code,
    verify_totp_code_with_timestep,
)
from apps.users.services.mfa_policy import is_mfa_mandatory_for_user
from apps.users.services.preauth import (
    PreAuthChallengeData,
    delete_preauth_challenge_best_effort,
    increment_preauth_attempts_best_effort,
)
from apps.users.services.sessions import is_session_hash_valid
from apps.users.tasks import send_mfa_disabled_alert_email

MFA_MAX_FAILED_ATTEMPTS = 5
MFA_LOCKOUT_DURATION = timedelta(minutes=15)


@dataclass(frozen=True)
class EnrollMFAResult:
    """Secret d'enrôlement TOTP à usage unique et URI otpauth retournés à l'appelant."""

    secret: str
    provisioning_uri: str
    issuer: str = MFA_TOTP_ISSUER

    def __repr__(self) -> str:
        return "EnrollMFAResult(secret='[REDACTED]', provisioning_uri='[REDACTED]')"


@dataclass(frozen=True)
class ConfirmMFAResult:
    """Résultat validé d'activation MFA avec codes de récupération en clair à usage unique."""

    user: User
    recovery_codes: list[str]
    is_preauth: bool

    def __repr__(self) -> str:
        return (
            f"ConfirmMFAResult(user_id={self.user.id!r}, "
            f"is_preauth={self.is_preauth}, recovery_codes='[REDACTED]')"
        )


@dataclass(frozen=True)
class VerifyMFAResult:
    """Résultat validé de vérification MFA prêt pour l'ouverture de session post-commit."""

    user: User
    used_recovery_code: bool


@dataclass(frozen=True)
class _FailureOutcome:
    """Marqueur interne renvoyé de transaction.atomic() pour valider PG avant l'exception."""

    locked: bool
    retry_after: int = 0


def consume_mfa_challenge(
    *,
    challenge_hash: str,
    user: User,
    purpose: str,
    consumed_at: datetime,
    expires_at: datetime,
) -> bool:
    """Consomme durablement un challenge MFA pré-auth dans PostgreSQL (§3.4.A).

    Retourne True lorsqu'une nouvelle ligne est insérée, False en cas de conflit
    UNIQUE(challenge_hash). Les violations NOT NULL et CHECK lèvent toujours
    IntegrityError même si challenge_hash existe déjà ; une FK user_id invalide
    lève IntegrityError lorsque challenge_hash est nouveau.
    """
    table = connection.ops.quote_name(ConsumedMFAChallenge._meta.db_table)
    pk_param = ConsumedMFAChallenge._meta.pk.get_db_prep_save(
        uuid.uuid4(), connection=connection
    )
    user_id_param = ConsumedMFAChallenge._meta.get_field("user").get_db_prep_save(
        user.pk, connection=connection
    )
    consumed_at_param = ConsumedMFAChallenge._meta.get_field("consumed_at").get_db_prep_save(
        consumed_at, connection=connection
    )
    expires_at_param = ConsumedMFAChallenge._meta.get_field("expires_at").get_db_prep_save(
        expires_at, connection=connection
    )
    sql = (
        f"INSERT INTO {table} "
        "(id, challenge_hash, user_id, purpose, consumed_at, expires_at) "
        "VALUES (%s, %s, %s, %s, %s, %s) "
        "ON CONFLICT (challenge_hash) DO NOTHING "
        "RETURNING id"
    )
    with connection.cursor() as cursor:
        cursor.execute(
            sql,
            [
                pk_param,
                challenge_hash,
                user_id_param,
                purpose,
                consumed_at_param,
                expires_at_param,
            ],
        )
        return cursor.fetchone() is not None


def _lock_user(user_id: uuid.UUID) -> User:
    """Acquiert le verrou de ligne canonique sur User."""
    return User.objects.select_for_update().get(pk=user_id)


def _lock_user_mfa(user: User) -> UserMFA | None:
    """Acquiert le verrou de ligne canonique sur UserMFA après User."""
    return UserMFA.objects.select_for_update().filter(user=user).first()


def _validate_preauth_under_lock(
    locked_user: User,
    challenge: PreAuthChallengeData,
    *,
    expected_purpose: str,
    now: datetime,
) -> datetime:
    """Revalide un challenge pré-auth par rapport à l'état PostgreSQL verrouillé (§3.4.C)."""
    if challenge.purpose != expected_purpose:
        raise PreAuthInvalidError()
    if not locked_user.is_active or str(locked_user.session_nonce) != challenge.session_nonce:
        raise PreAuthInvalidError()

    expires_at = datetime.fromtimestamp(challenge.expires_at, tz=UTC)
    if expires_at <= now:
        raise PreAuthExpiredError()
    if ConsumedMFAChallenge.objects.filter(challenge_hash=challenge.challenge_hash).exists():
        raise PreAuthAlreadyUsedError()
    return expires_at


def _validate_session_under_lock(locked_user: User, session_hash: str | None) -> None:
    """Revalide l'utilisateur actif et le hash de session après verrouillage de User."""
    if not locked_user.is_active or not is_session_hash_valid(locked_user, session_hash):
        raise SessionInvalidError()


def _enforce_or_reset_lockout(user_mfa: UserMFA, *, now: datetime) -> None:
    """Rejette les blocages actifs sans les prolonger ; remet à zéro les blocages expirés."""
    if user_mfa.locked_until is None:
        return
    if user_mfa.locked_until > now:
        retry_after = max(1, math.ceil((user_mfa.locked_until - now).total_seconds()))
        raise MFALockedError(retry_after=retry_after, clear_preauth_cookie=False)

    user_mfa.failed_attempts = 0
    user_mfa.locked_until = None
    user_mfa.save(update_fields=["failed_attempts", "locked_until", "updated_at"])


def _persist_failed_attempt_in_tx(
    *,
    locked_user: User,
    user_mfa: UserMFA,
    now: datetime,
    challenge: PreAuthChallengeData | None,
    expires_at: datetime | None,
    failure_audit_action: str,
    request_meta: dict[str, str | None],
) -> _FailureOutcome:
    """Persiste failed_attempts / blocage + AuditLog dans la transaction PG active (§3.4.B)."""
    user_mfa.failed_attempts += 1
    if user_mfa.failed_attempts >= MFA_MAX_FAILED_ATTEMPTS:
        user_mfa.locked_until = now + MFA_LOCKOUT_DURATION
        user_mfa.save(update_fields=["failed_attempts", "locked_until", "updated_at"])
        if challenge is not None and expires_at is not None:
            consume_mfa_challenge(
                challenge_hash=challenge.challenge_hash,
                user=locked_user,
                purpose=challenge.purpose,
                consumed_at=now,
                expires_at=expires_at,
            )
        record_audit_event(
            action=AuditAction.MFA_LOCKED,
            actor_type=AuditActorType.USER,
            actor_user=locked_user,
            outcome=AuditOutcome.DENIED,
            metadata={"failed_attempts": user_mfa.failed_attempts},
            **request_meta,
        )
        return _FailureOutcome(
            locked=True,
            retry_after=int(MFA_LOCKOUT_DURATION.total_seconds()),
        )

    user_mfa.locked_until = None
    user_mfa.save(update_fields=["failed_attempts", "locked_until", "updated_at"])
    record_audit_event(
        action=failure_audit_action,
        actor_type=AuditActorType.USER,
        actor_user=locked_user,
        outcome=AuditOutcome.FAILURE,
        metadata={"failed_attempts": user_mfa.failed_attempts},
        **request_meta,
    )
    return _FailureOutcome(locked=False)


def _finalize_failure_after_commit(
    *,
    outcome: _FailureOutcome,
    challenge: PreAuthChallengeData | None,
    redis_client: Any = None,
) -> None:
    """Applique les mises à jour Redis best-effort après COMMIT PG puis lève l'exception MFA."""
    if outcome.locked:
        if challenge is not None:
            delete_preauth_challenge_best_effort(
                challenge.challenge_hash,
                redis_client=redis_client,
            )
        raise MFALockedError(
            retry_after=outcome.retry_after,
            clear_preauth_cookie=(challenge is not None),
        )

    if challenge is not None:
        increment_preauth_attempts_best_effort(
            challenge.challenge_hash,
            max_attempts=MFA_MAX_FAILED_ATTEMPTS,
            redis_client=redis_client,
        )
    raise InvalidMFACodeError()


def _replace_recovery_codes(user: User) -> list[str]:
    """Supprime les anciens codes de récupération et persiste 10 nouveaux codes hachés."""
    raw_codes = generate_recovery_codes(RECOVERY_CODE_COUNT)
    RecoveryCode.objects.filter(user=user).delete()
    RecoveryCode.objects.bulk_create(
        [RecoveryCode(user=user, code_hash=hash_recovery_code(code)) for code in raw_codes]
    )
    return raw_codes


def _match_unused_recovery_code(user: User, raw_code: str) -> RecoveryCode | None:
    """Verrouille les codes de récupération non utilisés par id croissant et cherche un match."""
    unused_codes = list(
        RecoveryCode.objects.select_for_update()
        .filter(user=user, used_at__isnull=True)
        .order_by("id")
    )
    for item in unused_codes:
        if verify_recovery_code(raw_code, item.code_hash):
            return item
    return None


def enroll_mfa(
    *,
    user_id: uuid.UUID,
    challenge: PreAuthChallengeData | None,
    session_hash: str | None,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> EnrollMFAResult:
    """Crée ou remplace un enrôlement TOTP en attente sans consommer le challenge pré-auth."""
    current_time = now or timezone.now()
    raw_secret = generate_totp_secret()
    encrypted_secret = encrypt_totp_secret(raw_secret)

    with transaction.atomic():
        locked_user = _lock_user(user_id)
        user_mfa = _lock_user_mfa(locked_user)

        if challenge is not None:
            _validate_preauth_under_lock(
                locked_user,
                challenge,
                expected_purpose=MFAChallengePurpose.MFA_ENROLLMENT,
                now=current_time,
            )
        else:
            _validate_session_under_lock(locked_user, session_hash)

        if user_mfa is not None:
            _enforce_or_reset_lockout(user_mfa, now=current_time)
            if user_mfa.status == MFAStatus.ENABLED:
                raise MFAAlreadyEnabledError()
            user_mfa.method = MFAMethod.TOTP
            user_mfa.status = MFAStatus.PENDING
            user_mfa.secret_encrypted = encrypted_secret
            user_mfa.confirmed_at = None
            user_mfa.save(
                update_fields=[
                    "method",
                    "status",
                    "secret_encrypted",
                    "confirmed_at",
                    "updated_at",
                ]
            )
        else:
            UserMFA.objects.create(
                user=locked_user,
                method=MFAMethod.TOTP,
                status=MFAStatus.PENDING,
                secret_encrypted=encrypted_secret,
            )

        record_audit_event(
            action=AuditAction.MFA_ENROLL_STARTED,
            actor_type=AuditActorType.USER,
            actor_user=locked_user,
            outcome=AuditOutcome.SUCCESS,
            metadata={"mode": "preauth" if challenge is not None else "session"},
            **request_meta,
        )
        provisioning_uri = build_provisioning_uri(secret=raw_secret, email=locked_user.email)

    return EnrollMFAResult(secret=raw_secret, provisioning_uri=provisioning_uri)


def confirm_mfa(
    *,
    user_id: uuid.UUID,
    totp_code: str,
    challenge: PreAuthChallengeData | None,
    session_hash: str | None,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
    redis_client: Any = None,
) -> ConfirmMFAResult:
    """Confirme l'enrôlement TOTP en attente, active la MFA et génère 10 codes de récupération."""
    current_time = now or timezone.now()
    failure_outcome: _FailureOutcome | None = None
    confirmed_user: User | None = None
    recovery_codes: list[str] = []

    with transaction.atomic():
        locked_user = _lock_user(user_id)
        user_mfa = _lock_user_mfa(locked_user)
        expires_at: datetime | None = None

        if challenge is not None:
            expires_at = _validate_preauth_under_lock(
                locked_user,
                challenge,
                expected_purpose=MFAChallengePurpose.MFA_ENROLLMENT,
                now=current_time,
            )
        else:
            _validate_session_under_lock(locked_user, session_hash)

        if user_mfa is None:
            raise MFANotPendingError()
        if user_mfa.status == MFAStatus.ENABLED:
            raise MFAAlreadyEnabledError()
        if user_mfa.status != MFAStatus.PENDING:
            raise MFANotPendingError()

        _enforce_or_reset_lockout(user_mfa, now=current_time)
        secret = decrypt_totp_secret(user_mfa.secret_encrypted)
        matched_timestep = verify_totp_code_with_timestep(
            secret=secret,
            code=totp_code,
            now=current_time,
            last_used_timestep=user_mfa.last_used_timestep,
        )

        if matched_timestep is None:
            failure_outcome = _persist_failed_attempt_in_tx(
                locked_user=locked_user,
                user_mfa=user_mfa,
                now=current_time,
                challenge=challenge,
                expires_at=expires_at,
                failure_audit_action=AuditAction.MFA_ENROLLED,
                request_meta=request_meta,
            )
        else:
            if challenge is not None and expires_at is not None:
                consumed = consume_mfa_challenge(
                    challenge_hash=challenge.challenge_hash,
                    user=locked_user,
                    purpose=challenge.purpose,
                    consumed_at=current_time,
                    expires_at=expires_at,
                )
                if not consumed:
                    raise PreAuthAlreadyUsedError()

            user_mfa.status = MFAStatus.ENABLED
            user_mfa.confirmed_at = current_time
            user_mfa.last_used_timestep = matched_timestep
            user_mfa.failed_attempts = 0
            user_mfa.locked_until = None
            user_mfa.save(
                update_fields=[
                    "status",
                    "confirmed_at",
                    "last_used_timestep",
                    "failed_attempts",
                    "locked_until",
                    "updated_at",
                ]
            )
            recovery_codes = _replace_recovery_codes(locked_user)

            # L'activation volontaire tourne session_nonce pour invalider les autres appareils.
            if challenge is None:
                locked_user.session_nonce = uuid.uuid4()
                locked_user.save(update_fields=["session_nonce"])

            record_audit_event(
                action=AuditAction.MFA_ENROLLED,
                actor_type=AuditActorType.USER,
                actor_user=locked_user,
                outcome=AuditOutcome.SUCCESS,
                metadata={
                    "mode": "preauth" if challenge is not None else "session",
                    "recovery_codes_generated": len(recovery_codes),
                },
                **request_meta,
            )
            confirmed_user = locked_user

    if failure_outcome is not None:
        _finalize_failure_after_commit(
            outcome=failure_outcome,
            challenge=challenge,
            redis_client=redis_client,
        )

    if challenge is not None:
        delete_preauth_challenge_best_effort(
            challenge.challenge_hash,
            redis_client=redis_client,
        )

    assert confirmed_user is not None
    return ConfirmMFAResult(
        user=confirmed_user,
        recovery_codes=recovery_codes,
        is_preauth=(challenge is not None),
    )


def verify_mfa(
    *,
    user_id: uuid.UUID,
    totp_code: str | None,
    recovery_code: str | None,
    challenge: PreAuthChallengeData,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
    redis_client: Any = None,
) -> VerifyMFAResult:
    """Vérifie un code TOTP ou de récupération pour un challenge pré-auth mfa_verify (§3.4.C)."""
    current_time = now or timezone.now()
    failure_outcome: _FailureOutcome | None = None
    verified_user: User | None = None
    used_recovery = bool(recovery_code)

    with transaction.atomic():
        locked_user = _lock_user(user_id)
        user_mfa = _lock_user_mfa(locked_user)
        expires_at = _validate_preauth_under_lock(
            locked_user,
            challenge,
            expected_purpose=MFAChallengePurpose.MFA_VERIFY,
            now=current_time,
        )

        if user_mfa is None or user_mfa.status != MFAStatus.ENABLED:
            raise MFANotEnabledError()

        _enforce_or_reset_lockout(user_mfa, now=current_time)

        matched_timestep: int | None = None
        matched_recovery: RecoveryCode | None = None
        if totp_code:
            secret = decrypt_totp_secret(user_mfa.secret_encrypted)
            matched_timestep = verify_totp_code_with_timestep(
                secret=secret,
                code=totp_code,
                now=current_time,
                last_used_timestep=user_mfa.last_used_timestep,
            )
        elif recovery_code:
            matched_recovery = _match_unused_recovery_code(locked_user, recovery_code)

        if matched_timestep is None and matched_recovery is None:
            failure_outcome = _persist_failed_attempt_in_tx(
                locked_user=locked_user,
                user_mfa=user_mfa,
                now=current_time,
                challenge=challenge,
                expires_at=expires_at,
                failure_audit_action=(
                    AuditAction.MFA_RECOVERY_USED if used_recovery else AuditAction.MFA_VERIFIED
                ),
                request_meta=request_meta,
            )
        else:
            consumed = consume_mfa_challenge(
                challenge_hash=challenge.challenge_hash,
                user=locked_user,
                purpose=challenge.purpose,
                consumed_at=current_time,
                expires_at=expires_at,
            )
            if not consumed:
                raise PreAuthAlreadyUsedError()

            user_mfa.failed_attempts = 0
            user_mfa.locked_until = None
            update_fields = ["failed_attempts", "locked_until", "updated_at"]
            if matched_timestep is not None:
                user_mfa.last_used_timestep = matched_timestep
                update_fields.append("last_used_timestep")
            user_mfa.save(update_fields=update_fields)

            if matched_recovery is not None:
                matched_recovery.used_at = current_time
                matched_recovery.save(update_fields=["used_at"])

            record_audit_event(
                action=(
                    AuditAction.MFA_RECOVERY_USED
                    if matched_recovery is not None
                    else AuditAction.MFA_VERIFIED
                ),
                actor_type=AuditActorType.USER,
                actor_user=locked_user,
                outcome=AuditOutcome.SUCCESS,
                metadata={"method": "recovery" if matched_recovery is not None else "totp"},
                **request_meta,
            )
            verified_user = locked_user

    if failure_outcome is not None:
        _finalize_failure_after_commit(
            outcome=failure_outcome,
            challenge=challenge,
            redis_client=redis_client,
        )

    delete_preauth_challenge_best_effort(
        challenge.challenge_hash,
        redis_client=redis_client,
    )
    assert verified_user is not None
    return VerifyMFAResult(user=verified_user, used_recovery_code=used_recovery)


def logout_preauth_challenge(
    *,
    challenge: PreAuthChallengeData,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
    redis_client: Any = None,
) -> bool:
    """Consomme de manière idempotente un challenge pré-auth avec un seul AuditLog (§3.4)."""
    current_time = now or timezone.now()
    expires_at = datetime.fromtimestamp(challenge.expires_at, tz=UTC)
    consumed = False

    with transaction.atomic():
        locked_user = User.objects.select_for_update().filter(pk=challenge.user_id).first()
        if locked_user is not None and expires_at > current_time:
            consumed = consume_mfa_challenge(
                challenge_hash=challenge.challenge_hash,
                user=locked_user,
                purpose=challenge.purpose,
                consumed_at=current_time,
                expires_at=expires_at,
            )
            if consumed:
                record_audit_event(
                    action=AuditAction.AUTH_PREAUTH_LOGOUT,
                    actor_type=AuditActorType.USER,
                    actor_user=locked_user,
                    outcome=AuditOutcome.SUCCESS,
                    metadata={"purpose": challenge.purpose},
                    **request_meta,
                )

    delete_preauth_challenge_best_effort(
        challenge.challenge_hash,
        redis_client=redis_client,
    )
    return consumed


def disable_mfa(
    *,
    user_id: uuid.UUID,
    session_hash: str | None,
    current_password: str,
    totp_code: str | None,
    recovery_code: str | None,
    request_meta: dict[str, str | None],
    now: datetime | None = None,
) -> None:
    """Désactive une MFA volontaire après revalidation politique, mot de passe et facteur MFA."""
    current_time = now or timezone.now()
    failure_outcome: _FailureOutcome | None = None

    with transaction.atomic():
        locked_user = _lock_user(user_id)
        user_mfa = _lock_user_mfa(locked_user)
        _validate_session_under_lock(locked_user, session_hash)

        if is_mfa_mandatory_for_user(locked_user):
            raise MFAMandatoryCannotDisableError()

        if user_mfa is None or user_mfa.status != MFAStatus.ENABLED:
            raise MFANotEnabledError()

        _enforce_or_reset_lockout(user_mfa, now=current_time)

        if not locked_user.check_password(current_password):
            raise InvalidCredentialsError()

        matched_timestep: int | None = None
        matched_recovery: RecoveryCode | None = None
        if totp_code:
            secret = decrypt_totp_secret(user_mfa.secret_encrypted)
            matched_timestep = verify_totp_code_with_timestep(
                secret=secret,
                code=totp_code,
                now=current_time,
                last_used_timestep=user_mfa.last_used_timestep,
            )
        elif recovery_code:
            matched_recovery = _match_unused_recovery_code(locked_user, recovery_code)

        if matched_timestep is None and matched_recovery is None:
            failure_outcome = _persist_failed_attempt_in_tx(
                locked_user=locked_user,
                user_mfa=user_mfa,
                now=current_time,
                challenge=None,
                expires_at=None,
                failure_audit_action=AuditAction.MFA_DISABLED,
                request_meta=request_meta,
            )
        else:
            user_mfa.status = MFAStatus.DISABLED
            user_mfa.secret_encrypted = ""
            user_mfa.confirmed_at = None
            user_mfa.failed_attempts = 0
            user_mfa.locked_until = None
            update_fields = [
                "status",
                "secret_encrypted",
                "confirmed_at",
                "failed_attempts",
                "locked_until",
                "updated_at",
            ]
            if matched_timestep is not None:
                user_mfa.last_used_timestep = matched_timestep
                update_fields.append("last_used_timestep")
            user_mfa.save(update_fields=update_fields)

            RecoveryCode.objects.filter(user=locked_user, used_at__isnull=True).update(
                used_at=current_time
            )
            locked_user.session_nonce = uuid.uuid4()
            locked_user.save(update_fields=["session_nonce"])

            record_audit_event(
                action=AuditAction.MFA_DISABLED,
                actor_type=AuditActorType.USER,
                actor_user=locked_user,
                outcome=AuditOutcome.SUCCESS,
                metadata={"method": "recovery" if matched_recovery is not None else "totp"},
                **request_meta,
            )
            user_id_str = str(locked_user.id)
            transaction.on_commit(lambda: send_mfa_disabled_alert_email.delay(user_id_str))

    if failure_outcome is not None:
        _finalize_failure_after_commit(outcome=failure_outcome, challenge=None)
