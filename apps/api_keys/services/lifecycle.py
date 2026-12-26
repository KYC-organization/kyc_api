"""Services transactionnels de cycle de vie des clés API B2B (création, rotation, révocation)."""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.conf import settings
from django.db import IntegrityError, transaction
from django.db.models import Exists, OuterRef, QuerySet
from django.utils import timezone

from apps.api_keys.exceptions import (
    APIKeyAlreadyInactiveError,
    APIKeyAlreadyRotatedError,
    APIKeyGraceLimitExceededError,
    APIKeyLimitExceededError,
    APIKeyNotFoundError,
    APIKeyOperationForbiddenError,
    APIKeyPrefixGenerationError,
    ConflictingExpirationParametersError,
    InvalidAPIKeyParametersError,
)
from apps.api_keys.models import (
    LIVE_MAX_TTL_DAYS,
    SANDBOX_MAX_TTL_DAYS,
    APIKey,
    APIKeyEnvironment,
    APIKeyScope,
    APIKeyScopeAssignment,
    APIKeyStatus,
)
from apps.api_keys.services.crypto import (
    MAX_PREFIX_GENERATION_ATTEMPTS,
    compute_api_key_hash,
    generate_api_key_material,
    get_active_pepper_version,
)
from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.models import Company, CompanyStatus, Membership, MembershipStatus
from apps.users.models import User
from config.settings.validators import validate_positive_int_setting

PostLockGuard = Callable[[Company, User], None]

DEFAULT_GRACE_PERIOD_HOURS = 24
MAX_GRACE_PERIOD_HOURS = 168
DEFAULT_MAX_ACTIVE_API_KEYS_PER_ENV = 3

MAX_TTL_DAYS_BY_ENVIRONMENT: dict[str, int] = {
    APIKeyEnvironment.SANDBOX: SANDBOX_MAX_TTL_DAYS,
    APIKeyEnvironment.LIVE: LIVE_MAX_TTL_DAYS,
}


@dataclass(frozen=True)
class AuditRequestContext:
    """Métadonnées optionnelles de requête HTTP transmises à AuditLog sans couplage DRF."""

    ip_address: str | None = None
    user_agent: str = ""
    request_id: str = ""


@dataclass(frozen=True)
class APIKeyCreationResult:
    """Résultat retourné une fois à la création de clé API ; raw_key est masqué dans repr."""

    api_key: APIKey
    raw_key: str

    def __repr__(self) -> str:
        return f"APIKeyCreationResult(api_key={self.api_key!r}, raw_key='[REDACTED]')"


@dataclass(frozen=True)
class APIKeyRotationResult:
    """Résultat retourné une fois à la rotation de clé API ; raw_key est masqué dans repr."""

    new_key: APIKey
    old_key: APIKey
    raw_key: str

    def __repr__(self) -> str:
        return (
            f"APIKeyRotationResult(new_key={self.new_key!r}, "
            f"old_key={self.old_key!r}, raw_key='[REDACTED]')"
        )


def _is_strict_int(value: object) -> bool:
    """Retourne True uniquement pour les entiers, à l'exclusion des booléens."""
    return isinstance(value, int) and not isinstance(value, bool)


def _get_max_ttl_days(environment: str) -> int:
    """Retourne la durée de vie maximale en jours autorisée pour l'environnement donné."""
    max_ttl = MAX_TTL_DAYS_BY_ENVIRONMENT.get(environment)
    if max_ttl is None:
        raise InvalidAPIKeyParametersError(f"Unsupported API key environment: {environment!r}.")
    return max_ttl


def _validate_company_allows_create_or_rotate(company: Company, environment: str) -> None:
    """Applique les règles §7.2/§8 de statut d'entreprise pour création et rotation."""
    if company.status == CompanyStatus.PENDING_VALIDATION:
        raise APIKeyOperationForbiddenError(
            "API keys cannot be created or rotated while company validation is pending.",
            code="COMPANY_PENDING_VALIDATION",
        )
    if company.status == CompanyStatus.SUSPENDED:
        raise APIKeyOperationForbiddenError(
            "API keys cannot be created or rotated while the company is suspended.",
            code="COMPANY_SUSPENDED",
        )
    if company.status == CompanyStatus.CLOSED:
        raise APIKeyOperationForbiddenError(
            "API keys cannot be created or rotated on a closed company.",
            code="COMPANY_CLOSED",
        )
    if company.status == CompanyStatus.SANDBOX and environment != APIKeyEnvironment.SANDBOX:
        raise APIKeyOperationForbiddenError(
            "Live API keys require an active production company.",
            code="LIVE_KEYS_FORBIDDEN_IN_SANDBOX",
        )
    if company.status not in (CompanyStatus.SANDBOX, CompanyStatus.ACTIVE):
        raise APIKeyOperationForbiddenError(
            f"Company status {company.status!r} does not allow API key management.",
        )


def _validate_company_allows_revoke(company: Company, actor: User) -> None:
    """Applique les règles §7.2/§8 de statut pour la révocation (y compris Owner suspendu)."""
    if company.status == CompanyStatus.PENDING_VALIDATION:
        raise APIKeyOperationForbiddenError(
            "API keys cannot be revoked while company validation is pending.",
            code="COMPANY_PENDING_VALIDATION",
        )
    if company.status == CompanyStatus.CLOSED:
        raise APIKeyOperationForbiddenError(
            "API keys cannot be revoked on a closed company.",
            code="COMPANY_CLOSED",
        )
    if company.status == CompanyStatus.SUSPENDED:
        is_active_owner = Membership.objects.filter(
            user=actor,
            company=company,
            status=MembershipStatus.ACTIVE,
            role__code="owner",
        ).exists()
        if not is_active_owner:
            raise APIKeyOperationForbiddenError(
                "Only an active company Owner may revoke API keys while suspended.",
                code="OWNER_REQUIRED_FOR_SUSPENDED_REVOKE",
            )
        return
    if company.status not in (CompanyStatus.SANDBOX, CompanyStatus.ACTIVE):
        raise APIKeyOperationForbiddenError(
            f"Company status {company.status!r} does not allow API key revocation.",
        )


def _validate_ttl_days(ttl_days: int, *, max_ttl_days: int) -> int:
    """Valide une durée de vie entière par rapport aux bornes de l'environnement."""
    if not _is_strict_int(ttl_days) or ttl_days < 1 or ttl_days > max_ttl_days:
        raise InvalidAPIKeyParametersError(
            f"ttl_days must be an integer between 1 and {max_ttl_days}."
        )
    return ttl_days


def _validate_expires_at(
    expires_at: datetime,
    *,
    now: datetime,
    max_ttl_days: int,
) -> datetime:
    """Valide un horodatage d'expiration avec fuseau horaire selon les bornes d'environnement."""
    if not isinstance(expires_at, datetime) or timezone.is_naive(expires_at):
        raise InvalidAPIKeyParametersError("expires_at must be a timezone-aware datetime.")
    max_expires_at = now + timedelta(days=max_ttl_days)
    if expires_at <= now or expires_at > max_expires_at:
        raise InvalidAPIKeyParametersError(
            f"expires_at must be strictly in the future and at most {max_ttl_days} days ahead."
        )
    return expires_at


def _resolve_creation_expiration(
    *,
    environment: str,
    now: datetime,
    ttl_days: int | None,
    expires_at: datetime | None,
) -> tuple[int, datetime]:
    """Résout (default_ttl_days, expires_at) pour une nouvelle clé API."""
    if ttl_days is not None and expires_at is not None:
        raise ConflictingExpirationParametersError(
            "Specify either ttl_days or expires_at, not both."
        )
    max_ttl_days = _get_max_ttl_days(environment)
    if ttl_days is not None:
        valid_ttl = _validate_ttl_days(ttl_days, max_ttl_days=max_ttl_days)
        return valid_ttl, now + timedelta(days=valid_ttl)
    if expires_at is not None:
        valid_expires = _validate_expires_at(expires_at, now=now, max_ttl_days=max_ttl_days)
        return max_ttl_days, valid_expires
    return max_ttl_days, now + timedelta(days=max_ttl_days)


def _resolve_rotation_expiration(
    *,
    old_key: APIKey,
    now: datetime,
    new_ttl_days: int | None,
    new_expires_at: datetime | None,
) -> tuple[int, datetime]:
    """Résout (default_ttl_days, expires_at) pour une rotation de clé API selon la matrice §8."""
    if new_ttl_days is not None and new_expires_at is not None:
        raise ConflictingExpirationParametersError(
            "Specify either new_ttl_days or new_expires_at, not both."
        )
    max_ttl_days = _get_max_ttl_days(old_key.environment)
    if new_ttl_days is not None:
        valid_ttl = _validate_ttl_days(new_ttl_days, max_ttl_days=max_ttl_days)
        return valid_ttl, now + timedelta(days=valid_ttl)
    if new_expires_at is not None:
        valid_expires = _validate_expires_at(new_expires_at, now=now, max_ttl_days=max_ttl_days)
        return old_key.default_ttl_days, valid_expires
    return old_key.default_ttl_days, now + timedelta(days=old_key.default_ttl_days)


def _validate_grace_period_hours(grace_period_hours: int) -> int:
    """Valide grace_period_hours dans l'intervalle [0, 168]."""
    if (
        not _is_strict_int(grace_period_hours)
        or grace_period_hours < 0
        or grace_period_hours > MAX_GRACE_PERIOD_HOURS
    ):
        raise InvalidAPIKeyParametersError(
            f"grace_period_hours must be an integer between 0 and {MAX_GRACE_PERIOD_HOURS}."
        )
    return grace_period_hours


def _resolve_active_scopes(scope_codes: Sequence[str]) -> list[APIKeyScope]:
    """Récupère et valide une liste non vide de scopes APIKeyScope actifs par code."""
    normalized_codes = sorted({code.strip() for code in scope_codes if isinstance(code, str)})
    if not normalized_codes:
        raise InvalidAPIKeyParametersError("At least one active API key scope is required.")

    scopes = list(
        APIKeyScope.objects.filter(code__in=normalized_codes, is_active=True).order_by("code")
    )
    if len(scopes) != len(normalized_codes):
        found_codes = {scope.code for scope in scopes}
        missing = [code for code in normalized_codes if code not in found_codes]
        raise InvalidAPIKeyParametersError(
            f"Unknown or inactive API key scopes: {', '.join(missing)}."
        )
    return scopes


def _is_prefix_collision_error(exc: IntegrityError) -> bool:
    """Retourne True si une IntegrityError provient de la contrainte uq_api_key_prefix."""
    cause = getattr(exc, "__cause__", None)
    diag = getattr(cause, "diag", None)
    if diag is not None and getattr(diag, "constraint_name", None) == "uq_api_key_prefix":
        return True
    return "uq_api_key_prefix" in str(exc)


def _create_persisted_api_key_with_retry(
    *,
    company: Company,
    created_by: User,
    name: str,
    environment: str,
    default_ttl_days: int,
    expires_at: datetime,
    created_at: datetime,
    rotated_from: APIKey | None = None,
) -> tuple[APIKey, str]:
    """Persiste une nouvelle APIKey avec tentatives bornées par savepoint si collision préfixe."""
    pepper_version = get_active_pepper_version()
    for _ in range(MAX_PREFIX_GENERATION_ATTEMPTS):
        material = generate_api_key_material(environment)
        key_hash = compute_api_key_hash(material.raw_key, pepper_version=pepper_version)
        try:
            with transaction.atomic():
                api_key = APIKey.objects.create(
                    company=company,
                    created_by=created_by,
                    rotated_from=rotated_from,
                    name=name,
                    environment=environment,
                    prefix=material.prefix,
                    key_hash=key_hash,
                    pepper_version=pepper_version,
                    default_ttl_days=default_ttl_days,
                    expires_at=expires_at,
                    status=APIKeyStatus.ACTIVE,
                    created_at=created_at,
                )
            return api_key, material.raw_key
        except IntegrityError as exc:
            if not _is_prefix_collision_error(exc):
                raise
    raise APIKeyPrefixGenerationError(
        "Unable to generate a unique API key prefix after maximum retry attempts."
    )


def _lock_company_and_actor(
    *,
    company: Company,
    actor: User,
    post_lock_guard: PostLockGuard | None,
) -> tuple[Company, User]:
    """Acquiert les verrous canoniques §3.7 (Company -> User) et appelle le garde optionnel."""
    locked_company = Company.objects.select_for_update().get(pk=company.pk)
    locked_user = User.objects.select_for_update().get(pk=actor.pk)
    if post_lock_guard is not None:
        post_lock_guard(locked_company, locked_user)
    return locked_company, locked_user


def _lock_company_api_key(company: Company, api_key: APIKey) -> APIKey:
    """Verrouille une APIKey strictement rattachée à la Company verrouillée."""
    try:
        return APIKey.objects.select_for_update().get(pk=api_key.pk, company=company)
    except APIKey.DoesNotExist as exc:
        raise APIKeyNotFoundError("API key not found in this company.") from exc


def _ensure_api_key_currently_active(api_key: APIKey, *, now: datetime) -> None:
    """Vérifie qu'une clé API est active et non expirée à l'instant donné."""
    if api_key.status != APIKeyStatus.ACTIVE or api_key.expires_at <= now:
        raise APIKeyAlreadyInactiveError("API key is already revoked or expired.")


def _get_max_active_api_keys_per_env() -> int:
    """Retourne le plafond validé de clés API actives principales par environnement."""
    raw_limit = getattr(
        settings,
        "API_KEY_MAX_ACTIVE_PER_ENV",
        DEFAULT_MAX_ACTIVE_API_KEYS_PER_ENV,
    )
    return validate_positive_int_setting(
        raw_limit,
        setting_name="API_KEY_MAX_ACTIVE_PER_ENV",
    )


def _active_env_keys_queryset(
    *,
    company: Company,
    environment: str,
    now: datetime,
) -> QuerySet[APIKey]:
    """Retourne les clés actives d'un environnement annotées selon leur statut de rotation."""
    rotated_child_exists = APIKey.objects.filter(rotated_from_id=OuterRef("pk"))
    return APIKey.objects.filter(
        company=company,
        environment=environment,
        status=APIKeyStatus.ACTIVE,
        expires_at__gt=now,
    ).annotate(_has_rotation=Exists(rotated_child_exists))


def _count_active_primary_api_keys(
    *,
    company: Company,
    environment: str,
    now: datetime,
) -> int:
    """Compte les clés actives principales (hors clés expirées, révoquées ou en grâce)."""
    return (
        _active_env_keys_queryset(company=company, environment=environment, now=now)
        .filter(_has_rotation=False)
        .count()
    )


def _count_active_grace_api_keys(
    *,
    company: Company,
    environment: str,
    now: datetime,
) -> int:
    """Compte les clés actives actuellement en période de grâce après rotation."""
    return (
        _active_env_keys_queryset(company=company, environment=environment, now=now)
        .filter(_has_rotation=True)
        .count()
    )


def _ensure_active_key_quota_available(
    *,
    company: Company,
    environment: str,
    now: datetime,
) -> None:
    """Refuse la création en 409 si le plafond de clés actives principales est atteint."""
    max_active = _get_max_active_api_keys_per_env()
    active_count = _count_active_primary_api_keys(
        company=company,
        environment=environment,
        now=now,
    )
    if active_count >= max_active:
        raise APIKeyLimitExceededError(
            f"Maximum active API keys limit ({max_active}) reached for environment {environment!r}."
        )


def _ensure_api_key_not_already_rotated(api_key: APIKey) -> None:
    """Empêche de re-tourner une ancienne clé déjà remplacée et transitoirement en grâce."""
    if APIKey.objects.filter(rotated_from_id=api_key.pk).exists():
        raise APIKeyAlreadyRotatedError(
            "API key has already been rotated and is in its grace period."
        )


def _ensure_grace_key_quota_available(
    *,
    company: Company,
    environment: str,
    now: datetime,
    grace_period_hours: int,
) -> None:
    """Plafonne le nombre de clés actives en période de grâce pour éviter l'empilement."""
    if grace_period_hours == 0:
        return

    max_grace = _get_max_active_api_keys_per_env()
    grace_count = _count_active_grace_api_keys(
        company=company,
        environment=environment,
        now=now,
    )
    if grace_count >= max_grace:
        raise APIKeyGraceLimitExceededError(
            f"Maximum active grace API keys limit ({max_grace}) reached "
            f"for environment {environment!r}."
        )


def create_api_key(
    *,
    company: Company,
    actor: User,
    name: str,
    environment: str,
    scope_codes: Sequence[str],
    ttl_days: int | None = None,
    expires_at: datetime | None = None,
    now: datetime | None = None,
    post_lock_guard: PostLockGuard | None = None,
    audit_context: AuditRequestContext | None = None,
) -> APIKeyCreationResult:
    """Crée une nouvelle clé API B2B de façon atomique selon l'ordre §3.7 et les règles §8.

    Le ``raw_key`` retourné n'est affiché qu'une seule fois et n'est jamais stocké ni loggé.
    """
    clean_name = name.strip()
    if not clean_name:
        raise InvalidAPIKeyParametersError("API key name cannot be empty.")

    effective_now = now or timezone.now()
    default_ttl_days, resolved_expires_at = _resolve_creation_expiration(
        environment=environment,
        now=effective_now,
        ttl_days=ttl_days,
        expires_at=expires_at,
    )
    scopes = _resolve_active_scopes(scope_codes)
    ctx = audit_context or AuditRequestContext()

    with transaction.atomic():
        locked_company, locked_user = _lock_company_and_actor(
            company=company,
            actor=actor,
            post_lock_guard=post_lock_guard,
        )
        _validate_company_allows_create_or_rotate(locked_company, environment)
        _ensure_active_key_quota_available(
            company=locked_company,
            environment=environment,
            now=effective_now,
        )

        api_key, raw_key = _create_persisted_api_key_with_retry(
            company=locked_company,
            created_by=locked_user,
            name=clean_name,
            environment=environment,
            default_ttl_days=default_ttl_days,
            expires_at=resolved_expires_at,
            created_at=effective_now,
        )
        APIKeyScopeAssignment.objects.bulk_create(
            [APIKeyScopeAssignment(api_key=api_key, scope=scope) for scope in scopes]
        )
        record_audit_event(
            action=AuditAction.API_KEY_CREATED,
            actor_type=AuditActorType.USER,
            outcome=AuditOutcome.SUCCESS,
            actor_user=locked_user,
            company=locked_company,
            target_type="api_key",
            target=api_key,
            metadata={
                "prefix": api_key.prefix,
                "environment": api_key.environment,
                "default_ttl_days": api_key.default_ttl_days,
                "expires_at": api_key.expires_at,
                "scopes": [scope.code for scope in scopes],
            },
            ip_address=ctx.ip_address,
            user_agent=ctx.user_agent,
            request_id=ctx.request_id,
        )
    return APIKeyCreationResult(api_key=api_key, raw_key=raw_key)


def _copy_scope_assignments(
    *,
    old_key: APIKey,
    new_key: APIKey,
) -> list[str]:
    """Verrouille et copie toutes les lignes APIKeyScopeAssignment de old_key vers new_key."""
    existing_assignments = list(
        APIKeyScopeAssignment.objects.select_for_update()
        .select_related("scope")
        .filter(api_key=old_key)
        .order_by("id")
    )
    APIKeyScopeAssignment.objects.bulk_create(
        [
            APIKeyScopeAssignment(api_key=new_key, scope=assignment.scope)
            for assignment in existing_assignments
        ]
    )
    return sorted(assignment.scope.code for assignment in existing_assignments)


def _apply_grace_period_to_old_key(
    *,
    old_key: APIKey,
    actor: User,
    now: datetime,
    grace_period_hours: int,
) -> None:
    """Applique grace_period_hours à old_key (0 = révocation immédiate, expires_at inchangé)."""
    if grace_period_hours == 0:
        old_key.status = APIKeyStatus.REVOKED
        old_key.revoked_at = now
        old_key.revoked_by = actor
        old_key.save(update_fields=["status", "revoked_at", "revoked_by", "updated_at"])
        return

    grace_deadline = now + timedelta(hours=grace_period_hours)
    old_key.expires_at = min(old_key.expires_at, grace_deadline)
    old_key.save(update_fields=["expires_at", "updated_at"])


def rotate_api_key(
    *,
    company: Company,
    actor: User,
    api_key: APIKey,
    grace_period_hours: int = DEFAULT_GRACE_PERIOD_HOURS,
    new_ttl_days: int | None = None,
    new_expires_at: datetime | None = None,
    now: datetime | None = None,
    post_lock_guard: PostLockGuard | None = None,
    audit_context: AuditRequestContext | None = None,
) -> APIKeyRotationResult:
    """Effectue la rotation atomique d'une clé active, copie les scopes et applique la grâce."""
    valid_grace_hours = _validate_grace_period_hours(grace_period_hours)
    if new_ttl_days is not None and new_expires_at is not None:
        raise ConflictingExpirationParametersError(
            "Specify either new_ttl_days or new_expires_at, not both."
        )
    effective_now = now or timezone.now()
    ctx = audit_context or AuditRequestContext()

    with transaction.atomic():
        locked_company, locked_user = _lock_company_and_actor(
            company=company,
            actor=actor,
            post_lock_guard=post_lock_guard,
        )
        locked_old_key = _lock_company_api_key(locked_company, api_key)
        _validate_company_allows_create_or_rotate(locked_company, locked_old_key.environment)
        _ensure_api_key_currently_active(locked_old_key, now=effective_now)
        _ensure_api_key_not_already_rotated(locked_old_key)
        _ensure_grace_key_quota_available(
            company=locked_company,
            environment=locked_old_key.environment,
            now=effective_now,
            grace_period_hours=valid_grace_hours,
        )

        new_default_ttl, resolved_new_expires = _resolve_rotation_expiration(
            old_key=locked_old_key,
            now=effective_now,
            new_ttl_days=new_ttl_days,
            new_expires_at=new_expires_at,
        )
        new_key, raw_key = _create_persisted_api_key_with_retry(
            company=locked_company,
            created_by=locked_user,
            name=locked_old_key.name,
            environment=locked_old_key.environment,
            default_ttl_days=new_default_ttl,
            expires_at=resolved_new_expires,
            created_at=effective_now,
            rotated_from=locked_old_key,
        )
        copied_scopes = _copy_scope_assignments(old_key=locked_old_key, new_key=new_key)
        _apply_grace_period_to_old_key(
            old_key=locked_old_key,
            actor=locked_user,
            now=effective_now,
            grace_period_hours=valid_grace_hours,
        )
        record_audit_event(
            action=AuditAction.API_KEY_ROTATED,
            actor_type=AuditActorType.USER,
            outcome=AuditOutcome.SUCCESS,
            actor_user=locked_user,
            company=locked_company,
            target_type="api_key",
            target=new_key,
            metadata={
                "prefix": new_key.prefix,
                "rotated_from_id": locked_old_key.id,
                "rotated_from_prefix": locked_old_key.prefix,
                "environment": new_key.environment,
                "grace_period_hours": valid_grace_hours,
                "default_ttl_days": new_key.default_ttl_days,
                "expires_at": new_key.expires_at,
                "scopes": copied_scopes,
            },
            ip_address=ctx.ip_address,
            user_agent=ctx.user_agent,
            request_id=ctx.request_id,
        )
    return APIKeyRotationResult(new_key=new_key, old_key=locked_old_key, raw_key=raw_key)


def revoke_api_key(
    *,
    company: Company,
    actor: User,
    api_key: APIKey,
    now: datetime | None = None,
    post_lock_guard: PostLockGuard | None = None,
    audit_context: AuditRequestContext | None = None,
) -> APIKey:
    """Révoque une clé API active (y compris révocation d'urgence par Owner en suspended)."""
    effective_now = now or timezone.now()
    ctx = audit_context or AuditRequestContext()

    with transaction.atomic():
        locked_company, locked_user = _lock_company_and_actor(
            company=company,
            actor=actor,
            post_lock_guard=post_lock_guard,
        )
        _validate_company_allows_revoke(locked_company, locked_user)
        locked_key = _lock_company_api_key(locked_company, api_key)
        _ensure_api_key_currently_active(locked_key, now=effective_now)

        locked_key.status = APIKeyStatus.REVOKED
        locked_key.revoked_at = effective_now
        locked_key.revoked_by = locked_user
        locked_key.save(update_fields=["status", "revoked_at", "revoked_by", "updated_at"])

        record_audit_event(
            action=AuditAction.API_KEY_REVOKED,
            actor_type=AuditActorType.USER,
            outcome=AuditOutcome.SUCCESS,
            actor_user=locked_user,
            company=locked_company,
            target_type="api_key",
            target=locked_key,
            metadata={
                "prefix": locked_key.prefix,
                "environment": locked_key.environment,
                "company_status": locked_company.status,
            },
            ip_address=ctx.ip_address,
            user_agent=ctx.user_agent,
            request_id=ctx.request_id,
        )
    return locked_key


def expire_due_api_keys(
    *,
    now: datetime | None = None,
    batch_size: int = 500,
) -> int:
    """Marque comme expirées les clés API actives échues via SELECT ... FOR UPDATE SKIP LOCKED."""
    if not _is_strict_int(batch_size) or batch_size < 1:
        raise InvalidAPIKeyParametersError("batch_size must be a positive integer.")

    effective_now = now or timezone.now()
    with transaction.atomic():
        due_keys = list(
            APIKey.objects.select_for_update(skip_locked=True)
            .filter(status=APIKeyStatus.ACTIVE, expires_at__lte=effective_now)
            .order_by("id")[:batch_size]
        )
        for key in due_keys:
            key.status = APIKeyStatus.EXPIRED
            key.save(update_fields=["status", "updated_at"])
            record_audit_event(
                action=AuditAction.API_KEY_EXPIRED,
                actor_type=AuditActorType.SYSTEM,
                outcome=AuditOutcome.SUCCESS,
                company=key.company_id,
                target_type="api_key",
                target=key,
                metadata={
                    "prefix": key.prefix,
                    "environment": key.environment,
                    "expires_at": key.expires_at,
                },
            )
    return len(due_keys)


def revoke_all_company_api_keys_in_tx(
    company: Company,
    actor: User,
    now: datetime,
) -> int:
    """Verrouille (id ASC) et révoque toutes les clés API actives de la société en transaction."""
    active_keys = list(
        APIKey.objects.select_for_update()
        .filter(company=company, status=APIKeyStatus.ACTIVE)
        .order_by("id")
    )
    for key in active_keys:
        key.status = APIKeyStatus.REVOKED
        key.revoked_at = now
        key.revoked_by = actor
        key.save(update_fields=["status", "revoked_at", "revoked_by", "updated_at"])
    return len(active_keys)

