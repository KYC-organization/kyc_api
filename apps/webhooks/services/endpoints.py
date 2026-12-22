"""Services métier de mutations des endpoints webhook (création, PATCH, rotation, soft-delete)."""

import socket
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.conf import settings
from django.db import transaction
from django.utils import timezone

from apps.api_keys.models import APIKeyEnvironment
from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.models import Company, CompanyStatus
from apps.companies.permissions import PostLockTenantGuard
from apps.users.models import User
from apps.webhooks.exceptions import (
    WebhookLimitError,
    WebhookNotFoundError,
    WebhookValidationError,
)
from apps.webhooks.models import SUPPORTED_WEBHOOK_EVENT_TYPES, WebhookEndpoint
from apps.webhooks.services.crypto import (
    encrypt_webhook_secret,
    generate_webhook_signing_secret,
)
from apps.webhooks.services.ssrf import DNSResolver, resolve_and_validate_webhook_target


@dataclass(frozen=True)
class WebhookEndpointCreateResult:
    """Résultat de création d'un endpoint ; raw_secret est masqué dans repr."""

    endpoint: WebhookEndpoint
    raw_secret: str

    def __repr__(self) -> str:
        return f"WebhookEndpointCreateResult(endpoint={self.endpoint!r}, raw_secret='[REDACTED]')"


@dataclass(frozen=True)
class WebhookSecretRotateResult:
    """Résultat de rotation immédiate du secret ; raw_secret est masqué dans repr."""

    endpoint: WebhookEndpoint
    raw_secret: str
    rotated_at: datetime

    def __repr__(self) -> str:
        return f"WebhookSecretRotateResult(endpoint={self.endpoint!r}, raw_secret='[REDACTED]')"


def _get_max_endpoints_per_env() -> int:
    """Retourne le plafond maximal d'endpoints non supprimés par (company, environment)."""
    return max(1, int(getattr(settings, "WEBHOOK_MAX_ENDPOINTS_PER_ENV", 10)))


def _normalize_subscribed_events(events: list[str]) -> list[str]:
    """Valide et déduplique la liste blanche d'événements abonnés."""
    if not isinstance(events, list) or not events:
        raise WebhookValidationError(
            "Au moins un type d'événement webhook valide est requis.",
            code="INVALID_WEBHOOK_EVENTS",
        )
    normalized: list[str] = []
    seen: set[str] = set()
    for raw_event in events:
        if not isinstance(raw_event, str) or raw_event not in SUPPORTED_WEBHOOK_EVENT_TYPES:
            raise WebhookValidationError(
                "Type d'événement webhook non supporté.",
                code="INVALID_WEBHOOK_EVENTS",
            )
        if raw_event not in seen:
            seen.add(raw_event)
            normalized.append(raw_event)
    return normalized


def _validate_environment_for_company(company: Company, environment: str) -> None:
    """Vérifie que l'environnement demandé est autorisé pour le statut de l'entreprise."""
    if environment not in APIKeyEnvironment.values:
        raise WebhookValidationError(
            "Environnement webhook invalide.",
            code="INVALID_WEBHOOK_ENVIRONMENT",
        )
    if company.status == CompanyStatus.SANDBOX and environment != APIKeyEnvironment.SANDBOX:
        raise WebhookValidationError(
            "Un endpoint live nécessite une entreprise active en production.",
            code="LIVE_WEBHOOK_FORBIDDEN_IN_SANDBOX",
        )


def _validate_target_url(url: str, *, resolver: DNSResolver | None = None) -> str:
    """Normalise et valide une URL webhook contre la politique anti-SSRF."""
    cleaned_url = url.strip()
    active_resolver = resolver or socket.getaddrinfo
    resolve_and_validate_webhook_target(cleaned_url, resolver=active_resolver)
    return cleaned_url


def _assert_endpoint_quota(company_id: uuid.UUID, environment: str) -> None:
    """Vérifie sous verrou que le quota d'endpoints non supprimés n'est pas dépassé."""
    existing_count = (
        WebhookEndpoint.objects.for_tenant(company_id, environment).not_deleted().count()
    )
    if existing_count >= _get_max_endpoints_per_env():
        raise WebhookLimitError()


def _record_endpoint_audit(
    *,
    action: AuditAction,
    actor: User,
    company: Company,
    endpoint: WebhookEndpoint,
    metadata: dict[str, Any],
    request_meta: dict[str, Any] | None = None,
) -> None:
    """Journalise une opération de gestion d'endpoint sans jamais exposer le secret."""
    meta = request_meta or {}
    record_audit_event(
        action=action,
        actor_type=AuditActorType.USER,
        actor_user=actor,
        company=company,
        target_type="webhook_endpoint",
        target=endpoint,
        outcome=AuditOutcome.SUCCESS,
        metadata={
            "environment": endpoint.environment,
            "secret_prefix": endpoint.secret_prefix,
            **metadata,
        },
        ip_address=meta.get("ip_address"),
        user_agent=meta.get("user_agent", ""),
        request_id=meta.get("request_id", ""),
    )


def _lock_company_and_actor(
    company: Company,
    actor: User,
    post_lock_guard: PostLockTenantGuard | None,
) -> tuple[Company, User]:
    """Verrouille Company puis User selon l'ordre canonique et revalide les droits."""
    locked_company = Company.objects.select_for_update().get(pk=company.pk)
    locked_actor = User.objects.select_for_update().get(pk=actor.pk)
    if post_lock_guard is not None:
        post_lock_guard(locked_company, locked_actor)
    return locked_company, locked_actor


def _lock_non_deleted_endpoint(company_id: uuid.UUID, endpoint_id: uuid.UUID) -> WebhookEndpoint:
    """Verrouille un endpoint non supprimé dans le périmètre strict de l'entreprise."""
    endpoint = (
        WebhookEndpoint.objects.select_for_update()
        .for_company(company_id)
        .not_deleted()
        .filter(pk=endpoint_id)
        .first()
    )
    if endpoint is None:
        raise WebhookNotFoundError()
    return endpoint


def _apply_endpoint_changes(
    endpoint: WebhookEndpoint,
    *,
    url: str | None,
    description: str | None,
    events: list[str] | None,
    is_active: bool | None,
) -> list[str]:
    """Applique les champs modifiés sur l'instance verrouillée et retourne leurs noms."""
    changed_fields: list[str] = []
    if url is not None:
        endpoint.url = url
        changed_fields.append("url")
    if description is not None:
        endpoint.description = description.strip()
        changed_fields.append("description")
    if events is not None:
        endpoint.subscribed_events = events
        changed_fields.append("subscribed_events")
    if is_active is not None:
        endpoint.is_active = is_active
        changed_fields.append("is_active")
    return changed_fields


def create_webhook_endpoint(
    *,
    company: Company,
    actor: User,
    environment: str,
    url: str,
    events: list[str],
    description: str = "",
    post_lock_guard: PostLockTenantGuard | None = None,
    request_meta: dict[str, Any] | None = None,
    resolver: DNSResolver | None = None,
) -> WebhookEndpointCreateResult:
    """Crée un endpoint webhook validé anti-SSRF et retourne son secret une seule fois."""
    normalized_events = _normalize_subscribed_events(events)
    cleaned_url = _validate_target_url(url, resolver=resolver)
    raw_secret, secret_prefix = generate_webhook_signing_secret()
    secret_encrypted, key_version = encrypt_webhook_secret(raw_secret)

    with transaction.atomic():
        locked_company, locked_actor = _lock_company_and_actor(company, actor, post_lock_guard)
        _validate_environment_for_company(locked_company, environment)
        _assert_endpoint_quota(locked_company.id, environment)

        endpoint = WebhookEndpoint.objects.create(
            company=locked_company,
            environment=environment,
            url=cleaned_url,
            description=description.strip(),
            subscribed_events=normalized_events,
            secret_encrypted=secret_encrypted,
            secret_key_version=key_version,
            secret_prefix=secret_prefix,
            is_active=True,
            created_by_user_id=locked_actor.id,
        )
        _record_endpoint_audit(
            action=AuditAction.WEBHOOK_CREATED,
            actor=locked_actor,
            company=locked_company,
            endpoint=endpoint,
            metadata={"subscribed_events": normalized_events, "is_active": True},
            request_meta=request_meta,
        )

    return WebhookEndpointCreateResult(endpoint=endpoint, raw_secret=raw_secret)


def update_webhook_endpoint(
    *,
    company: Company,
    actor: User,
    endpoint_id: uuid.UUID,
    url: str | None = None,
    description: str | None = None,
    events: list[str] | None = None,
    is_active: bool | None = None,
    post_lock_guard: PostLockTenantGuard | None = None,
    request_meta: dict[str, Any] | None = None,
    resolver: DNSResolver | None = None,
) -> WebhookEndpoint:
    """Met à jour un endpoint webhook non supprimé avec revalidation anti-SSRF."""
    normalized_events = _normalize_subscribed_events(events) if events is not None else None
    cleaned_url = _validate_target_url(url, resolver=resolver) if url is not None else None

    with transaction.atomic():
        locked_company, locked_actor = _lock_company_and_actor(company, actor, post_lock_guard)
        endpoint = _lock_non_deleted_endpoint(locked_company.id, endpoint_id)
        changed_fields = _apply_endpoint_changes(
            endpoint,
            url=cleaned_url,
            description=description,
            events=normalized_events,
            is_active=is_active,
        )
        if changed_fields:
            endpoint.save(update_fields=[*changed_fields, "updated_at"])
            _record_endpoint_audit(
                action=AuditAction.WEBHOOK_UPDATED,
                actor=locked_actor,
                company=locked_company,
                endpoint=endpoint,
                metadata={"changed_fields": changed_fields, "is_active": endpoint.is_active},
                request_meta=request_meta,
            )

    return endpoint


def rotate_webhook_secret(
    *,
    company: Company,
    actor: User,
    endpoint_id: uuid.UUID,
    post_lock_guard: PostLockTenantGuard | None = None,
    request_meta: dict[str, Any] | None = None,
) -> WebhookSecretRotateResult:
    """Effectue une rotation immédiate (sans période de grâce) du secret HMAC de l'endpoint."""
    raw_secret, secret_prefix = generate_webhook_signing_secret()
    secret_encrypted, key_version = encrypt_webhook_secret(raw_secret)
    rotated_at = timezone.now()

    with transaction.atomic():
        locked_company, locked_actor = _lock_company_and_actor(company, actor, post_lock_guard)
        endpoint = _lock_non_deleted_endpoint(locked_company.id, endpoint_id)

        previous_prefix = endpoint.secret_prefix
        endpoint.secret_encrypted = secret_encrypted
        endpoint.secret_key_version = key_version
        endpoint.secret_prefix = secret_prefix
        endpoint.save(
            update_fields=[
                "secret_encrypted",
                "secret_key_version",
                "secret_prefix",
                "updated_at",
            ]
        )
        _record_endpoint_audit(
            action=AuditAction.WEBHOOK_SECRET_ROTATED,
            actor=locked_actor,
            company=locked_company,
            endpoint=endpoint,
            metadata={"previous_secret_prefix": previous_prefix},
            request_meta=request_meta,
        )

    return WebhookSecretRotateResult(
        endpoint=endpoint,
        raw_secret=raw_secret,
        rotated_at=rotated_at,
    )


def soft_delete_webhook_endpoint(
    *,
    company: Company,
    actor: User,
    endpoint_id: uuid.UUID,
    post_lock_guard: PostLockTenantGuard | None = None,
    request_meta: dict[str, Any] | None = None,
) -> WebhookEndpoint:
    """Supprime logiquement un endpoint (is_active=False, deleted_at) en gardant l'historique."""
    deleted_at = timezone.now()
    with transaction.atomic():
        locked_company, locked_actor = _lock_company_and_actor(company, actor, post_lock_guard)
        endpoint = _lock_non_deleted_endpoint(locked_company.id, endpoint_id)

        endpoint.is_active = False
        endpoint.deleted_at = deleted_at
        endpoint.save(update_fields=["is_active", "deleted_at", "updated_at"])
        _record_endpoint_audit(
            action=AuditAction.WEBHOOK_DELETED,
            actor=locked_actor,
            company=locked_company,
            endpoint=endpoint,
            metadata={"soft_deleted": True},
            request_meta=request_meta,
        )

    return endpoint
