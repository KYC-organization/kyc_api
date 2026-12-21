"""Authentification DRF par clé API pour la surface B2B machine-à-machine (§4, §8)."""

import hashlib
import hmac
import ipaddress
import logging
import re
from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db.models import Q
from django.utils import timezone
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed, PermissionDenied
from rest_framework.request import Request

from apps.api_keys.exceptions import APIKeyPepperConfigurationError
from apps.api_keys.models import APIKey, APIKeyEnvironment, APIKeyStatus
from apps.api_keys.services.crypto import (
    compute_api_key_hash,
    get_active_pepper_version,
    verify_api_key_secret,
)
from apps.audit_logs.models import AuditAction, AuditActorType, AuditOutcome
from apps.audit_logs.services import record_audit_event
from apps.companies.models import Company, CompanyStatus

logger = logging.getLogger(__name__)

# Format produit par generate_api_key_material : sk_(test|live)_<12 car. urlsafe>_<>=32 urlsafe>
_API_KEY_SCHEME_PREFIX = "Api-Key "
_API_KEY_FORMAT_RE = re.compile(r"^sk_(test|live)_[A-Za-z0-9_-]{12}_[A-Za-z0-9_-]{32,}$")
# "sk_test_" / "sk_live_" (8 car.) + prefix_id de 12 car. = longueur fixe de 20 caractères.
_API_KEY_PREFIX_LENGTH = 20

_DUMMY_HMAC_KEY = b"sikaid-dummy-constant-time-api-key-pepper"
_DUMMY_EXPECTED_HASH = "0" * 64

LAST_USED_THROTTLE_INTERVAL = timedelta(seconds=60)

_UNIFORM_INVALID_KEY_PAYLOAD = {
    "code": "INVALID_API_KEY",
    "detail": "Clé API invalide.",
}


@dataclass(frozen=True)
class APIKeyPrincipal:
    """Principal machine non-User attaché à request.user pour les requêtes par clé API (§4)."""

    api_key: APIKey
    is_authenticated: bool = True
    is_active: bool = False
    is_staff: bool = False
    is_superuser: bool = False
    is_internal_staff: bool = False

    @property
    def id(self):  # noqa: D102
        return self.api_key.id

    @property
    def company(self) -> Company:
        """Retourne la Company propriétaire de cette clé API (dérivée côté serveur)."""
        return self.api_key.company

    @property
    def environment(self) -> str:
        """Retourne l'environnement d'exécution de cette clé API (dérivé côté serveur)."""
        return self.api_key.environment


def _run_dummy_hmac(candidate: str) -> None:
    """Exécute un HMAC-SHA256 + compare_digest à coût constant contre les fuites temporelles."""
    try:
        pepper_version = get_active_pepper_version()
        digest = compute_api_key_hash(candidate, pepper_version=pepper_version)
    except APIKeyPepperConfigurationError:
        digest = hmac.new(
            _DUMMY_HMAC_KEY,
            candidate.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()
    hmac.compare_digest(digest, _DUMMY_EXPECTED_HASH)


def _extract_client_ip(request: Request) -> str | None:
    """Extrait et valide REMOTE_ADDR pour un stockage sûr dans GenericIPAddressField."""
    raw_ip = request.META.get("REMOTE_ADDR")
    if not isinstance(raw_ip, str) or not raw_ip.strip():
        return None
    candidate = raw_ip.strip()
    try:
        ipaddress.ip_address(candidate)
    except ValueError:
        return None
    return candidate


def _get_audit_request_meta(request: Request) -> dict[str, str | None]:
    """Extrait les métadonnées sûres de la requête sans jamais lire Authorization ni cookies."""
    return {
        "ip_address": _extract_client_ip(request),
        "user_agent": request.META.get("HTTP_USER_AGENT", ""),
        "request_id": request.META.get("HTTP_X_REQUEST_ID", ""),
    }


def _parse_api_key_header(auth_header: str) -> tuple[str, str, str] | None:
    """Parse strictement 'Api-Key <raw_key>' en (raw_key, prefix, prefix_environment)."""
    if not auth_header.startswith(_API_KEY_SCHEME_PREFIX):
        return None
    raw_key = auth_header[len(_API_KEY_SCHEME_PREFIX) :]
    if not _API_KEY_FORMAT_RE.fullmatch(raw_key):
        return None
    prefix = raw_key[:_API_KEY_PREFIX_LENGTH]
    prefix_env = (
        APIKeyEnvironment.SANDBOX
        if prefix.startswith("sk_test_")
        else APIKeyEnvironment.LIVE
    )
    return raw_key, prefix, prefix_env


def _record_auth_failure(
    request: Request,
    *,
    reason: str,
    api_key: APIKey | None = None,
) -> None:
    """Ajoute une entrée AuditLog pour un échec d'authentification clé API sans secrets."""
    actor_type = AuditActorType.API_KEY if api_key is not None else AuditActorType.SYSTEM
    record_audit_event(
        action=AuditAction.API_KEY_AUTH_FAILED,
        actor_type=actor_type,
        actor_api_key=api_key,
        company=api_key.company if api_key is not None else None,
        target_type="api_key" if api_key is not None else "",
        target=api_key,
        outcome=AuditOutcome.DENIED,
        metadata={"reason": reason},
        **_get_audit_request_meta(request),
    )


def _assert_company_and_environment_allowed(
    request: Request,
    *,
    api_key: APIKey,
    prefix_env: str,
) -> None:
    """Applique les règles §4/§7.2/§8 de statut et d'environnement sur une clé valide."""
    company = api_key.company
    if company.status == CompanyStatus.SUSPENDED:
        _record_auth_failure(request, reason="company_suspended", api_key=api_key)
        raise PermissionDenied(
            {"code": "COMPANY_SUSPENDED", "detail": "L'entreprise est suspendue."}
        )
    if company.status == CompanyStatus.CLOSED:
        _record_auth_failure(request, reason="company_closed", api_key=api_key)
        raise PermissionDenied(
            {"code": "COMPANY_CLOSED", "detail": "L'entreprise est définitivement fermée."}
        )
    if company.status not in (CompanyStatus.SANDBOX, CompanyStatus.ACTIVE):
        _record_auth_failure(request, reason="company_status_forbidden", api_key=api_key)
        raise PermissionDenied(
            {
                "code": "COMPANY_STATUS_FORBIDDEN",
                "detail": "Le statut de l'entreprise ne permet pas l'accès API.",
            }
        )
    if prefix_env != api_key.environment:
        _record_auth_failure(request, reason="environment_mismatch", api_key=api_key)
        raise PermissionDenied(
            {
                "code": "ENVIRONMENT_MISMATCH",
                "detail": "Incohérence d'environnement sur la clé API.",
            }
        )
    if (
        api_key.environment == APIKeyEnvironment.LIVE
        and company.status != CompanyStatus.ACTIVE
    ):
        _record_auth_failure(request, reason="live_key_in_sandbox_company", api_key=api_key)
        raise PermissionDenied(
            {
                "code": "LIVE_KEY_FORBIDDEN_IN_SANDBOX",
                "detail": "Une clé live nécessite une entreprise active en production.",
            }
        )


def _touch_last_used_non_blocking(
    api_key: APIKey,
    *,
    now: datetime,
    client_ip: str | None,
) -> None:
    """Met à jour last_used_at/last_used_ip au plus une fois par minute sans verrouillage."""
    cutoff = now - LAST_USED_THROTTLE_INTERVAL
    if api_key.last_used_at is not None and api_key.last_used_at > cutoff:
        return
    APIKey.objects.filter(pk=api_key.pk).filter(
        Q(last_used_at__isnull=True) | Q(last_used_at__lte=cutoff)
    ).update(
        last_used_at=now,
        last_used_ip=client_ip,
    )


class ApiKeyAuthentication(BaseAuthentication):
    """Authentifie les requêtes B2B uniquement via 'Authorization: Api-Key <secret>' (§4, §8)."""

    def authenticate_header(self, request: Request) -> str:
        """Retourne le défi WWW-Authenticate afin de renvoyer 401 si identifiants absents."""
        return 'Api-Key realm="api"'

    def authenticate(self, request: Request) -> tuple[APIKeyPrincipal, APIKey] | None:
        """Valide l'en-tête Api-Key, le HMAC temps constant, le cycle de vie et l'entreprise."""
        auth_header = request.META.get("HTTP_AUTHORIZATION")
        if not isinstance(auth_header, str) or not auth_header:
            return None

        request._request._is_api_key_auth = True  # type: ignore[attr-defined]

        parsed = _parse_api_key_header(auth_header)
        if parsed is None:
            _run_dummy_hmac(auth_header)
            _record_auth_failure(request, reason="malformed_header")
            raise AuthenticationFailed(_UNIFORM_INVALID_KEY_PAYLOAD)

        raw_key, prefix, prefix_env = parsed
        api_key = APIKey.objects.select_related("company").filter(prefix=prefix).first()
        if api_key is None:
            _run_dummy_hmac(raw_key)
            _record_auth_failure(request, reason="unknown_key")
            raise AuthenticationFailed(_UNIFORM_INVALID_KEY_PAYLOAD)

        try:
            secret_valid = verify_api_key_secret(
                raw_key,
                expected_hash=api_key.key_hash,
                pepper_version=api_key.pepper_version,
            )
        except APIKeyPepperConfigurationError:
            _run_dummy_hmac(raw_key)
            logger.warning(
                "Authentification clé API rejetée : pepper_version=%s non configuré (key_id=%s).",
                api_key.pepper_version,
                api_key.id,
            )
            _record_auth_failure(request, reason="invalid_pepper_version", api_key=api_key)
            raise AuthenticationFailed(_UNIFORM_INVALID_KEY_PAYLOAD) from None

        if not secret_valid:
            _record_auth_failure(request, reason="invalid_secret", api_key=api_key)
            raise AuthenticationFailed(_UNIFORM_INVALID_KEY_PAYLOAD)

        now = timezone.now()
        if api_key.status != APIKeyStatus.ACTIVE or api_key.expires_at <= now:
            _record_auth_failure(request, reason="inactive_or_expired", api_key=api_key)
            raise AuthenticationFailed(_UNIFORM_INVALID_KEY_PAYLOAD)

        _assert_company_and_environment_allowed(
            request,
            api_key=api_key,
            prefix_env=prefix_env,
        )

        _touch_last_used_non_blocking(
            api_key,
            now=now,
            client_ip=_extract_client_ip(request),
        )

        request.api_key = api_key  # type: ignore[attr-defined]
        request._request.api_key = api_key  # type: ignore[attr-defined]
        request.company = api_key.company  # type: ignore[attr-defined]
        return APIKeyPrincipal(api_key=api_key), api_key
