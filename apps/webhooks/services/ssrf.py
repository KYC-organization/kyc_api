"""Protection anti-SSRF pour les URL webhook avec connexion épinglée sur IP validée."""

import ipaddress
import socket
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import SplitResult, urlsplit

from django.conf import settings

from apps.webhooks.exceptions import WebhookSSRFError, WebhookValidationError

MAX_WEBHOOK_URL_LENGTH = 512
_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_FORBIDDEN_HOSTNAMES = frozenset({"localhost", "localhost.localdomain"})
_FORBIDDEN_SUFFIXES = (".localhost", ".local", ".internal")

DNSResolver = Callable[..., list[tuple[Any, ...]]]


@dataclass(frozen=True)
class ParsedWebhookURL:
    """Composants validés d'une URL webhook avant résolution DNS."""

    original_url: str
    scheme: str
    hostname: str
    port: int
    host_header: str
    path_with_query: str


@dataclass(frozen=True)
class ValidatedWebhookTarget:
    """Cible réseau validée et épinglée sur une IP autorisée (anti-DNS-rebinding)."""

    original_url: str
    scheme: str
    hostname: str
    port: int
    host_header: str
    path_with_query: str
    resolved_ip: str
    pinned_url: str


def allow_insecure_webhook_urls() -> bool:
    """Retourne True uniquement en dev/test lorsque WEBHOOK_ALLOW_INSECURE_URLS est activé."""
    return bool(getattr(settings, "WEBHOOK_ALLOW_INSECURE_URLS", False))


def is_public_ip_address(raw_ip: str) -> bool:
    """Retourne True uniquement pour une adresse IP publique routable (IPv4 ou IPv6)."""
    try:
        ip = ipaddress.ip_address(raw_ip)
    except ValueError:
        return False
    # Déplie les adresses IPv4 mappées en IPv6 (ex. ::ffff:127.0.0.1) avant vérification.
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK:
        return False
    if not ip.is_global:
        return False
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    )


def _format_host_for_url(host: str) -> str:
    """Encadre une adresse IPv6 littérale entre crochets pour l'inclusion dans une URL."""
    return f"[{host}]" if ":" in host else host


def _build_host_header(hostname: str, scheme: str, port: int) -> str:
    """Construit l'en-tête HTTP Host d'origine (avec port uniquement s'il n'est pas standard)."""
    formatted_host = _format_host_for_url(hostname)
    is_default_port = (scheme == "https" and port == 443) or (scheme == "http" and port == 80)
    return formatted_host if is_default_port else f"{formatted_host}:{port}"


def _parse_int_literal(label: str) -> bool:
    """Retourne True si un label ressemble à un entier décimal, octal ou hexadécimal."""
    if not label:
        return False
    lowered = label.lower()
    if lowered.startswith("0x"):
        return len(lowered) > 2 and all(ch in "0123456789abcdef" for ch in lowered[2:])
    return lowered.isdigit()


def _is_obfuscated_ipv4_hostname(hostname: str) -> bool:
    """Détecte les IPv4 non canoniques (décimale, octale, hexadécimale ou abrégée)."""
    labels = hostname.split(".")
    if not labels or len(labels) > 4:
        return False
    if not all(_parse_int_literal(label) for label in labels):
        return False
    try:
        # Une IPv4 canonique (ex. 93.184.216.34) sera vérifiée par is_public_ip_address.
        ipaddress.IPv4Address(hostname)
        return False
    except ValueError:
        return True


def _extract_port(parsed: SplitResult, scheme: str, *, insecure_allowed: bool) -> int:
    """Extrait le port TCP et impose le port 443 uniquement hors mode dev/test."""
    try:
        port = parsed.port
    except ValueError as exc:
        raise WebhookValidationError(
            "Le port de l'URL webhook est invalide.",
            code="INVALID_WEBHOOK_URL",
        ) from exc
    resolved_port = (443 if scheme == "https" else 80) if port is None else port
    if resolved_port < 1 or resolved_port > 65535:
        raise WebhookValidationError(
            "Le port de l'URL webhook doit être compris entre 1 et 65535.",
            code="INVALID_WEBHOOK_URL",
        )
    if not insecure_allowed and resolved_port != 443:
        raise WebhookSSRFError(
            "Seul le port HTTPS 443 est autorisé pour les webhooks.",
            code="WEBHOOK_PORT_FORBIDDEN",
        )
    return resolved_port


def validate_webhook_url_syntax(
    url: str,
    *,
    allow_insecure: bool | None = None,
) -> ParsedWebhookURL:
    """Valide la syntaxe, le schéma, le port et le nom d'hôte d'une URL webhook."""
    insecure_allowed = (
        allow_insecure_webhook_urls() if allow_insecure is None else bool(allow_insecure)
    )
    if not isinstance(url, str) or not url.strip():
        raise WebhookValidationError("L'URL webhook est obligatoire.", code="INVALID_WEBHOOK_URL")
    cleaned = url.strip()
    if len(cleaned) > MAX_WEBHOOK_URL_LENGTH or any(ord(ch) < 33 for ch in cleaned):
        raise WebhookValidationError(
            "L'URL webhook est trop longue ou contient des caractères interdits.",
            code="INVALID_WEBHOOK_URL",
        )

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    allowed_schemes = ("https", "http") if insecure_allowed else ("https",)
    if scheme not in allowed_schemes:
        raise WebhookSSRFError(
            "Seules les URL HTTPS sont autorisées pour les webhooks.",
            code="WEBHOOK_HTTPS_REQUIRED",
        )
    if parsed.username is not None or parsed.password is not None or parsed.fragment:
        raise WebhookValidationError(
            "L'URL webhook ne doit contenir ni identifiants ni fragment.",
            code="INVALID_WEBHOOK_URL",
        )

    hostname = (parsed.hostname or "").strip().lower().rstrip(".")
    if not hostname:
        raise WebhookValidationError(
            "L'URL webhook doit spécifier un nom d'hôte valide.",
            code="INVALID_WEBHOOK_URL",
        )
    if _is_obfuscated_ipv4_hostname(hostname):
        raise WebhookSSRFError("Les adresses IPv4 obfusquées (décimales/octales) sont interdites.")
    if not insecure_allowed and (
        hostname in _FORBIDDEN_HOSTNAMES or hostname.endswith(_FORBIDDEN_SUFFIXES)
    ):
        raise WebhookSSRFError("Les noms d'hôtes locaux ou internes sont interdits.")

    port = _extract_port(parsed, scheme, insecure_allowed=insecure_allowed)
    path = parsed.path or "/"
    path_with_query = f"{path}?{parsed.query}" if parsed.query else path
    return ParsedWebhookURL(
        original_url=cleaned,
        scheme=scheme,
        hostname=hostname,
        port=port,
        host_header=_build_host_header(hostname, scheme, port),
        path_with_query=path_with_query,
    )


def _resolve_hostname_ips(
    hostname: str,
    port: int,
    *,
    resolver: DNSResolver,
) -> list[str]:
    """Résout un nom d'hôte (ou une IP littérale) en liste dédupliquée d'adresses IP."""
    try:
        literal_ip = ipaddress.ip_address(hostname)
        return [str(literal_ip)]
    except ValueError:
        pass

    try:
        addr_infos = resolver(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise WebhookSSRFError(
            "Impossible de résoudre le nom d'hôte de l'URL webhook.",
            code="WEBHOOK_DNS_RESOLUTION_FAILED",
        ) from exc

    resolved: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_text = str(sockaddr[0]).split("%", 1)[0]
        if ip_text not in resolved:
            resolved.append(ip_text)
    if not resolved:
        raise WebhookSSRFError(
            "Aucune adresse IP exploitable retournée pour l'URL webhook.",
            code="WEBHOOK_DNS_RESOLUTION_FAILED",
        )
    return resolved


def resolve_and_validate_webhook_target(
    url: str,
    *,
    allow_insecure: bool | None = None,
    resolver: DNSResolver = socket.getaddrinfo,
) -> ValidatedWebhookTarget:
    """Valide l'URL, vérifie toutes les IP résolues et épingle la connexion sur une IP sûre."""
    insecure_allowed = (
        allow_insecure_webhook_urls() if allow_insecure is None else bool(allow_insecure)
    )
    parsed = validate_webhook_url_syntax(url, allow_insecure=insecure_allowed)
    resolved_ips = _resolve_hostname_ips(parsed.hostname, parsed.port, resolver=resolver)

    if not insecure_allowed:
        for ip_text in resolved_ips:
            if not is_public_ip_address(ip_text):
                raise WebhookSSRFError(
                    "L'URL webhook résout vers une adresse IP privée ou réservée interdite."
                )

    pinned_ip = resolved_ips[0]
    pinned_host = _format_host_for_url(pinned_ip)
    pinned_url = f"{parsed.scheme}://{pinned_host}:{parsed.port}{parsed.path_with_query}"
    return ValidatedWebhookTarget(
        original_url=parsed.original_url,
        scheme=parsed.scheme,
        hostname=parsed.hostname,
        port=parsed.port,
        host_header=parsed.host_header,
        path_with_query=parsed.path_with_query,
        resolved_ip=pinned_ip,
        pinned_url=pinned_url,
    )
