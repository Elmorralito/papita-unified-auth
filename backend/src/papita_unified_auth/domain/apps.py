"""Pure rules for registering an application: slug, zones, origins, callbacks and webhook."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from urllib.parse import urlsplit
from uuid import UUID

from papita_unified_auth.domain.errors import InvalidAppError
from papita_unified_auth.domain.zones import NetworkZone, parse_zone

M2M_CREDENTIAL_PREFIX = "pua_"
SYSTEM_AUDIT_TENANT_ID = UUID("00000000-0000-0000-0000-000000000001")
"""Sentinel tenant that holds platform-level audit events (application registration and the like)."""
MAX_APP_DISPLAY_NAME = 120
MAX_URL_LENGTH = 512
MAX_CALLBACK_URIS = 10

_APP_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_ZONES: tuple[NetworkZone, ...] = ("public", "vpn", "lan")


@dataclass(frozen=True, slots=True)
class AppConfig:
    """The validated, normalised settings of one registered application."""

    display_name: str
    allowed_zones: frozenset[NetworkZone]
    require_mfa_zones: frozenset[NetworkZone]
    origins: Mapping[NetworkZone, str]
    callback_uris: tuple[str, ...]
    sync_webhook_url: str | None


def normalize_app_slug(value: str) -> str:
    """Lower-case and validate an application slug (the same shape the routes accept).

    Raises:
        InvalidAppError: when the slug is empty or uses anything but letters, digits and hyphens.
    """
    slug = value.strip().lower()
    if not _APP_SLUG_RE.fullmatch(slug):
        raise InvalidAppError(
            "an application slug uses lower-case letters, digits and hyphens, starts with a letter or "
            "digit, and is at most 63 characters"
        )
    return slug


def _https_parts(value: str, *, what: str) -> tuple[str, str, str]:
    """Split an https URL into ``(origin, path, query)``; reject anything that could smuggle a target."""
    if not value or len(value) > MAX_URL_LENGTH or not value.isprintable() or " " in value or "*" in value:
        raise InvalidAppError(f"{what} must be a plain https URL of at most {MAX_URL_LENGTH} characters")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError as exc:
        raise InvalidAppError(f"{what} is not a valid URL") from exc
    if parts.scheme != "https" or not parts.hostname:
        raise InvalidAppError(f"{what} must use https and name a host")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise InvalidAppError(f"{what} must not carry credentials")
    if parts.fragment or "#" in value:
        raise InvalidAppError(f"{what} must not have a fragment")
    host = parts.hostname.lower()
    if ":" in host:
        host = f"[{host}]"
    # the default port is dropped, exactly as a browser serialises an origin
    origin = f"https://{host}" + (f":{port}" if port not in (None, 443) else "")
    return origin, parts.path, parts.query + ("?" if "?" in value and not parts.query else "")


def normalize_origin(value: str, *, what: str) -> str:
    """An origin is ``https://host[:port]`` with no path, query or fragment; returns it normalised."""
    origin, path, query = _https_parts(value, what=what)
    if path not in ("", "/") or query:
        raise InvalidAppError(f"{what} must be an origin without a path or query")
    return origin


def normalize_callback(value: str) -> tuple[str, str]:
    """A callback is an exact https URL without query or fragment; returns ``(origin, uri)``."""
    origin, path, query = _https_parts(value, what="a callback URI")
    if query:
        raise InvalidAppError("a callback URI must not have a query")
    return origin, origin + path


BLOCKED_WEBHOOK_HOSTS = frozenset(
    {
        "localhost",
        "host.docker.internal",
        "metadata.google.internal",
        "metadata.goog",
        "metadata",
        "instance-data",
    }
)
LOCAL_WEBHOOK_SUFFIXES = (".local", ".internal", ".lan")


@dataclass(frozen=True, slots=True)
class WebhookAllowlist:
    """Operator-configured allowlist for internal cluster, Tailnet, or LAN webhook targets.

    Cloud metadata, loopback, link-local, multicast, unspecified, and reserved addresses remain
    unconditionally blocked regardless of what is listed here.
    """

    cidrs: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = ()
    suffixes: tuple[str, ...] = ()


def _unwrap_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    """Unwrap IPv4-mapped IPv6 addresses so policy checks apply uniformly."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


def parse_webhook_allowlist(
    cidrs: Iterable[str] = (),
    suffixes: Iterable[str] = (),
) -> WebhookAllowlist:
    """Parse and validate operator-configured webhook CIDR and hostname-suffix allowlists.

    Raises:
        InvalidAppError: when a CIDR is malformed or matches the entire IPv4/IPv6 space, or when
            a suffix is empty or contains wildcards/whitespace.
    """
    parsed_cidrs: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in cidrs:
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            network = ipaddress.ip_network(cleaned, strict=False)
        except ValueError as exc:
            raise InvalidAppError("PUA_WEBHOOK_ALLOWED_CIDRS contains an invalid CIDR") from exc
        if network.prefixlen == 0:
            raise InvalidAppError("PUA_WEBHOOK_ALLOWED_CIDRS must not allow 0.0.0.0/0 or ::/0")
        parsed_cidrs.append(network)

    parsed_suffixes: list[str] = []
    for raw in suffixes:
        cleaned = raw.strip().lower().rstrip(".")
        if not cleaned:
            continue
        if "*" in cleaned or " " in cleaned or "/" in cleaned or ":" in cleaned:
            raise InvalidAppError("PUA_WEBHOOK_ALLOWED_SUFFIXES contains an invalid hostname suffix")
        normalized = cleaned if cleaned.startswith(".") else f".{cleaned}"
        if normalized in (".", "..") or normalized.strip(".") in BLOCKED_WEBHOOK_HOSTS:
            raise InvalidAppError("PUA_WEBHOOK_ALLOWED_SUFFIXES must not allow blocked hosts")
        if normalized not in parsed_suffixes:
            parsed_suffixes.append(normalized)

    return WebhookAllowlist(cidrs=tuple(parsed_cidrs), suffixes=tuple(parsed_suffixes))


def is_unconditionally_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True for loopback, link-local (incl. cloud metadata), multicast, unspecified, reserved."""
    addr = _unwrap_ip(ip)
    return bool(
        addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or addr.is_reserved
    )


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only when ``ip`` is globally routable (unwrapping IPv4-mapped IPv6)."""
    addr = _unwrap_ip(ip)
    return not (addr.is_private or is_unconditionally_blocked_ip(addr))


def host_matches_allowed_suffix(host: str, allowlist: WebhookAllowlist | None) -> bool:
    """Return True when ``host`` is strictly under an operator-allowlisted suffix."""
    if allowlist is None or not allowlist.suffixes:
        return False
    normalized = host.strip().lower().rstrip(".")
    return any(normalized.endswith(suffix) and len(normalized) > len(suffix) for suffix in allowlist.suffixes)


def is_allowed_webhook_ip(
    ip: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    host: str | None = None,
    allowlist: WebhookAllowlist | None = None,
) -> bool:
    """Return True when ``ip`` is permitted for webhook delivery under ``allowlist``."""
    addr = _unwrap_ip(ip)
    if is_unconditionally_blocked_ip(addr):
        return False
    if is_public_ip(addr):
        return True
    if allowlist is None:
        return False
    if any(addr in network for network in allowlist.cidrs):
        return True
    return host is not None and host_matches_allowed_suffix(host, allowlist)


def is_blocked_webhook_host(host: str, *, allowlist: WebhookAllowlist | None = None) -> bool:
    """Return True when ``host`` names a metadata/local target not permitted by ``allowlist``."""
    normalized = host.strip().lower().rstrip(".")
    if not normalized or normalized in BLOCKED_WEBHOOK_HOSTS:
        return True
    if host_matches_allowed_suffix(normalized, allowlist):
        return False
    return normalized.endswith(LOCAL_WEBHOOK_SUFFIXES)


def _reject_non_public_webhook_host(origin: str, *, allowlist: WebhookAllowlist | None = None) -> None:
    """Pure check refusing metadata/local hostnames and unallowlisted non-public IP literals."""
    host = (urlsplit(origin).hostname or "").strip().lower().rstrip(".")
    if is_blocked_webhook_host(host, allowlist=allowlist):
        raise InvalidAppError("the sync webhook target is not permitted")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return
    if not is_allowed_webhook_ip(ip, host=host, allowlist=allowlist):
        raise InvalidAppError("the sync webhook target is not permitted")


def normalize_webhook(value: str, *, allowlist: WebhookAllowlist | None = None) -> str:
    """The sync webhook is an https URL without credentials, query or fragment."""
    origin, path, query = _https_parts(value, what="the sync webhook")
    if query:
        raise InvalidAppError("the sync webhook must not have a query")
    _reject_non_public_webhook_host(origin, allowlist=allowlist)
    return origin + path


def _zone_set(values: Iterable[str], *, what: str, allow_empty: bool) -> frozenset[NetworkZone]:
    """Parse zone names into a set; an unknown name or a forbidden empty set is refused."""
    try:
        zones = frozenset(parse_zone(item) for item in values)
    except ValueError as exc:
        raise InvalidAppError(f"{what} names an unknown network zone") from exc
    if not zones and not allow_empty:
        raise InvalidAppError(f"{what} needs at least one zone")
    return zones


def validate_app_config(  # noqa: PLR0913 - keyword-only; one value per stored setting
    *,
    display_name: str,
    allowed_zones: Iterable[str],
    require_mfa_zones: Iterable[str],
    origins: Mapping[str, str | None],
    callback_uris: Iterable[str],
    sync_webhook_url: str | None,
    webhook_allowlist: WebhookAllowlist | None = None,
) -> AppConfig:
    """Validate the complete settings of an application and return them normalised.

    * zones: ``allowed_zones`` is non-empty and ``require_mfa_zones`` lies inside it;
    * origins: https only, one per zone at most, and only for a zone the application allows;
    * callbacks: exact https URLs (no query, no fragment, no wildcard), unique, at most
      ``MAX_CALLBACK_URIS``, each on one of the declared origins so a mistyped host cannot become an
      open redirect for authorization codes;
    * webhook: an https URL without credentials, query or fragment.

    Raises:
        InvalidAppError: for the first rule that is broken; the message never echoes the input.
    """
    name = display_name.strip()
    if not name or len(name) > MAX_APP_DISPLAY_NAME or not name.isprintable():
        raise InvalidAppError(f"the display name must be 1 to {MAX_APP_DISPLAY_NAME} printable characters")
    allowed = _zone_set(allowed_zones, what="allowed_zones", allow_empty=False)
    mfa = _zone_set(require_mfa_zones, what="require_mfa_zones", allow_empty=True)
    if not mfa <= allowed:
        raise InvalidAppError("require_mfa_zones must lie inside allowed_zones")

    normalized_origins: dict[NetworkZone, str] = {}
    for zone_name, raw in origins.items():
        if raw is None:
            continue
        zone = parse_zone(zone_name)
        if zone not in allowed:
            raise InvalidAppError(f"an origin is set for zone {zone!r}, which the application does not allow")
        normalized_origins[zone] = normalize_origin(raw, what=f"the {zone} origin")

    callbacks: list[str] = []
    declared = set(normalized_origins.values())
    for raw in callback_uris:
        origin, uri = normalize_callback(raw)
        if origin not in declared:
            raise InvalidAppError("every callback URI must be on one of the application's declared origins")
        if uri not in callbacks:
            callbacks.append(uri)
    if len(callbacks) > MAX_CALLBACK_URIS:
        raise InvalidAppError(f"at most {MAX_CALLBACK_URIS} callback URIs are allowed")

    webhook = (
        None if sync_webhook_url is None else normalize_webhook(sync_webhook_url, allowlist=webhook_allowlist)
    )
    return AppConfig(
        display_name=name,
        allowed_zones=allowed,
        require_mfa_zones=mfa,
        origins={zone: normalized_origins[zone] for zone in _ZONES if zone in normalized_origins},
        callback_uris=tuple(callbacks),
        sync_webhook_url=webhook,
    )
