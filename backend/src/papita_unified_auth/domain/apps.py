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


def is_public_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True only when ``ip`` is globally routable (unwrapping IPv4-mapped IPv6)."""
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return not (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_unspecified
        or ip.is_reserved
    )


def is_blocked_webhook_host(host: str) -> bool:
    """Return True when ``host`` names a metadata/local target (normalizing trailing dots)."""
    normalized = host.strip().lower().rstrip(".")
    return (
        not normalized or normalized in BLOCKED_WEBHOOK_HOSTS or normalized.endswith(LOCAL_WEBHOOK_SUFFIXES)
    )


def _reject_non_public_webhook_host(origin: str) -> None:
    """Pure check refusing metadata/local hostnames and non-public IP literals."""
    host = (urlsplit(origin).hostname or "").strip().lower().rstrip(".")
    if is_blocked_webhook_host(host):
        raise InvalidAppError("the sync webhook must target a public host")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return
    if not is_public_ip(ip):
        raise InvalidAppError("the sync webhook must target a public IP address")


def normalize_webhook(value: str) -> str:
    """The sync webhook is a public https URL without credentials, query or fragment."""
    origin, path, query = _https_parts(value, what="the sync webhook")
    if query:
        raise InvalidAppError("the sync webhook must not have a query")
    _reject_non_public_webhook_host(origin)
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

    webhook = None if sync_webhook_url is None else normalize_webhook(sync_webhook_url)
    return AppConfig(
        display_name=name,
        allowed_zones=allowed,
        require_mfa_zones=mfa,
        origins={zone: normalized_origins[zone] for zone in _ZONES if zone in normalized_origins},
        callback_uris=tuple(callbacks),
        sync_webhook_url=webhook,
    )
