"""Pure rules for tenants and their application subscriptions."""

from __future__ import annotations

import re
from collections.abc import Iterable
from collections.abc import Set as AbstractSet

from papita_unified_auth.domain.errors import InvalidSubscriptionError, InvalidTenantError
from papita_unified_auth.domain.zones import NetworkZone, parse_zone

MAX_TENANT_DISPLAY_NAME = 255

_TENANT_SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def normalize_tenant_slug(value: str) -> str:
    """Lower-case and validate a tenant slug (DNS-label shaped, at most 63 characters).

    Raises:
        InvalidTenantError: when the slug is empty or uses anything but letters, digits and hyphens.
    """
    slug = value.strip().lower()
    if not _TENANT_SLUG_RE.fullmatch(slug):
        raise InvalidTenantError(
            "a tenant slug uses lower-case letters, digits and hyphens, starts and ends with a letter "
            "or digit, and is at most 63 characters"
        )
    return slug


def normalize_display_name(value: str, *, what: str = "display name") -> str:
    """Trim and validate a human-facing name: non-empty, printable, bounded.

    Raises:
        InvalidTenantError: when the name is empty, too long or contains control characters.
    """
    name = value.strip()
    if not name or len(name) > MAX_TENANT_DISPLAY_NAME or not name.isprintable():
        raise InvalidTenantError(f"the {what} must be 1 to {MAX_TENANT_DISPLAY_NAME} printable characters")
    return name


def validate_subscription_ceiling(
    zones: Iterable[str], *, app_allowed_zones: AbstractSet[NetworkZone]
) -> frozenset[NetworkZone]:
    """Validate the zone ceiling a tenant gets for one application.

    The ceiling may only narrow what the application allows. An empty ceiling is rejected: ending a
    tenant's access is done by disabling the subscription, which keeps the intent explicit.

    Raises:
        InvalidSubscriptionError: for unknown zones, an empty set or zones the application does not allow.
    """
    try:
        ceiling = frozenset(parse_zone(value) for value in zones)
    except ValueError as exc:
        raise InvalidSubscriptionError("the ceiling names an unknown network zone") from exc
    if not ceiling:
        raise InvalidSubscriptionError("a zone ceiling needs a zone; disable the subscription instead")
    excess = ceiling - set(app_allowed_zones)
    if excess:
        raise InvalidSubscriptionError(f"zones {sorted(excess)} are not allowed by the application")
    return ceiling
