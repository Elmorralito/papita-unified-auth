"""Network-zone value objects and fail-closed channel ticket evaluation rules."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Literal

from papita_unified_auth.domain.errors import (
    ChannelZoneDeniedError,
    MembershipExpiredError,
    MfaRequiredForZoneError,
    PrincipalInactiveError,
)

NetworkZone = Literal["public", "vpn", "lan"]
VALID_ZONES: frozenset[NetworkZone] = frozenset({"public", "vpn", "lan"})
ADMIN_WORKBENCH_ZONES: frozenset[NetworkZone] = frozenset({"vpn", "lan"})
MIN_CHANNEL_TICKET_TTL_SECONDS = 60
MAX_CHANNEL_TICKET_TTL_SECONDS = 900


def parse_zone(value: str) -> NetworkZone:
    """Validate and normalise a network zone identifier."""
    normalised = value.strip().lower()
    if normalised == "public":
        return "public"
    if normalised == "vpn":
        return "vpn"
    if normalised == "lan":
        return "lan"
    raise ValueError(f"unsupported network zone {value!r}")


def parse_zone_set(values: Iterable[str]) -> frozenset[NetworkZone]:
    """Convert an iterable of zone names into a validated immutable set."""
    return frozenset(parse_zone(item) for item in values)


@dataclass(frozen=True, slots=True)
class EffectiveZonePolicy:
    """Three-layer zone intersection governing channel ticket issuance (FR-3).

    Effective allowed zones equal ``app_allowed_zones & tenant_zone_ceiling &
    member_allowed_zones``. Any inactive actor or expired guest membership collapses
    the allowed set to empty (fail-closed).
    """

    principal_active: bool
    membership_active: bool
    app_active: bool
    tenant_subscription_enabled: bool
    app_allowed_zones: frozenset[NetworkZone]
    tenant_zone_ceiling: frozenset[NetworkZone]
    member_allowed_zones: frozenset[NetworkZone]
    app_mfa_zones: frozenset[NetworkZone] = frozenset({"public"})
    member_require_mfa: bool = False
    max_ticket_ttl_seconds: int = MAX_CHANNEL_TICKET_TTL_SECONDS
    membership_expires_at: datetime | None = None

    def __post_init__(self) -> None:
        in_bounds = (
            MIN_CHANNEL_TICKET_TTL_SECONDS <= self.max_ticket_ttl_seconds <= MAX_CHANNEL_TICKET_TTL_SECONDS
        )
        if not in_bounds:
            raise ValueError(
                f"max_ticket_ttl_seconds must be between {MIN_CHANNEL_TICKET_TTL_SECONDS} "
                f"and {MAX_CHANNEL_TICKET_TTL_SECONDS}"
            )

    def effective_zones(self, *, now: datetime) -> frozenset[NetworkZone]:
        """Return the currently permitted network zones at ``now``."""
        current = _as_utc(now)
        if not (
            self.principal_active
            and self.membership_active
            and self.app_active
            and self.tenant_subscription_enabled
        ):
            return frozenset()
        if self.membership_expires_at is not None and _as_utc(self.membership_expires_at) <= current:
            return frozenset()
        return self.app_allowed_zones & self.tenant_zone_ceiling & self.member_allowed_zones

    def requires_mfa_in(self, zone: NetworkZone) -> bool:
        """True when MFA is required either for the member globally or for ``zone``."""
        return self.member_require_mfa or zone in self.app_mfa_zones

    def evaluate_channel_access(
        self,
        *,
        zone: NetworkZone,
        mfa_satisfied: bool,
        now: datetime,
    ) -> int:
        """Validate access from ``zone`` and return the bounded channel ticket TTL in seconds.

        Raises:
            PrincipalInactiveError: principal, membership, app or subscription is disabled.
            MembershipExpiredError: guest membership ``expires_at`` has passed.
            ChannelZoneDeniedError: ``zone`` is outside the effective allowed set.
            MfaRequiredForZoneError: MFA is required for ``zone`` and not satisfied.
        """
        current = _as_utc(now)
        if not (
            self.principal_active
            and self.membership_active
            and self.app_active
            and self.tenant_subscription_enabled
        ):
            raise PrincipalInactiveError("principal, membership or application subscription is inactive")
        if self.membership_expires_at is not None and _as_utc(self.membership_expires_at) <= current:
            raise MembershipExpiredError("tenant membership has expired")
        allowed = self.app_allowed_zones & self.tenant_zone_ceiling & self.member_allowed_zones
        if zone not in allowed:
            raise ChannelZoneDeniedError(f"zone {zone!r} is not permitted for this channel")
        if self.requires_mfa_in(zone) and not mfa_satisfied:
            raise MfaRequiredForZoneError(f"MFA is required to access this channel from zone {zone!r}")
        return min(self.max_ticket_ttl_seconds, MAX_CHANNEL_TICKET_TTL_SECONDS)


def _as_utc(value: datetime) -> datetime:
    """Normalise a datetime to timezone-aware UTC."""
    return value.replace(tzinfo=UTC) if value.tzinfo is None else value.astimezone(UTC)
