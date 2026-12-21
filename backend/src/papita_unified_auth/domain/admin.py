"""Pure rules for channel policies, invitations and lifecycle transitions."""

from __future__ import annotations

import re
from collections.abc import Iterable
from collections.abc import Set as AbstractSet
from datetime import datetime, timedelta

from papita_unified_auth.domain.entities import MembershipKind, MembershipStatus, PrincipalStatus
from papita_unified_auth.domain.errors import (
    ChannelPolicyInvalidError,
    InvalidInvitationError,
    InvalidMembershipTransitionError,
)
from papita_unified_auth.domain.zones import (
    MAX_CHANNEL_TICKET_TTL_SECONDS,
    MIN_CHANNEL_TICKET_TTL_SECONDS,
    NetworkZone,
    parse_zone,
)

MAX_EXTERNAL_MEMBERSHIP = timedelta(days=366)

_EMAIL_RE = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,255}\.[^@\s]{2,63}$")
_MAX_EMAIL_LENGTH = 320

_MEMBERSHIP_TRANSITIONS: dict[MembershipStatus, frozenset[MembershipStatus]] = {
    MembershipStatus.INVITED: frozenset({MembershipStatus.SUSPENDED, MembershipStatus.REVOKED}),
    MembershipStatus.ACTIVE: frozenset({MembershipStatus.SUSPENDED, MembershipStatus.REVOKED}),
    MembershipStatus.SUSPENDED: frozenset({MembershipStatus.ACTIVE, MembershipStatus.REVOKED}),
    MembershipStatus.REVOKED: frozenset(),
}


def validate_channel_policy(
    *,
    requested_zones: Iterable[str],
    ceiling: AbstractSet[NetworkZone],
    max_ticket_ttl_seconds: int,
) -> frozenset[NetworkZone]:
    """Validate a member's channel policy against the zone ceiling and the ticket TTL bounds.

    ``ceiling`` is the application's allowed zones intersected with the tenant subscription ceiling.
    An empty zone set is rejected: withdrawing all access is a suspension, not a policy.

    Returns:
        The parsed zone set.

    Raises:
        ChannelPolicyInvalidError: for unknown zones, an empty set, zones above the ceiling or a TTL
            outside the allowed range.
    """
    try:
        zones = frozenset(parse_zone(value) for value in requested_zones)
    except ValueError as exc:
        raise ChannelPolicyInvalidError("the policy names an unknown network zone") from exc
    if not zones:
        raise ChannelPolicyInvalidError("a channel policy needs a zone; suspend the member instead")
    excess = zones - set(ceiling)
    if excess:
        raise ChannelPolicyInvalidError(
            f"zones {sorted(excess)} exceed what the application and subscription allow"
        )
    if not MIN_CHANNEL_TICKET_TTL_SECONDS <= max_ticket_ttl_seconds <= MAX_CHANNEL_TICKET_TTL_SECONDS:
        raise ChannelPolicyInvalidError(
            f"max ticket TTL must be between {MIN_CHANNEL_TICKET_TTL_SECONDS} and "
            f"{MAX_CHANNEL_TICKET_TTL_SECONDS} seconds"
        )
    return zones


def normalize_email(email: str) -> str:
    """Trim and lower-case an invitation address; reject anything that is not a plain address."""
    value = email.strip().lower()
    if len(value) > _MAX_EMAIL_LENGTH or not _EMAIL_RE.fullmatch(value):
        raise InvalidInvitationError("the invitation needs a valid email address")
    return value


def validate_invitation_expiry(
    *, kind: MembershipKind, expires_at: datetime | None, now: datetime
) -> datetime | None:
    """External members must be time-boxed; internal members may be open-ended but not backdated."""
    if expires_at is None:
        if kind is not MembershipKind.INTERNAL:
            raise InvalidInvitationError("external members need a bounded expiry")
        return None
    if expires_at.tzinfo is None:
        raise InvalidInvitationError("the expiry must carry a timezone")
    if expires_at <= now:
        raise InvalidInvitationError("the expiry is in the past")
    if kind is not MembershipKind.INTERNAL and expires_at > now + MAX_EXTERNAL_MEMBERSHIP:
        raise InvalidInvitationError("external memberships may not run longer than 366 days")
    return expires_at


def check_membership_transition(current: str, target: str) -> bool:
    """Whether the move changes anything; raise when it is not an allowed lifecycle step.

    Returns:
        ``False`` for a no-op (already in ``target``), ``True`` for a legal change.
    """
    try:
        source = MembershipStatus(current)
        wanted = MembershipStatus(target)
    except ValueError as exc:
        raise InvalidMembershipTransitionError("unknown membership status") from exc
    if source is wanted:
        return False
    if wanted not in _MEMBERSHIP_TRANSITIONS[source]:
        raise InvalidMembershipTransitionError(f"a {source.value} membership cannot become {wanted.value}")
    return True


def check_principal_transition(current: str, target: str) -> bool:
    """Operators may disable a principal or re-enable a disabled one; activation otherwise needs sign-in."""
    try:
        source = PrincipalStatus(current)
        wanted = PrincipalStatus(target)
    except ValueError as exc:
        raise InvalidMembershipTransitionError("unknown principal status") from exc
    if source is wanted:
        return False
    if wanted is PrincipalStatus.DISABLED:
        return True
    if wanted is PrincipalStatus.ACTIVE and source in {PrincipalStatus.DISABLED, PrincipalStatus.SUSPENDED}:
        return True
    raise InvalidMembershipTransitionError(f"a {source.value} principal cannot become {wanted.value}")


def membership_gives_access(status: str) -> bool:
    """Only an active membership lets its principal in."""
    return status == MembershipStatus.ACTIVE.value
