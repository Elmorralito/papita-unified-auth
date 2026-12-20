"""Pure rules for the contract registry: scope changes, grant expiry and sync ordering.

Nothing here knows an application's business model. Scope types, roles and permissions arrive
as opaque codes taken from the application's published manifest.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from papita_unified_auth.domain.entities import MembershipKind
from papita_unified_auth.domain.errors import (
    InvalidGrantExpiryError,
    ManifestValidationError,
    ScopeParentMissingError,
)

# --- ordered grant delivery -------------------------------------------------------------------


class SyncDecision(StrEnum):
    """What a receiver must do with a ``GrantSyncBatch`` given the revision it already applied."""

    APPLY = "apply"
    STALE = "stale"
    GAP = "gap"


def decide_sync_delivery(*, applied_revision: int, incoming_revision: int) -> SyncDecision:
    """Classify an incoming batch against the receiver's applied revision.

    ``APPLY`` is the next revision. ``STALE`` (equal or older) is safe to discard because the
    state it carried is already included in a newer one. ``GAP`` means a batch was skipped or
    is still in flight: the receiver must pull the grants snapshot instead of applying a delta,
    otherwise a delayed older batch could never be replayed.
    """
    if incoming_revision <= applied_revision:
        return SyncDecision.STALE
    if incoming_revision == applied_revision + 1:
        return SyncDecision.APPLY
    return SyncDecision.GAP


# --- scope instances --------------------------------------------------------------------------


class ScopeOutcome(StrEnum):
    """Effect of one scope event on the hub's scope tree."""

    CREATED = "created"
    UPDATED = "updated"
    REACTIVATED = "reactivated"
    DEACTIVATED = "deactivated"
    TOMBSTONED = "tombstoned"
    UNCHANGED = "unchanged"
    IGNORED_STALE = "ignored_stale"


@dataclass(frozen=True, slots=True)
class ScopeChange:
    """One create, rename, move or archive reported by an application."""

    operation: Literal["upsert", "deactivate"]
    scope_type: str
    external_scope_id: str
    parent_external_scope_id: str | None
    display_name: str
    occurred_at: datetime


@dataclass(frozen=True, slots=True)
class ScopeRecord:
    """A stored scope node; ``applied_at`` is the ``occurred_at`` of the last event applied to it."""

    id: UUID
    scope_type: str
    external_scope_id: str
    parent_id: UUID | None
    display_name: str
    active: bool
    applied_at: datetime


def validate_scope_change(
    *,
    change: ScopeChange,
    parent_type_by_scope_type: Mapping[str, str | None],
    parent: ScopeRecord | None,
) -> None:
    """Check ``change`` against the manifest's scope hierarchy and the resolved parent node.

    Raises:
        ManifestValidationError: the scope type is undeclared, or a root type names a parent,
            or a child type names none.
        ScopeParentMissingError: the parent has not arrived yet (the sender retries), or is
            inactive, or has the wrong type.
    """
    if change.scope_type not in parent_type_by_scope_type:
        raise ManifestValidationError(f"scope type {change.scope_type!r} is not declared by the manifest")
    if change.operation == "deactivate":
        return
    expected_parent_type = parent_type_by_scope_type[change.scope_type]
    if expected_parent_type is None:
        if change.parent_external_scope_id is not None:
            raise ManifestValidationError(
                f"scope type {change.scope_type!r} is a root and cannot have a parent"
            )
        return
    if change.parent_external_scope_id is None:
        raise ManifestValidationError(
            f"scope type {change.scope_type!r} requires a parent of type {expected_parent_type!r}"
        )
    if parent is None or not parent.active:
        raise ScopeParentMissingError(
            f"parent {change.parent_external_scope_id!r} ({expected_parent_type!r}) is not available yet"
        )
    if parent.scope_type != expected_parent_type:
        raise ManifestValidationError(
            f"parent of {change.scope_type!r} must be {expected_parent_type!r}, got {parent.scope_type!r}"
        )


def decide_scope_outcome(
    *, existing: ScopeRecord | None, change: ScopeChange, parent: ScopeRecord | None
) -> ScopeOutcome:
    """Decide how ``change`` alters ``existing``; events are last-writer-wins by ``occurred_at``.

    A deactivate for an unknown scope leaves an inactive tombstone so an older upsert that
    arrives later is ignored instead of resurrecting the node.
    """
    if existing is not None and change.occurred_at < existing.applied_at:
        return ScopeOutcome.IGNORED_STALE
    if change.operation == "deactivate":
        return _deactivate_outcome(existing)
    return _upsert_outcome(existing, change, parent)


def _deactivate_outcome(existing: ScopeRecord | None) -> ScopeOutcome:
    if existing is None:
        return ScopeOutcome.TOMBSTONED
    return ScopeOutcome.DEACTIVATED if existing.active else ScopeOutcome.UNCHANGED


def _upsert_outcome(
    existing: ScopeRecord | None, change: ScopeChange, parent: ScopeRecord | None
) -> ScopeOutcome:
    if existing is None:
        return ScopeOutcome.CREATED
    if not existing.active:
        return ScopeOutcome.REACTIVATED
    parent_id = parent.id if parent is not None else None
    if existing.display_name != change.display_name or existing.parent_id != parent_id:
        return ScopeOutcome.UPDATED
    return ScopeOutcome.UNCHANGED


def changes_effective_grants(outcome: ScopeOutcome) -> bool:
    """True when the outcome flips a node's availability, so grants anchored there change effect."""
    return outcome in {ScopeOutcome.DEACTIVATED, ScopeOutcome.REACTIVATED}


# --- grants -----------------------------------------------------------------------------------


def grant_is_effective(*, expires_at: datetime | None, revoked_at: datetime | None, now: datetime) -> bool:
    """A grant counts until it is revoked or its expiry passes."""
    if revoked_at is not None:
        return False
    return expires_at is None or expires_at > now


def resolve_grant_expiry(
    *,
    membership_kind: MembershipKind,
    membership_expires_at: datetime | None,
    requested_expires_at: datetime | None,
    now: datetime,
) -> datetime | None:
    """Validate and return the expiry to store on a new grant.

    External collaborators and clients always get a bounded grant that cannot outlive their
    membership; internal members may hold open-ended grants. A past expiry is never valid.
    """
    effective = requested_expires_at
    if effective is not None and effective <= now:
        raise InvalidGrantExpiryError("grant expiry must be in the future")
    if membership_kind is MembershipKind.INTERNAL:
        return effective
    if effective is None:
        effective = membership_expires_at
    if effective is None:
        raise InvalidGrantExpiryError("grants for external members must expire")
    if membership_expires_at is not None and effective > membership_expires_at:
        raise InvalidGrantExpiryError("grant expiry cannot be later than the membership expiry")
    return effective
