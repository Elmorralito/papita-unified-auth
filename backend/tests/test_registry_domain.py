"""Pure rules of the contract registry: delivery ordering, scope events and grant expiry."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from papita_unified_auth.domain.entities import MembershipKind
from papita_unified_auth.domain.errors import (
    InvalidGrantExpiryError,
    ManifestValidationError,
    ScopeParentMissingError,
)
from papita_unified_auth.domain.registry import (
    ScopeChange,
    ScopeOutcome,
    ScopeRecord,
    SyncDecision,
    changes_effective_grants,
    decide_scope_outcome,
    decide_sync_delivery,
    grant_is_effective,
    resolve_grant_expiry,
    validate_scope_change,
)

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
HIERARCHY = {"region": None, "site": "region"}


def _change(**overrides: object) -> ScopeChange:
    values: dict[str, object] = {
        "operation": "upsert",
        "scope_type": "site",
        "external_scope_id": "site-1",
        "parent_external_scope_id": "region-1",
        "display_name": "North farm",
        "occurred_at": NOW,
    }
    values.update(overrides)
    return ScopeChange(**values)  # type: ignore[arg-type]


def _record(**overrides: object) -> ScopeRecord:
    values: dict[str, object] = {
        "id": uuid4(),
        "scope_type": "region",
        "external_scope_id": "region-1",
        "parent_id": None,
        "display_name": "North",
        "active": True,
        "applied_at": NOW,
    }
    values.update(overrides)
    return ScopeRecord(**values)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("applied", "incoming", "expected"),
    [
        (5, 6, SyncDecision.APPLY),
        (5, 5, SyncDecision.STALE),
        (5, 3, SyncDecision.STALE),
        (5, 7, SyncDecision.GAP),
        (0, 1, SyncDecision.APPLY),
        (0, 4, SyncDecision.GAP),
    ],
)
def test_sync_delivery_is_classified_against_the_applied_revision(
    applied: int, incoming: int, expected: SyncDecision
) -> None:
    assert decide_sync_delivery(applied_revision=applied, incoming_revision=incoming) is expected


def test_out_of_order_batches_converge_through_a_snapshot_pull() -> None:
    """Revision 6 arriving before 5 is a gap (pull), so the late 5 is then safely stale."""
    applied = 4
    assert decide_sync_delivery(applied_revision=applied, incoming_revision=6) is SyncDecision.GAP
    applied = 6  # the receiver reconciled from the snapshot at revision 6
    assert decide_sync_delivery(applied_revision=applied, incoming_revision=5) is SyncDecision.STALE


def test_unknown_scope_type_is_rejected() -> None:
    with pytest.raises(ManifestValidationError, match="not declared"):
        validate_scope_change(
            change=_change(scope_type="barn"), parent_type_by_scope_type=HIERARCHY, parent=None
        )


def test_root_scope_cannot_name_a_parent_and_child_must() -> None:
    with pytest.raises(ManifestValidationError, match="root"):
        validate_scope_change(
            change=_change(scope_type="region", parent_external_scope_id="x"),
            parent_type_by_scope_type=HIERARCHY,
            parent=None,
        )
    with pytest.raises(ManifestValidationError, match="requires a parent"):
        validate_scope_change(
            change=_change(parent_external_scope_id=None), parent_type_by_scope_type=HIERARCHY, parent=None
        )


def test_missing_or_inactive_parent_is_retryable() -> None:
    with pytest.raises(ScopeParentMissingError):
        validate_scope_change(change=_change(), parent_type_by_scope_type=HIERARCHY, parent=None)
    with pytest.raises(ScopeParentMissingError):
        validate_scope_change(
            change=_change(), parent_type_by_scope_type=HIERARCHY, parent=_record(active=False)
        )


def test_parent_of_the_wrong_type_is_rejected() -> None:
    with pytest.raises(ManifestValidationError, match="must be 'region'"):
        validate_scope_change(
            change=_change(), parent_type_by_scope_type=HIERARCHY, parent=_record(scope_type="site")
        )


def test_valid_child_and_deactivate_pass_validation() -> None:
    validate_scope_change(change=_change(), parent_type_by_scope_type=HIERARCHY, parent=_record())
    validate_scope_change(
        change=_change(operation="deactivate", parent_external_scope_id=None),
        parent_type_by_scope_type=HIERARCHY,
        parent=None,
    )


def test_scope_outcomes_follow_the_event_and_the_stored_node() -> None:
    parent = _record()
    site = _record(
        scope_type="site", external_scope_id="site-1", parent_id=parent.id, display_name="North farm"
    )

    assert decide_scope_outcome(existing=None, change=_change(), parent=parent) is ScopeOutcome.CREATED
    assert decide_scope_outcome(existing=site, change=_change(), parent=parent) is ScopeOutcome.UNCHANGED
    renamed = _change(display_name="North farm 2")
    assert decide_scope_outcome(existing=site, change=renamed, parent=parent) is ScopeOutcome.UPDATED
    assert (
        decide_scope_outcome(existing=_record(active=False), change=_change(), parent=parent)
        is ScopeOutcome.REACTIVATED
    )
    drop = _change(operation="deactivate")
    assert decide_scope_outcome(existing=site, change=drop, parent=None) is ScopeOutcome.DEACTIVATED
    assert (
        decide_scope_outcome(existing=_record(active=False), change=drop, parent=None)
        is ScopeOutcome.UNCHANGED
    )


def test_older_events_never_override_newer_state() -> None:
    site = _record(scope_type="site", applied_at=NOW)
    older = _change(occurred_at=NOW - timedelta(seconds=1))
    assert decide_scope_outcome(existing=site, change=older, parent=None) is ScopeOutcome.IGNORED_STALE


def test_deactivate_before_create_leaves_a_tombstone_that_blocks_the_older_upsert() -> None:
    drop = _change(operation="deactivate", occurred_at=NOW)
    assert decide_scope_outcome(existing=None, change=drop, parent=None) is ScopeOutcome.TOMBSTONED
    tombstone = _record(scope_type="site", active=False, applied_at=NOW)
    late_upsert = _change(occurred_at=NOW - timedelta(minutes=1))
    assert (
        decide_scope_outcome(existing=tombstone, change=late_upsert, parent=None)
        is ScopeOutcome.IGNORED_STALE
    )


def test_only_availability_flips_change_effective_grants() -> None:
    assert changes_effective_grants(ScopeOutcome.DEACTIVATED)
    assert changes_effective_grants(ScopeOutcome.REACTIVATED)
    assert not changes_effective_grants(ScopeOutcome.UPDATED)
    assert not changes_effective_grants(ScopeOutcome.UNCHANGED)


def test_grant_effectiveness_honours_revocation_and_expiry() -> None:
    assert grant_is_effective(expires_at=None, revoked_at=None, now=NOW)
    assert grant_is_effective(expires_at=NOW + timedelta(hours=1), revoked_at=None, now=NOW)
    assert not grant_is_effective(expires_at=NOW, revoked_at=None, now=NOW)
    assert not grant_is_effective(expires_at=None, revoked_at=NOW, now=NOW)


def test_internal_grants_may_be_open_ended() -> None:
    assert (
        resolve_grant_expiry(
            membership_kind=MembershipKind.INTERNAL,
            membership_expires_at=None,
            requested_expires_at=None,
            now=NOW,
        )
        is None
    )


def test_a_past_expiry_is_never_valid() -> None:
    with pytest.raises(InvalidGrantExpiryError, match="future"):
        resolve_grant_expiry(
            membership_kind=MembershipKind.INTERNAL,
            membership_expires_at=None,
            requested_expires_at=NOW,
            now=NOW,
        )


def test_external_grants_default_to_the_membership_expiry() -> None:
    membership_end = NOW + timedelta(days=7)
    result = resolve_grant_expiry(
        membership_kind=MembershipKind.EXTERNAL_COLLABORATOR,
        membership_expires_at=membership_end,
        requested_expires_at=None,
        now=NOW,
    )
    assert result == membership_end


def test_external_grants_must_expire_and_cannot_outlive_the_membership() -> None:
    with pytest.raises(InvalidGrantExpiryError, match="must expire"):
        resolve_grant_expiry(
            membership_kind=MembershipKind.EXTERNAL_CLIENT,
            membership_expires_at=None,
            requested_expires_at=None,
            now=NOW,
        )
    with pytest.raises(InvalidGrantExpiryError, match="later than the membership"):
        resolve_grant_expiry(
            membership_kind=MembershipKind.EXTERNAL_CLIENT,
            membership_expires_at=NOW + timedelta(days=1),
            requested_expires_at=NOW + timedelta(days=2),
            now=NOW,
        )
