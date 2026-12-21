"""Access administration use cases over in-memory doubles."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest
from papita.core.pagination import InvalidCursorError, PageRequest

from admin_fakes import AdminRig, directory_down, make_admin_rig
from papita_unified_auth.application.admin import (
    InviteMember,
    QueryAuditEvents,
    ReadChannelPolicies,
    SetChannelPolicy,
    SetMembershipStatus,
    SetPrincipalStatus,
    SignOutPrincipal,
)
from papita_unified_auth.application.admin_ports import AuditFilter
from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.application.registry import Actor
from papita_unified_auth.domain.entities import MembershipKind
from papita_unified_auth.domain.errors import (
    ChannelPolicyInvalidError,
    DirectoryNotConfiguredError,
    DirectoryUnavailableError,
    InvalidInvitationError,
    InvalidMembershipTransitionError,
    NotSubscribedError,
    PrincipalInactiveError,
    RegistryEntityNotFoundError,
)

ACTOR = Actor(principal_id=uuid4(), actor_type="platform_operator")


@pytest.fixture
def rig() -> AdminRig:
    return make_admin_rig()


def _app(rig: AdminRig, *, zones: frozenset[str] = frozenset({"public", "vpn", "lan"})) -> RegisteredAppView:
    return RegisteredAppView(
        app_id=rig.app_id,
        slug="piggies",
        active=True,
        allowed_zones=zones,  # type: ignore[arg-type]
        require_mfa_zones=frozenset(),
        callback_uris=frozenset(),
    )


def _set_policy(rig: AdminRig, membership_id, **overrides):  # type: ignore[no-untyped-def]
    values = {
        "app": _app(rig),
        "tenant_id": rig.tenant_id,
        "membership_id": membership_id,
        "allowed_zones": ["vpn"],
        "require_mfa": True,
        "max_ticket_ttl_seconds": 300,
        "actor": ACTOR,
    }
    values.update(overrides)
    return SetChannelPolicy(rig.context).execute(**values)


def _events(rig: AdminRig, action: str | None = None):  # type: ignore[no-untyped-def]
    events = rig.world.tenant(rig.tenant_id).events
    return [e for e in events if action is None or e.action == action]


# --- channel policies -------------------------------------------------------------------------


def test_a_policy_within_the_ceilings_is_stored_replaced_and_audited(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)

    first = _set_policy(rig, member.membership_id)
    second = _set_policy(rig, member.membership_id, allowed_zones=["vpn", "lan"], require_mfa=False)

    assert first.allowed_zones == frozenset({"vpn"}) and first.require_mfa is True
    assert second.allowed_zones == frozenset({"vpn", "lan"})
    stored = ReadChannelPolicies(rig.context).one(
        app=_app(rig), tenant_id=rig.tenant_id, membership_id=member.membership_id
    )
    assert stored == second
    events = _events(rig, "channel_policy.set")
    assert len(events) == 2
    assert (
        events[-1].metadata["zones"] == ["lan", "vpn"] and events[-1].actor_principal_id == ACTOR.principal_id
    )


def test_a_zone_above_the_subscription_ceiling_is_rejected_and_nothing_is_stored(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)

    with pytest.raises(ChannelPolicyInvalidError):
        _set_policy(rig, member.membership_id, allowed_zones=["public"])

    assert rig.world.tenant(rig.tenant_id).policies == {}
    assert _events(rig) == []


def test_a_zone_the_application_does_not_allow_is_rejected(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)

    with pytest.raises(ChannelPolicyInvalidError):
        _set_policy(rig, member.membership_id, app=_app(rig, zones=frozenset({"vpn"})), allowed_zones=["lan"])


@pytest.mark.parametrize("ttl", [59, 901, 0, -5])
def test_ticket_lifetime_outside_the_bounds_is_rejected(rig: AdminRig, ttl: int) -> None:
    member = rig.world.add_person(rig.tenant_id)

    with pytest.raises(ChannelPolicyInvalidError):
        _set_policy(rig, member.membership_id, max_ticket_ttl_seconds=ttl)


@pytest.mark.parametrize("zones", [[], ["moon"]])
def test_an_empty_or_unknown_zone_set_is_rejected(rig: AdminRig, zones: list[str]) -> None:
    member = rig.world.add_person(rig.tenant_id)

    with pytest.raises(ChannelPolicyInvalidError):
        _set_policy(rig, member.membership_id, allowed_zones=zones)


def test_a_policy_needs_a_subscription_and_an_existing_member(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)
    rig.world.subscribe_app(rig.tenant_id, rig.app_id, "piggies", enabled=False)

    with pytest.raises(NotSubscribedError):
        _set_policy(rig, member.membership_id)

    rig.world.subscribe_app(rig.tenant_id, rig.app_id, "piggies", ceiling=frozenset({"vpn"}))
    with pytest.raises(RegistryEntityNotFoundError):
        _set_policy(rig, uuid4())


def test_reading_policies_reports_missing_and_lists_the_rest(rig: AdminRig) -> None:
    with_policy = rig.world.add_person(rig.tenant_id)
    without = rig.world.add_person(rig.tenant_id)
    _set_policy(rig, with_policy.membership_id)
    read = ReadChannelPolicies(rig.context)

    with pytest.raises(RegistryEntityNotFoundError):
        read.one(app=_app(rig), tenant_id=rig.tenant_id, membership_id=without.membership_id)

    listed = read.all(app=_app(rig), tenant_id=rig.tenant_id)
    assert [p.membership_id for p in listed] == [with_policy.membership_id]


# --- audit explorer ---------------------------------------------------------------------------


def _seed_audit(rig: AdminRig, count: int, *, same_instant: bool = False) -> None:
    member = rig.world.add_person(rig.tenant_id)
    for _ in range(count):
        _set_policy(rig, member.membership_id)
        if not same_instant:
            rig.clock.advance(seconds=1)


def test_audit_pages_newest_first_without_gaps_or_repeats(rig: AdminRig) -> None:
    _seed_audit(rig, 5)
    query = QueryAuditEvents(rig.context)

    seen = []
    cursor = None
    while True:
        page = query.execute(
            tenant_id=rig.tenant_id, audit_filter=AuditFilter(), page=PageRequest(limit=2, cursor=cursor)
        )
        seen.extend(page.items)
        cursor = page.next_cursor
        if cursor is None:
            break

    assert len(seen) == 5 and len({e.event_id for e in seen}) == 5
    assert [e.occurred_at for e in seen] == sorted((e.occurred_at for e in seen), reverse=True)


def test_events_sharing_one_instant_are_still_paged_completely(rig: AdminRig) -> None:
    _seed_audit(rig, 4, same_instant=True)
    query = QueryAuditEvents(rig.context)

    ids = []
    cursor = None
    while True:
        page = query.execute(
            tenant_id=rig.tenant_id, audit_filter=AuditFilter(), page=PageRequest(limit=1, cursor=cursor)
        )
        ids.extend(e.event_id for e in page.items)
        cursor = page.next_cursor
        if cursor is None:
            break

    assert len(ids) == 4 and len(set(ids)) == 4


def test_audit_filters_narrow_the_result(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)
    _set_policy(rig, member.membership_id)
    SetMembershipStatus(rig.context).execute(
        tenant_id=rig.tenant_id, membership_id=member.membership_id, status="suspended", actor=ACTOR
    )
    query = QueryAuditEvents(rig.context)

    only = query.execute(
        tenant_id=rig.tenant_id,
        audit_filter=AuditFilter(action="membership.status_changed"),
        page=PageRequest(),
    )
    none = query.execute(
        tenant_id=rig.tenant_id,
        audit_filter=AuditFilter(actor_principal_id=uuid4()),
        page=PageRequest(),
    )

    assert [e.action for e in only.items] == ["membership.status_changed"]
    assert none.items == ()


def test_a_cursor_cannot_be_used_on_another_tenant_or_after_tampering(rig: AdminRig) -> None:
    _seed_audit(rig, 3)
    query = QueryAuditEvents(rig.context)
    page = query.execute(tenant_id=rig.tenant_id, audit_filter=AuditFilter(), page=PageRequest(limit=1))
    cursor = page.next_cursor
    assert cursor is not None

    with pytest.raises(InvalidCursorError):
        query.execute(tenant_id=uuid4(), audit_filter=AuditFilter(), page=PageRequest(limit=1, cursor=cursor))
    tampered = cursor[:-2] + ("AA" if not cursor.endswith("AA") else "BB")
    with pytest.raises(InvalidCursorError):
        query.execute(
            tenant_id=rig.tenant_id, audit_filter=AuditFilter(), page=PageRequest(limit=1, cursor=tampered)
        )
    with pytest.raises(InvalidCursorError):
        query.execute(
            tenant_id=rig.tenant_id, audit_filter=AuditFilter(), page=PageRequest(limit=1, cursor="garbage")
        )


# --- invitations ------------------------------------------------------------------------------


def _invite(rig: AdminRig, **overrides):  # type: ignore[no-untyped-def]
    values = {
        "tenant_id": rig.tenant_id,
        "email": "  New.Person@Example.COM ",
        "display_name": "New Person",
        "kind": MembershipKind.INTERNAL,
        "expires_at": None,
        "actor": ACTOR,
    }
    values.update(overrides)
    return InviteMember(rig.context).execute(**values)


def test_inviting_a_new_person_creates_the_upstream_user_then_the_local_rows(rig: AdminRig) -> None:
    outcome = _invite(rig)

    assert outcome.created_principal and outcome.created_membership
    assert outcome.membership_status == "invited"
    assert rig.directory.calls == [("invite", "new.person@example.com")]
    principal = rig.world.principals[outcome.principal_id]
    assert principal.status == "invited" and principal.email == "new.person@example.com"
    assert len(rig.world.identities[outcome.principal_id]) == 1
    assert [e.action for e in _events(rig)] == ["member.invited"]
    assert "email" not in _events(rig)[0].metadata


def test_repeating_an_invitation_changes_nothing(rig: AdminRig) -> None:
    first = _invite(rig)
    again = _invite(rig)

    assert (again.principal_id, again.membership_id) == (first.principal_id, first.membership_id)
    assert not again.created_principal and not again.created_membership
    assert rig.directory.calls == [("invite", "new.person@example.com")]
    assert len(_events(rig)) == 1


def test_a_known_person_joins_another_tenant_without_a_new_upstream_user(rig: AdminRig) -> None:
    other_tenant = uuid4()
    rig.world.subscribe_app(other_tenant, rig.app_id, "piggies")
    existing = rig.world.add_person(other_tenant, email="new.person@example.com")

    outcome = _invite(rig)

    assert outcome.principal_id == existing.principal_id
    assert not outcome.created_principal and outcome.created_membership
    assert rig.directory.calls == []


def test_a_directory_failure_leaves_nothing_behind_and_a_retry_succeeds(rig: AdminRig) -> None:
    rig.directory.fail_with = directory_down()

    with pytest.raises(DirectoryUnavailableError):
        _invite(rig)

    assert rig.world.principals == {} and rig.world.tenant(rig.tenant_id).members == {}
    rig.directory.fail_with = None
    assert _invite(rig).created_membership


def test_a_principal_without_an_upstream_identity_gets_one_on_a_later_invitation(rig: AdminRig) -> None:
    orphan = rig.store.create_principal(email="new.person@example.com", display_name="New Person")

    outcome = _invite(rig)

    assert outcome.principal_id == orphan.principal_id and not outcome.created_principal
    assert len(rig.world.identities[orphan.principal_id]) == 1


def test_a_disabled_person_cannot_be_invited_back(rig: AdminRig) -> None:
    other_tenant = uuid4()
    rig.world.add_person(
        other_tenant, status="disabled", membership_status="revoked", email="new.person@example.com"
    )

    with pytest.raises(PrincipalInactiveError):
        _invite(rig)

    assert rig.directory.calls == []


@pytest.mark.parametrize(
    "email", ["", "no-at-sign", "a@b", "two@@example.com", "sp ace@example.com", "x" * 330 + "@example.com"]
)
def test_a_malformed_address_is_rejected_before_any_upstream_call(rig: AdminRig, email: str) -> None:
    with pytest.raises(InvalidInvitationError):
        _invite(rig, email=email)

    assert rig.directory.calls == []


def test_external_members_need_a_bounded_future_expiry(rig: AdminRig) -> None:
    now = rig.clock.now()
    for expires_at in (None, now - timedelta(days=1), now + timedelta(days=400)):
        with pytest.raises(InvalidInvitationError):
            _invite(rig, kind=MembershipKind.EXTERNAL_CLIENT, expires_at=expires_at)

    ok = _invite(rig, kind=MembershipKind.EXTERNAL_COLLABORATOR, expires_at=now + timedelta(days=30))
    assert ok.created_membership
    assert rig.world.tenant(rig.tenant_id).members[ok.membership_id].expires_at == now + timedelta(days=30)


def test_internal_members_may_be_open_ended_but_not_backdated(rig: AdminRig) -> None:
    with pytest.raises(InvalidInvitationError):
        _invite(rig, expires_at=rig.clock.now() - timedelta(seconds=1))

    assert _invite(rig).created_membership


def test_blank_display_name_unknown_and_inactive_tenants_are_rejected(rig: AdminRig) -> None:
    with pytest.raises(InvalidInvitationError):
        _invite(rig, display_name="   ")
    with pytest.raises(RegistryEntityNotFoundError):
        _invite(rig, tenant_id=uuid4())
    rig.world.inactive_tenants.add(rig.tenant_id)
    with pytest.raises(InvalidInvitationError):
        _invite(rig)
    assert rig.directory.calls == []


def test_inviting_without_a_configured_directory_fails_cleanly() -> None:
    rig = make_admin_rig(with_directory=False)

    with pytest.raises(DirectoryNotConfiguredError):
        _invite(rig)

    assert rig.world.principals == {}


# --- membership lifecycle ---------------------------------------------------------------------


def _second_app(rig: AdminRig):  # type: ignore[no-untyped-def]
    other = uuid4()
    rig.world.subscribe_app(rig.tenant_id, other, "ledger")
    return other


def _status(rig: AdminRig, member, status: str):  # type: ignore[no-untyped-def]
    return SetMembershipStatus(rig.context).execute(
        tenant_id=rig.tenant_id, membership_id=member.membership_id, status=status, actor=ACTOR
    )


def test_suspending_an_active_member_tells_every_app_and_ends_their_sessions(rig: AdminRig) -> None:
    _second_app(rig)
    member = rig.world.add_person(rig.tenant_id)
    rig.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True)
    bystander = rig.sessions.create(principal_id=uuid4(), tenant_id=rig.tenant_id, mfa_verified=True)

    outcome = _status(rig, member, "suspended")

    assert outcome.changed and outcome.apps_notified == 2
    assert rig.world.tenant(rig.tenant_id).members[member.membership_id].status == "suspended"
    assert list(rig.sessions.items) == [bystander]
    assert len(rig.world.outbox) == 2
    for row in rig.world.outbox:
        (state,) = row.payload["principal_states"]
        assert state["principal_id"] == str(member.principal_id) and state["active"] is False
    assert sorted(
        rig.world.revision(rig.tenant_id, app) for app in rig.world.tenant(rig.tenant_id).subscriptions
    ) == [1, 1]
    (event,) = _events(rig, "membership.status_changed")
    assert event.metadata["previous"] == "active" and event.metadata["current"] == "suspended"


def test_reinstating_a_member_syncs_them_as_active_again(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id, membership_status="suspended")

    outcome = _status(rig, member, "active")

    assert outcome.changed and outcome.apps_notified == 1
    (state,) = rig.world.outbox[0].payload["principal_states"]
    assert state["active"] is True


def test_suspending_an_invited_member_changes_no_effective_access_so_apps_are_not_told(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id, status="invited", membership_status="invited")

    outcome = _status(rig, member, "suspended")

    assert outcome.changed and outcome.apps_notified == 0 and rig.world.outbox == []


@pytest.mark.parametrize(
    ("current", "target"),
    [("revoked", "active"), ("revoked", "suspended"), ("invited", "active"), ("active", "invited")],
)
def test_lifecycle_steps_that_are_not_allowed_are_refused(rig: AdminRig, current: str, target: str) -> None:
    member = rig.world.add_person(rig.tenant_id, membership_status=current)

    with pytest.raises(InvalidMembershipTransitionError):
        _status(rig, member, target)

    assert rig.world.tenant(rig.tenant_id).members[member.membership_id].status == current


def test_repeating_a_status_changes_nothing_but_still_ends_sessions(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id, membership_status="suspended")
    rig.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True)

    outcome = _status(rig, member, "suspended")

    assert not outcome.changed and outcome.apps_notified == 0
    assert rig.world.outbox == [] and rig.sessions.items == {}


def test_an_unavailable_outbox_rolls_the_status_change_back(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)
    rig.store.fail_on_enqueue = True

    with pytest.raises(RuntimeError):
        _status(rig, member, "suspended")

    assert rig.world.tenant(rig.tenant_id).members[member.membership_id].status == "active"
    assert _events(rig) == []


def test_an_unknown_membership_is_not_found(rig: AdminRig) -> None:
    ghost = rig.world.add_person(uuid4())
    with pytest.raises(RegistryEntityNotFoundError):
        _status(rig, ghost, "suspended")


# --- person lifecycle -------------------------------------------------------------------------


def _principal_status(rig: AdminRig, principal_id, status: str):  # type: ignore[no-untyped-def]
    return SetPrincipalStatus(rig.context).execute(principal_id=principal_id, status=status, actor=ACTOR)


def test_disabling_a_person_locks_them_out_everywhere_then_disables_upstream(rig: AdminRig) -> None:
    other_tenant = uuid4()
    rig.world.subscribe_app(other_tenant, rig.app_id, "piggies")
    member = rig.world.add_person(rig.tenant_id)
    # The same person is also a member of a second tenant.
    twin = rig.world.add_member(other_tenant, email=member.email)
    twin.principal_id = member.principal_id
    outsider_tenant = uuid4()
    rig.world.subscribe_app(outsider_tenant, rig.app_id, "piggies")
    rig.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True)

    outcome = _principal_status(rig, member.principal_id, "disabled")

    assert outcome.changed and outcome.tenants_notified == 2
    assert rig.world.principals[member.principal_id].status == "disabled"
    assert rig.sessions.items == {}
    assert sorted({row.tenant_id for row in rig.world.outbox}) == sorted({rig.tenant_id, other_tenant})
    assert all(row.payload["principal_states"][0]["active"] is False for row in rig.world.outbox)
    assert [kind for kind, _ in rig.directory.calls] == ["disable"]
    assert len(_events(rig, "principal.disabled")) == 1
    assert rig.world.tenant(outsider_tenant).events == []


def test_a_directory_outage_still_leaves_the_person_locked_out_and_a_retry_converges(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)
    rig.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True)
    rig.directory.fail_with = directory_down()

    with pytest.raises(DirectoryUnavailableError):
        _principal_status(rig, member.principal_id, "disabled")

    assert rig.world.principals[member.principal_id].status == "disabled"
    assert rig.sessions.items == {} and rig.world.outbox

    rig.directory.fail_with = None
    retry = _principal_status(rig, member.principal_id, "disabled")
    assert not retry.changed
    assert [kind for kind, _ in rig.directory.calls].count("disable") == 2


def test_disabling_without_a_directory_still_locks_out_locally_then_reports_it() -> None:
    rig = make_admin_rig(with_directory=False)
    member = rig.world.add_person(rig.tenant_id)

    with pytest.raises(DirectoryNotConfiguredError):
        _principal_status(rig, member.principal_id, "disabled")

    assert rig.world.principals[member.principal_id].status == "disabled"


def test_enabling_re_enables_upstream_first_then_syncs_apps(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id, status="disabled")

    outcome = _principal_status(rig, member.principal_id, "active")

    assert outcome.changed and outcome.tenants_notified == 1
    assert [kind for kind, _ in rig.directory.calls] == ["enable"]
    assert rig.world.principals[member.principal_id].status == "active"
    assert rig.world.outbox[0].payload["principal_states"][0]["active"] is True


def test_an_invited_person_cannot_be_activated_by_an_operator(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id, status="invited", membership_status="invited")

    with pytest.raises(InvalidMembershipTransitionError):
        _principal_status(rig, member.principal_id, "active")


def test_a_failed_enable_upstream_keeps_the_person_disabled(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id, status="disabled")
    rig.directory.fail_with = directory_down()

    with pytest.raises(DirectoryUnavailableError):
        _principal_status(rig, member.principal_id, "active")

    assert rig.world.principals[member.principal_id].status == "disabled"


def test_unknown_people_are_not_found(rig: AdminRig) -> None:
    with pytest.raises(RegistryEntityNotFoundError):
        _principal_status(rig, uuid4(), "disabled")
    with pytest.raises(RegistryEntityNotFoundError):
        SignOutPrincipal(rig.context).execute(principal_id=uuid4(), actor=ACTOR)


def test_forced_sign_out_ends_sessions_and_upstream_tokens_without_disabling(rig: AdminRig) -> None:
    member = rig.world.add_person(rig.tenant_id)
    rig.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True)
    rig.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=False)

    removed = SignOutPrincipal(rig.context).execute(principal_id=member.principal_id, actor=ACTOR)

    assert removed == 2 and rig.sessions.items == {}
    assert [kind for kind, _ in rig.directory.calls] == ["sign_out"]
    assert rig.world.principals[member.principal_id].status == "active"
    assert rig.world.outbox == []
    assert len(_events(rig, "principal.signed_out")) == 1
