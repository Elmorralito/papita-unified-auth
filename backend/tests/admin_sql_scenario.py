"""Administration scenario over the SQL adapters, shared by the SQLite and PostgreSQL tests.

Drives the real use cases and the broker repository, then reads the tables directly, so it proves the
SQL (policy upsert, keyset paging, principal/identity/membership writes, first-sign-in activation,
fan-out across tenants, outbox and audit) and not only the logic the in-memory store covers.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from papita.core.pagination import PageRequest
from sqlalchemy import func, select

from admin_fakes import CURSOR_KEY, FakeDirectory
from papita_unified_auth.application.admin import (
    AdminContext,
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
from papita_unified_auth.domain.errors import ChannelPolicyInvalidError
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.sql_admin import SqlAdminStore
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from registry_fakes import APP_SLUG, MutableClock
from registry_sql_scenario import Seeded, _outbox_batches
from sso_fakes import FakeSessions

ACTOR = Actor(principal_id=None, actor_type="platform_operator")


def _count(sessions: Any, tenant_id: Any, model: Any, *where: Any) -> int:
    with sessions.tenant_session(tenant_id) as s, s.begin():
        return int(s.scalar(select(func.count()).select_from(model).where(*where)) or 0)


def _audit_actions(sessions: Any, tenant_id: Any) -> list[str]:
    with sessions.tenant_session(tenant_id) as s, s.begin():
        return list(
            s.scalars(select(models.AuditEventModel.action).order_by(models.AuditEventModel.occurred_at))
        )


def run_admin_scenario(  # noqa: PLR0915
    sessions: Any, ids: Seeded, clock: MutableClock, *, microsecond_timestamps: bool = True
) -> None:
    """Run the scenario against ``sessions`` seeded by ``registry_sql_scenario.seed``.

    Keyset paging compares ``occurred_at`` for equality with the cursor, which needs the sub-second
    precision of PostgreSQL. SQLite's ``CURRENT_TIMESTAMP`` stores whole seconds, so its runner turns
    ``microsecond_timestamps`` off and the paging assertions run only in the PostgreSQL test.
    """
    directory = FakeDirectory()
    broker_sessions = FakeSessions()
    context = AdminContext(
        store=SqlAdminStore(sessions),
        sessions=broker_sessions,  # type: ignore[arg-type]
        clock=clock,
        cursor_key=CURSOR_KEY,
        directory=directory,  # type: ignore[arg-type]
    )
    app = RegisteredAppView(
        app_id=ids.app_id,
        slug=APP_SLUG,
        active=True,
        allowed_zones=frozenset({"public", "vpn", "lan"}),
        require_mfa_zones=frozenset(),
        callback_uris=frozenset(),
    )
    broker = SqlBrokerRepository(sessions)
    member = ids.internal_membership

    # -- channel policies: upsert, ceilings, and the broker reads exactly what was stored ------------
    SetChannelPolicy(context).execute(
        app=app,
        tenant_id=ids.tenant_id,
        membership_id=member,
        allowed_zones=["vpn", "lan"],
        require_mfa=True,
        max_ticket_ttl_seconds=300,
        actor=ACTOR,
    )
    SetChannelPolicy(context).execute(
        app=app,
        tenant_id=ids.tenant_id,
        membership_id=member,
        allowed_zones=["vpn"],
        require_mfa=True,
        max_ticket_ttl_seconds=240,
        actor=ACTOR,
    )
    assert (
        _count(
            sessions,
            ids.tenant_id,
            models.ChannelAccessPolicyModel,
            models.ChannelAccessPolicyModel.tenant_id == ids.tenant_id,
        )
        == 1
    )
    policy = broker.load_policy(tenant_id=ids.tenant_id, principal_id=ids.principals[0], app=app)
    assert policy.member_allowed_zones == frozenset({"vpn"})
    assert policy.member_require_mfa is True and policy.max_ticket_ttl_seconds == 240
    narrow = RegisteredAppView(
        app_id=ids.app_id,
        slug=APP_SLUG,
        active=True,
        allowed_zones=frozenset({"vpn"}),
        require_mfa_zones=frozenset(),
        callback_uris=frozenset(),
    )
    with pytest.raises(ChannelPolicyInvalidError):
        SetChannelPolicy(context).execute(
            app=narrow,
            tenant_id=ids.tenant_id,
            membership_id=member,
            allowed_zones=["lan"],
            require_mfa=False,
            max_ticket_ttl_seconds=300,
            actor=ACTOR,
        )
    listed = ReadChannelPolicies(context).all(app=app, tenant_id=ids.tenant_id)
    assert [p.membership_id for p in listed] == [member]

    # -- invitations: upstream first, then principal + identity + membership in one go -------------
    clock.advance(seconds=1)
    invited = InviteMember(context).execute(
        tenant_id=ids.tenant_id,
        email="New.Hire@Example.com",
        display_name="New Hire",
        kind=MembershipKind.INTERNAL,
        expires_at=None,
        actor=ACTOR,
    )
    assert invited.created_principal and invited.created_membership
    with sessions.unscoped_session(reason="test_read_principals") as s, s.begin():
        principal = s.get(models.PrincipalModel, invited.principal_id)
        assert principal is not None
        assert principal.primary_email == "new.hire@example.com" and principal.status == "invited"
        identities = s.scalars(
            select(models.ExternalIdentityModel).where(
                models.ExternalIdentityModel.principal_id == invited.principal_id
            )
        ).all()
        assert len(identities) == 1
        issuer, subject = identities[0].issuer, identities[0].subject
    repeat = InviteMember(context).execute(
        tenant_id=ids.tenant_id,
        email="new.hire@example.com",
        display_name="New Hire",
        kind=MembershipKind.INTERNAL,
        expires_at=None,
        actor=ACTOR,
    )
    assert repeat.membership_id == invited.membership_id and not repeat.created_membership
    assert [call for call in directory.calls if call[0] == "invite"] == [("invite", "new.hire@example.com")]

    # a known person (already linked upstream) joins the other tenant without a second upstream user
    SqlAdminStore(sessions).link_identity(
        principal_id=ids.principals[0], issuer="https://cognito.example.com/pool", subject="seeded-sub-0001"
    )
    joined = InviteMember(context).execute(
        tenant_id=ids.other_tenant_id,
        email="person0@example.com",
        display_name="Person 0",
        kind=MembershipKind.EXTERNAL_COLLABORATOR,
        expires_at=clock.now() + timedelta(days=30),
        actor=ACTOR,
    )
    assert joined.principal_id == ids.principals[0] and joined.created_membership
    assert len([c for c in directory.calls if c[0] == "invite"]) == 1

    # -- first verified sign-in activates the invitation, and only that ----------------------------
    view = broker.find_principal_by_identity(issuer, subject)
    assert view is not None and view.awaiting_first_sign_in and not view.active
    app_for_policy = app
    before = broker.load_policy(
        tenant_id=ids.tenant_id, principal_id=invited.principal_id, app=app_for_policy
    )
    assert before.membership_active is False and before.principal_active is False
    broker.activate_first_sign_in(tenant_id=ids.tenant_id, principal_id=invited.principal_id)
    broker.activate_first_sign_in(tenant_id=ids.tenant_id, principal_id=invited.principal_id)
    view = broker.find_principal_by_identity(issuer, subject)
    assert view is not None and view.active and not view.awaiting_first_sign_in
    after = broker.load_policy(tenant_id=ids.tenant_id, principal_id=invited.principal_id, app=app_for_policy)
    assert after.membership_active is True and after.principal_active is True
    assert _audit_actions(sessions, ids.tenant_id).count("principal.first_sign_in") == 1

    # -- a suspended invitation is never activated by signing in -----------------------------------
    SetMembershipStatus(context).execute(
        tenant_id=ids.other_tenant_id, membership_id=joined.membership_id, status="suspended", actor=ACTOR
    )
    broker.activate_first_sign_in(tenant_id=ids.other_tenant_id, principal_id=ids.principals[0])
    with sessions.tenant_session(ids.other_tenant_id) as s, s.begin():
        row = s.get(models.TenantMembershipModel, (ids.other_tenant_id, joined.membership_id))
        assert row is not None and row.status == "suspended"

    # -- membership suspend: status, revision, outbox and audit move together ----------------------
    batches_before = len(_outbox_batches(sessions))
    broker_sessions.create(principal_id=ids.principals[1], tenant_id=ids.tenant_id, mfa_verified=True)
    outcome = SetMembershipStatus(context).execute(
        tenant_id=ids.tenant_id, membership_id=ids.second_membership, status="suspended", actor=ACTOR
    )
    assert outcome.changed and outcome.apps_notified == 1
    assert broker_sessions.items == {}
    batches = _outbox_batches(sessions)
    assert len(batches) == batches_before + 1
    (state,) = batches[-1].principal_states
    assert state.principal_id == ids.principals[1] and state.active is False
    with sessions.tenant_session(ids.tenant_id) as s, s.begin():
        subscription = s.scalars(select(models.TenantAppSubscriptionModel)).one()
        assert subscription.last_sync_revision == batches[-1].sync_revision
    reinstated = SetMembershipStatus(context).execute(
        tenant_id=ids.tenant_id, membership_id=ids.second_membership, status="active", actor=ACTOR
    )
    assert reinstated.changed
    assert _outbox_batches(sessions)[-1].principal_states[0].active is True

    # -- person-wide disable and sign-out: both tenants are visited, directory comes last ----------
    clock.advance(seconds=1)
    disabled = SetPrincipalStatus(context).execute(
        principal_id=ids.principals[0], status="disabled", actor=ACTOR
    )
    assert disabled.changed and disabled.tenants_notified == 2
    with sessions.unscoped_session(reason="test_read_principals") as s, s.begin():
        assert s.get(models.PrincipalModel, ids.principals[0]).status == "disabled"  # type: ignore[union-attr]
    assert "principal.disabled" in _audit_actions(sessions, ids.tenant_id)
    assert "principal.disabled" in _audit_actions(sessions, ids.other_tenant_id)
    assert directory.calls[-1][0] == "disable"
    SetPrincipalStatus(context).execute(principal_id=ids.principals[0], status="active", actor=ACTOR)
    assert directory.calls[-1][0] == "enable"
    SignOutPrincipal(context).execute(principal_id=ids.principals[1], actor=ACTOR)
    assert "principal.signed_out" in _audit_actions(sessions, ids.tenant_id)

    # -- audit explorer: keyset paging over real rows, tenant isolated, filters applied -----------
    total = _count(
        sessions, ids.tenant_id, models.AuditEventModel, models.AuditEventModel.tenant_id == ids.tenant_id
    )
    assert total >= 8
    query = QueryAuditEvents(context)
    if microsecond_timestamps:
        seen = []
        cursor = None
        while True:
            page = query.execute(
                tenant_id=ids.tenant_id, audit_filter=AuditFilter(), page=PageRequest(limit=3, cursor=cursor)
            )
            seen.extend(page.items)
            cursor = page.next_cursor
            if cursor is None:
                break
        assert len(seen) == total and len({e.event_id for e in seen}) == total
        keys = [(e.occurred_at, e.event_id) for e in seen]
        assert keys == sorted(keys, reverse=True)
    only = query.execute(
        tenant_id=ids.tenant_id,
        audit_filter=AuditFilter(action="channel_policy.set"),
        page=PageRequest(limit=50),
    )
    assert [e.action for e in only.items] == ["channel_policy.set"] * 2
    assert all(e.metadata for e in only.items)
    epoch = datetime(2000, 1, 1, tzinfo=UTC)
    everything = query.execute(
        tenant_id=ids.tenant_id, audit_filter=AuditFilter(since=epoch), page=PageRequest(limit=200)
    )
    nothing = query.execute(
        tenant_id=ids.tenant_id, audit_filter=AuditFilter(until=epoch), page=PageRequest(limit=200)
    )
    assert len(everything.items) == total and nothing.items == ()
    other = query.execute(
        tenant_id=ids.other_tenant_id, audit_filter=AuditFilter(), page=PageRequest(limit=200)
    )
    assert all(e.target_id != str(ids.second_membership) for e in other.items)
