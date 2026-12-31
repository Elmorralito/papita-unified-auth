"""Console read APIs over the SQL adapters, shared by the SQLite and PostgreSQL tests.

Seeds grants, scopes and audit rows through the real adapters, then reads them back the way the
console does, including the tenant boundary and the correlation-id filter.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import uuid4

import pytest
from papita.data.outbox import PENDING, SENT
from sqlalchemy import update

from admin_fakes import CURSOR_KEY, FakeDirectory
from papita_unified_auth.application.access_views import ReadAccessState
from papita_unified_auth.application.admin import AdminContext, SetTenantAdmin
from papita_unified_auth.application.admin_ports import AuditFilter
from papita_unified_auth.application.operator import ListPlatformOperators, SetPlatformOperator
from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.application.registry import (
    Actor,
    GrantRole,
    PublishAppManifest,
    RegistryContext,
)
from papita_unified_auth.domain.entities import MembershipKind, RoleSource
from papita_unified_auth.domain.errors import LastOperatorProtectedError
from papita_unified_auth.domain.registry import ScopeRecord
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.bootstrap import (
    bootstrap_operator,
    prepare_break_glass_operator,
    revoke_operator,
)
from papita_unified_auth.infrastructure.sql_admin import SqlAdminStore
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from papita_unified_auth.infrastructure.sql_registry import (
    SqlAdminDirectory,
    SqlManifestStore,
    SqlRegistryStore,
)
from registry_fakes import APP_SLUG, NOW, MutableClock, manifest_payload
from registry_sql_scenario import Seeded
from sso_fakes import FakeSessions


def run_console_reads_scenario(sessions: Any, ids: Seeded) -> None:  # noqa: PLR0915
    """Members, grants, scopes and the audit correlation filter, each scoped to its tenant."""
    store = SqlAdminStore(sessions)
    region, site = uuid4(), uuid4()
    with store.transaction(ids.tenant_id) as tx:
        for scope_id, kind, name, parent in (
            (region, "region", "North", None),
            (site, "site", "Barn 1", region),
        ):
            tx.save_scope(
                ids.app_id,
                ScopeRecord(
                    id=scope_id,
                    scope_type=kind,
                    external_scope_id=name.lower().replace(" ", "-"),
                    parent_id=parent,
                    display_name=name,
                    active=True,
                    applied_at=NOW,
                ),
            )
        kept = tx.add_grant(
            app_id=ids.app_id,
            membership_id=ids.internal_membership,
            role_source=RoleSource.MANIFEST_BUILTIN,
            role_code="site_manager",
            scope_instance_id=site,
            granted_by=None,
            expires_at=NOW + timedelta(days=1),
            sync_revision=1,
        )
        gone = tx.add_grant(
            app_id=ids.app_id,
            membership_id=ids.second_membership,
            role_source=RoleSource.MANIFEST_BUILTIN,
            role_code="admin",
            scope_instance_id=None,
            granted_by=None,
            expires_at=None,
            sync_revision=2,
        )
        tx.revoke_grant(gone, at=NOW, sync_revision=3)

    with store.transaction(ids.tenant_id) as tx:
        members = tx.members()
        grants = tx.grants(ids.app_id)
        scopes = tx.scopes(ids.app_id)
    # earlier scenarios on the same database may have invited more people
    assert [m.email for m in members] == sorted(m.email for m in members)
    members = tuple(m for m in members if m.principal_id in set(ids.principals))
    assert [m.email for m in members] == ["person0@example.com", "person1@example.com", "person2@example.com"]
    guest = members[2]
    assert guest.kind is MembershipKind.EXTERNAL_COLLABORATOR and guest.expires_at is not None
    assert (members[0].principal_status, members[0].status) == ("active", "active")
    assert [(g.grant_id, g.role_code, g.scope_instance_id) for g in grants] == [(kept, "site_manager", site)]
    assert [(s.scope_type, s.display_name, s.parent_id) for s in scopes] == [
        ("region", "North", None),
        ("site", "Barn 1", region),
    ]

    # the other tenant sees none of it
    with store.transaction(ids.other_tenant_id) as tx:
        seeded = {ids.internal_membership, ids.second_membership, ids.guest_membership}
        assert not {m.membership_id for m in tx.members()} & seeded
        assert (tx.grants(ids.app_id), tx.scopes(ids.app_id)) == ((), ())

    # correlation filter
    with sessions.tenant_session(ids.tenant_id) as s, s.begin():
        for action, correlation in (("a.one", "req-1"), ("a.two", "req-2"), ("a.three", None)):
            s.add(
                models.AuditEventModel(
                    tenant_id=ids.tenant_id,
                    actor_type="system",
                    action=action,
                    target_type="thing",
                    target_id="1",
                    correlation_id=correlation,
                    metadata_json={},
                )
            )
    with store.transaction(ids.tenant_id) as tx:
        followed = tx.list_audit(AuditFilter(correlation_id="req-1"), after=None, limit=10)
        everything = tx.list_audit(AuditFilter(), after=None, limit=50)
    assert [event.action for event in followed] == ["a.one"]
    assert {"a.one", "a.two", "a.three"} <= {event.action for event in everything}

    # -- delegated tenant_admin SQL directory, sync-status outbox metrics, and operator guards -------
    clock = MutableClock(NOW)
    fake_sessions = FakeSessions()
    admin_context = AdminContext(
        store=store,
        sessions=fake_sessions,  # type: ignore[arg-type]
        clock=clock,
        cursor_key=CURSOR_KEY,
        directory=FakeDirectory(),  # type: ignore[arg-type]
    )
    app_view = RegisteredAppView(
        app_id=ids.app_id,
        slug=APP_SLUG,
        active=True,
        allowed_zones=frozenset({"public", "vpn", "lan"}),
        require_mfa_zones=frozenset(),
        callback_uris=frozenset(),
    )
    op_actor = Actor(principal_id=None, actor_type="platform_operator")

    # Promote member to tenant_admin and verify SQL directory & broker resolution
    promoted_ta = SetTenantAdmin(admin_context).execute(
        tenant_id=ids.tenant_id,
        membership_id=ids.internal_membership,
        tenant_admin=True,
        actor=op_actor,
    )
    assert promoted_ta.changed and promoted_ta.tenant_admin is True
    directory = SqlAdminDirectory(sessions)
    assert directory.administered_tenant_ids(ids.principals[0]) == frozenset({ids.tenant_id})
    broker_view = SqlBrokerRepository(sessions).get_principal_view(ids.principals[0])
    assert broker_view is not None and broker_view.administered_tenant_ids == frozenset({ids.tenant_id})

    # Demoting revokes live sessions and clears administered tenants
    fake_sessions.create(principal_id=ids.principals[0], tenant_id=ids.tenant_id, mfa_verified=True)
    demoted_ta = SetTenantAdmin(admin_context).execute(
        tenant_id=ids.tenant_id,
        membership_id=ids.internal_membership,
        tenant_admin=False,
        actor=op_actor,
    )
    assert demoted_ta.changed and demoted_ta.sessions_revoked == 1
    assert directory.administered_tenant_ids(ids.principals[0]) == frozenset()

    # Sync-status tracks grant creation, simulated failed delivery (sanitized), and successful delivery
    with sessions.unscoped_session(reason="reset_outbox_for_sync_status_test") as s, s.begin():
        s.execute(update(models.OUTBOX_TABLE).values(status=SENT, last_error=None))

    initial_sync = ReadAccessState(admin_context).sync_status(app=app_view, tenant_id=ids.tenant_id)
    assert initial_sync.pending_outbox_count == 0
    assert initial_sync.oldest_pending_age_seconds is None
    assert initial_sync.last_delivery_error_class is None

    reg_ctx = RegistryContext(SqlManifestStore(sessions), SqlRegistryStore(sessions), clock)
    PublishAppManifest(reg_ctx).execute(app=app_view, payload=manifest_payload())
    GrantRole(reg_ctx).execute(
        app=app_view,
        tenant_id=ids.tenant_id,
        membership_id=ids.second_membership,
        role_code="site_manager",
        scope_instance_id=site,
        expires_at=None,
        actor=op_actor,
    )
    clock.advance(seconds=42)
    queued_sync = ReadAccessState(admin_context).sync_status(app=app_view, tenant_id=ids.tenant_id)
    assert queued_sync.last_sync_revision == initial_sync.last_sync_revision + 1
    assert queued_sync.pending_outbox_count == 1
    assert queued_sync.oldest_pending_age_seconds is not None
    assert queued_sync.last_delivery_error_class is None

    # Simulate a failed delivery containing sensitive webhook text -> only closed error class is exposed
    with sessions.unscoped_session(reason="simulate_failed_outbox_delivery") as s, s.begin():
        s.execute(
            update(models.OUTBOX_TABLE)
            .where(models.OUTBOX_TABLE.c.status == PENDING)
            .values(
                last_error=(
                    "GrantSyncDeliveryError: the application answered 502 "
                    "https://secret-webhook.internal/hook?token=pua_secret"
                )
            )
        )
    failed_sync = ReadAccessState(admin_context).sync_status(app=app_view, tenant_id=ids.tenant_id)
    assert failed_sync.pending_outbox_count == 1
    assert failed_sync.last_delivery_error_class == "HttpStatus502"

    # Simulate successful delivery
    with sessions.unscoped_session(reason="simulate_sent_outbox_delivery") as s, s.begin():
        s.execute(
            update(models.OUTBOX_TABLE)
            .where(models.OUTBOX_TABLE.c.status == PENDING)
            .values(status=SENT, last_error=None)
        )
    delivered_sync = ReadAccessState(admin_context).sync_status(app=app_view, tenant_id=ids.tenant_id)
    assert delivered_sync.pending_outbox_count == 0
    assert delivered_sync.oldest_pending_age_seconds is None
    assert delivered_sync.last_delivery_error_class is None

    # Platform operator management, last-operator guard, CLI revoke-operator & break-glass prep
    first_op = bootstrap_operator(
        sessions,
        email="ops-one@example.com",
        display_name="Ops One",
        issuer="https://cognito.example.com/pool",
        subject="sub-ops-one",
    )
    assert [op.email for op in ListPlatformOperators(admin_context).execute()] == ["ops-one@example.com"]
    with pytest.raises(LastOperatorProtectedError):
        SetPlatformOperator(admin_context).execute(
            principal_id=first_op,
            platform_operator=False,
            actor=op_actor,
        )

    second_op = ids.principals[0]
    SetPlatformOperator(admin_context).execute(
        principal_id=second_op,
        platform_operator=True,
        actor=op_actor,
    )
    assert len(ListPlatformOperators(admin_context).execute()) == 2
    prepared = prepare_break_glass_operator(sessions, email="ops-one@example.com", ttl_seconds=300)
    assert prepared == first_op

    fake_sessions.create(principal_id=second_op, tenant_id=ids.tenant_id, mfa_verified=True)
    demoted_op = SetPlatformOperator(admin_context).execute(
        principal_id=second_op,
        platform_operator=False,
        actor=op_actor,
    )
    assert demoted_op.changed and demoted_op.sessions_revoked == 1

    # Break-glass CLI revoke-operator can demote even the last operator when database access is held
    revoked_id, was_changed = revoke_operator(sessions, email="ops-one@example.com")
    assert revoked_id == first_op and was_changed is True
    assert ListPlatformOperators(admin_context).execute() == ()
