"""One end-to-end registry scenario over the SQL adapters, shared by the SQLite and PostgreSQL tests.

The scenario drives the real use cases and then inspects tables directly, so it proves the SQL
(queries, revision counter, outbox, audit) and not only the logic the in-memory store covers.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from papita.auth.contract import AppAccessManifest, GrantSyncBatch, RoleTemplateSpec, ScopeInstanceEvent
from sqlalchemy import func, select

from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.application.registry import (
    Actor,
    DefineCustomRole,
    GetGrantsSnapshot,
    GrantRole,
    PublishAppManifest,
    RegistryContext,
    RevokeGrant,
    SyncScopeInstances,
)
from papita_unified_auth.domain.errors import ManifestBreakingChangeError
from papita_unified_auth.domain.registry import ScopeOutcome
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.sql_registry import (
    GRANT_SYNC_TOPIC,
    SqlManifestStore,
    SqlRegistryStore,
    SqlRegistryTx,
)
from papita_unified_auth.presentation.machine_auth import M2M_CREDENTIAL_PREFIX
from registry_fakes import APP_SLUG, NOW, MutableClock, manifest_payload

ACTOR = Actor(principal_id=None, actor_type="principal")


class Seeded:
    """Identifiers of the rows the scenario starts from."""

    def __init__(self) -> None:
        self.tenant_id = uuid4()
        self.other_tenant_id = uuid4()
        self.app_id = uuid4()
        self.internal_membership = uuid4()
        self.second_membership = uuid4()
        self.guest_membership = uuid4()
        self.principals = [uuid4(), uuid4(), uuid4()]


def seed(sessions: Any, *, guest_ends_at: Any) -> Seeded:
    """Insert two tenants, one application and three members of the first tenant."""
    ids = Seeded()
    with sessions.unscoped_session(reason="test_seed_registry") as s, s.begin():
        s.add(models.TenantModel(id=ids.tenant_id, slug="acme", display_name="Acme"))
        s.add(models.TenantModel(id=ids.other_tenant_id, slug="globex", display_name="Globex"))
        for index, principal_id in enumerate(ids.principals):
            s.add(
                models.PrincipalModel(
                    id=principal_id,
                    primary_email=f"person{index}@example.com",
                    email_verified=True,
                    display_name=f"Person {index}",
                    status="active",
                )
            )
        s.add(
            models.AppRegistrationModel(
                id=ids.app_id,
                slug=APP_SLUG,
                display_name="Piggies",
                status="active",
                allowed_zones=["public", "vpn", "lan"],
                require_mfa_zones=[],
                callback_uris=["https://app.example.com/callback"],
                m2m_token_prefix=M2M_CREDENTIAL_PREFIX,
                m2m_token_hash="0" * 64,
            )
        )
    with sessions.tenant_session(ids.tenant_id) as s, s.begin():
        s.add(
            models.TenantAppSubscriptionModel(
                tenant_id=ids.tenant_id,
                app_id=ids.app_id,
                enabled=True,
                zone_ceiling=["public", "vpn", "lan"],
            )
        )
        for membership_id, principal_id, kind, expires_at in (
            (ids.internal_membership, ids.principals[0], "internal", None),
            (ids.second_membership, ids.principals[1], "internal", None),
            (ids.guest_membership, ids.principals[2], "external_collaborator", guest_ends_at),
        ):
            s.add(
                models.TenantMembershipModel(
                    tenant_id=ids.tenant_id,
                    id=membership_id,
                    principal_id=principal_id,
                    membership_kind=kind,
                    status="active",
                    expires_at=expires_at,
                )
            )
    return ids


def _count(sessions: Any, tenant_id: UUID, model: Any) -> int:
    with sessions.tenant_session(tenant_id) as s, s.begin():
        return int(s.scalar(select(func.count()).select_from(model)) or 0)


def _revision(sessions: Any, ids: Seeded) -> int:
    with sessions.tenant_session(ids.tenant_id) as s, s.begin():
        return int(s.scalar(select(models.TenantAppSubscriptionModel.last_sync_revision)) or 0)


def _outbox_batches(sessions: Any) -> list[GrantSyncBatch]:
    with sessions.unscoped_session(reason="test_read_outbox") as s, s.begin():
        rows = s.execute(
            select(models.OUTBOX_TABLE.c.payload, models.OUTBOX_TABLE.c.topic).order_by(
                models.OUTBOX_TABLE.c.created_at, models.OUTBOX_TABLE.c.id
            )
        ).all()
    assert {topic for _, topic in rows} <= {GRANT_SYNC_TOPIC}
    return sorted(
        (GrantSyncBatch.model_validate(payload["batch"]) for payload, _ in rows),
        key=lambda b: b.sync_revision,
    )


def run_registry_scenario(sessions: Any, ids: Seeded, clock: MutableClock) -> None:  # noqa: PLR0915
    """Publish, sync, grant, migrate, expire and roll back; assert rows after each step."""
    context = RegistryContext(SqlManifestStore(sessions), SqlRegistryStore(sessions), clock)
    app = RegisteredAppView(
        app_id=ids.app_id,
        slug=APP_SLUG,
        active=True,
        allowed_zones=frozenset({"public", "vpn", "lan"}),
        require_mfa_zones=frozenset(),
        callback_uris=frozenset(),
    )

    # manifests: versioned, fingerprinted, republishing is a no-op
    publisher = PublishAppManifest(context)
    first = publisher.execute(app=app, payload=manifest_payload())
    again = publisher.execute(app=app, payload=manifest_payload())
    assert (first.version_number, first.created, again.created) == (1, True, False)
    with sessions.unscoped_session(reason="test_read_manifest") as s, s.begin():
        registration = s.get(models.AppRegistrationModel, ids.app_id)
        assert registration is not None
        assert registration.active_manifest_version_id is not None
        assert s.scalar(select(func.count()).select_from(models.AppManifestVersionModel)) == 1

    # scopes: parent first, replay is idempotent, hierarchy is stored
    sync = SyncScopeInstances(context)

    def event(operation: str, kind: str, external: str, parent: str | None = None, at: Any = None) -> Any:
        return ScopeInstanceEvent(
            app_slug=APP_SLUG,
            tenant_id=ids.tenant_id,
            operation=operation,  # type: ignore[arg-type]
            scope_type=kind,
            external_scope_id=external,
            parent_external_scope_id=parent,
            display_name=external.title(),
            occurred_at=at or clock.now(),
        )

    results = sync.execute(
        app=app,
        events=[
            event("upsert", "site", "farm-1", "north", NOW + timedelta(seconds=2)),
            event("upsert", "region", "north", at=NOW + timedelta(seconds=1)),
        ],
    )
    assert [r.outcome for r in results] == [ScopeOutcome.CREATED, ScopeOutcome.CREATED]
    assert (
        sync.execute(app=app, events=[event("upsert", "region", "north", at=NOW + timedelta(seconds=1))])[
            0
        ].outcome
        is ScopeOutcome.UNCHANGED
    )
    with sessions.tenant_session(ids.tenant_id) as s, s.begin():
        site = s.scalars(
            select(models.ScopeInstanceModel).where(models.ScopeInstanceModel.scope_type == "site")
        ).one()
        region = s.scalars(
            select(models.ScopeInstanceModel).where(models.ScopeInstanceModel.scope_type == "region")
        ).one()
        assert site.parent_scope_instance_id == region.id
        site_id = site.id

    # grants: revision counter, grant rows, audit rows and outbox rows move together
    grant = GrantRole(context)
    scoped = grant.execute(
        app=app,
        tenant_id=ids.tenant_id,
        membership_id=ids.internal_membership,
        role_code="site_manager",
        scope_instance_id=site_id,
        expires_at=None,
        actor=ACTOR,
    )
    wide = grant.execute(
        app=app,
        tenant_id=ids.tenant_id,
        membership_id=ids.second_membership,
        role_code="admin",
        scope_instance_id=None,
        expires_at=None,
        actor=ACTOR,
    )
    assert (scoped.sync_revision, wide.sync_revision) == (1, 2)
    assert _revision(sessions, ids) == 2
    assert _count(sessions, ids.tenant_id, models.PrincipalRoleGrantModel) == 2
    assert _count(sessions, ids.tenant_id, models.AuditEventModel) == 2
    assert [b.sync_revision for b in _outbox_batches(sessions)] == [1, 2]
    repeated = grant.execute(
        app=app,
        tenant_id=ids.tenant_id,
        membership_id=ids.second_membership,
        role_code="admin",
        scope_instance_id=None,
        expires_at=None,
        actor=ACTOR,
    )
    assert not repeated.changed
    assert _revision(sessions, ids) == 2

    # snapshot: scope identifiers as the application knows them
    snapshot = GetGrantsSnapshot(context).execute(app=app, tenant_id=ids.tenant_id)
    assert snapshot.sync_revision == 2
    by_email = {s.email: s for s in snapshot.principal_states}
    [manager] = by_email["person0@example.com"].grants
    assert (manager.role_code, manager.scope_type, manager.external_scope_id) == (
        "site_manager",
        "site",
        "farm-1",
    )

    # breaking change: a role in use cannot be dropped, unless a migration maps it
    without_role = AppAccessManifest.model_validate(manifest_payload()).builtin_roles
    kept = tuple(r for r in without_role if r.code != "site_manager")
    lead = RoleTemplateSpec(
        code="site_lead",
        display_name="Site lead",
        permissions=("inventory:read", "inventory:write"),
        assignable_scope_types=("site",),
    )
    with pytest.raises(ManifestBreakingChangeError, match="site_manager"):
        publisher.execute(app=app, payload=manifest_payload(builtin_roles=kept))
    migrated = publisher.execute(
        app=app,
        payload=manifest_payload(builtin_roles=(*kept, lead), role_migrations={"site_manager": "site_lead"}),
    )
    assert migrated.created
    assert _revision(sessions, ids) == 3
    after = GetGrantsSnapshot(context).execute(app=app, tenant_id=ids.tenant_id)
    assert {s.email: [g.role_code for g in s.grants] for s in after.principal_states}[
        "person0@example.com"
    ] == ["site_lead"]

    # custom role + guest with bounded expiry, then the automatic cutoff
    DefineCustomRole(context).execute(
        app=app,
        tenant_id=ids.tenant_id,
        role_code="reporter",
        display_name="Reporter",
        permissions=["reports:read"],
        assignable_scope_types=[],
        tenant_wide=True,
        actor=ACTOR,
    )
    guest_grant = grant.execute(
        app=app,
        tenant_id=ids.tenant_id,
        membership_id=ids.guest_membership,
        role_code="reporter",
        scope_instance_id=None,
        expires_at=None,
        actor=ACTOR,
    )
    assert guest_grant.changed
    clock.advance(days=8)
    lapsed = GetGrantsSnapshot(context).execute(app=app, tenant_id=ids.tenant_id)
    guest_state = {s.email: s for s in lapsed.principal_states}["person2@example.com"]
    assert not guest_state.active
    assert guest_state.grants == ()

    # revoke; deactivating the region cascades to the site and cuts the grant anchored there
    RevokeGrant(context).execute(app=app, tenant_id=ids.tenant_id, grant_id=wide.grant_id, actor=ACTOR)
    revision_before = _revision(sessions, ids)
    sync.execute(app=app, events=[event("deactivate", "region", "north", at=clock.now())])
    with sessions.tenant_session(ids.tenant_id) as s, s.begin():
        assert not any(row.active for row in s.scalars(select(models.ScopeInstanceModel)))
    assert _revision(sessions, ids) == revision_before + 1
    [cut] = _outbox_batches(sessions)[-1].principal_states
    assert cut.grants == ()
    revision_before += 1

    # atomicity: a failure while queueing the outbox event rolls the grant back with it
    outbox_before = len(_outbox_batches(sessions))
    grants_before = _count(sessions, ids.tenant_id, models.PrincipalRoleGrantModel)
    original = SqlRegistryTx.enqueue_grant_sync

    def boom(self: SqlRegistryTx, *, app_id: UUID, payload: Any) -> None:
        raise RuntimeError("outbox unavailable")

    SqlRegistryTx.enqueue_grant_sync = boom  # type: ignore[method-assign, assignment]
    try:
        with pytest.raises(RuntimeError, match="outbox"):
            grant.execute(
                app=app,
                tenant_id=ids.tenant_id,
                membership_id=ids.internal_membership,
                role_code="reporter",
                scope_instance_id=None,
                expires_at=None,
                actor=ACTOR,
            )
    finally:
        SqlRegistryTx.enqueue_grant_sync = original  # type: ignore[method-assign]
    assert _revision(sessions, ids) == revision_before
    assert _count(sessions, ids.tenant_id, models.PrincipalRoleGrantModel) == grants_before
    assert len(_outbox_batches(sessions)) == outbox_before

    # revisions published for the tenant are gap-free and strictly increasing
    revisions = [b.sync_revision for b in _outbox_batches(sessions)]
    assert revisions == list(range(1, len(revisions) + 1))
