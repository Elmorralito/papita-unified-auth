"""Contract registry use cases against the in-memory transactional store."""

from __future__ import annotations

import itertools
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from papita.auth.contract import (
    AppAccessManifest,
    GrantSyncBatch,
    ModuleSpec,
    RoleTemplateSpec,
    ScopeInstanceEvent,
    ScopeTypeSpec,
)

from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.application.registry import (
    Actor,
    DeactivateCustomRole,
    DefineCustomRole,
    GetGrantsSnapshot,
    GrantRole,
    PublishAppManifest,
    RegistryContext,
    RevokeGrant,
    SyncScopeInstances,
)
from papita_unified_auth.domain.entities import MembershipKind
from papita_unified_auth.domain.errors import (
    AppMismatchError,
    CustomRolesDisabledError,
    InvalidGrantExpiryError,
    InvalidGrantScopeError,
    ManifestBreakingChangeError,
    ManifestUnavailableError,
    ManifestValidationError,
    NotSubscribedError,
    PrincipalInactiveError,
    RegistryEntityNotFoundError,
    ScopeParentMissingError,
    UnknownRoleError,
)
from papita_unified_auth.domain.registry import ScopeOutcome, SyncDecision, decide_sync_delivery
from registry_fakes import (
    NOW,
    FakeManifestStore,
    FakeRegistryStore,
    MutableClock,
    World,
    manifest_payload,
)

APP_SLUG = "piggies"
ADMIN = Actor(principal_id=uuid4(), actor_type="principal")


_manifest = manifest_payload


class Harness:
    """A hub with one application, one subscribed tenant and the use cases wired to fakes."""

    def __init__(self) -> None:
        self.world = World()
        self.clock = MutableClock()
        self.store = FakeRegistryStore(self.world)
        self.context = RegistryContext(FakeManifestStore(self.world), self.store, self.clock)
        self.app = RegisteredAppView(
            app_id=uuid4(),
            slug=APP_SLUG,
            active=True,
            allowed_zones=frozenset({"public", "vpn", "lan"}),
            require_mfa_zones=frozenset(),
            callback_uris=frozenset(),
        )
        self.tenant_id = uuid4()
        self.world.subscribe(self.tenant_id, self.app.app_id)
        self.publish = PublishAppManifest(self.context)
        self.sync = SyncScopeInstances(self.context)
        self.grant = GrantRole(self.context)
        self.revoke = RevokeGrant(self.context)
        self.define_role = DefineCustomRole(self.context)
        self.deactivate_role = DeactivateCustomRole(self.context)
        self.snapshot = GetGrantsSnapshot(self.context)

    def publish_manifest(self, **overrides: Any) -> None:
        self.publish.execute(app=self.app, payload=_manifest(**overrides))

    def scope_event(
        self, operation: str, scope_type: str, external_id: str, parent: str | None = None, **extra: Any
    ) -> ScopeInstanceEvent:
        return ScopeInstanceEvent(
            app_slug=APP_SLUG,
            tenant_id=extra.pop("tenant_id", self.tenant_id),
            operation=operation,  # type: ignore[arg-type]
            scope_type=scope_type,
            external_scope_id=external_id,
            parent_external_scope_id=parent,
            display_name=extra.pop("display_name", external_id.title()),
            occurred_at=extra.pop("occurred_at", self.clock.now()),
        )

    def seed_scopes(self) -> UUID:
        """Create region ``north`` and site ``farm-1``; returns the site's hub id."""
        self.sync.execute(
            app=self.app,
            events=[
                self.scope_event("upsert", "region", "north"),
                self.scope_event("upsert", "site", "farm-1", "north"),
            ],
        )
        return self.scope_id("site", "farm-1")

    def scope_id(self, scope_type: str, external_id: str) -> UUID:
        state = self.world.tenant(self.tenant_id)
        return next(
            record.id
            for _, record in state.scopes.values()
            if record.scope_type == scope_type and record.external_scope_id == external_id
        )

    def member(self, **kwargs: Any) -> UUID:
        return self.world.add_member(self.tenant_id, **kwargs).membership_id

    @property
    def revision(self) -> int:
        return self.world.revision(self.tenant_id, self.app.app_id)

    def batches(self) -> list[GrantSyncBatch]:
        return [GrantSyncBatch.model_validate(row.payload) for row in self.world.outbox]


@pytest.fixture
def hub() -> Harness:
    harness = Harness()
    harness.publish_manifest()
    return harness


# --- manifest publication ---------------------------------------------------------------------


def test_first_publication_creates_version_one_and_republishing_changes_nothing() -> None:
    harness = Harness()
    first = harness.publish.execute(app=harness.app, payload=_manifest())
    again = harness.publish.execute(app=harness.app, payload=_manifest())

    assert (first.version_number, first.created) == (1, True)
    assert (again.version_number, again.created) == (1, False)
    assert first.manifest_sha256 == again.manifest_sha256


def test_a_compatible_change_creates_the_next_version(hub: Harness) -> None:
    extra_module = ModuleSpec(code="labs", display_name="Labs", permissions=("labs:read",))
    changed = _manifest(
        modules=(*AppAccessManifest.model_validate(_manifest()).modules, extra_module),
    )

    result = hub.publish.execute(app=hub.app, payload=changed)

    assert (result.version_number, result.created) == (2, True)


def test_a_manifest_for_another_application_is_refused(hub: Harness) -> None:
    with pytest.raises(AppMismatchError):
        hub.publish.execute(app=hub.app, payload=_manifest(app_slug="other-app"))


def test_an_invalid_manifest_is_rejected_without_echoing_input(hub: Harness) -> None:
    broken = _manifest()
    broken["builtin_roles"][0]["permissions"] = ["not-a-permission"]

    with pytest.raises(ManifestValidationError) as caught:
        hub.publish.execute(app=hub.app, payload=broken)

    assert "not-a-permission" not in str(caught.value)


def test_republishing_a_superseded_version_is_refused(hub: Harness) -> None:
    original = _manifest()
    hub.publish.execute(
        app=hub.app,
        payload=_manifest(
            modules=(
                *AppAccessManifest.model_validate(original).modules,
                ModuleSpec(code="labs", display_name="Labs", permissions=("labs:read",)),
            )
        ),
    )

    with pytest.raises(ManifestValidationError, match="superseded"):
        hub.publish.execute(app=hub.app, payload=original)


def _without_site_manager() -> dict[str, Any]:
    roles = tuple(
        r for r in AppAccessManifest.model_validate(_manifest()).builtin_roles if r.code != "site_manager"
    )
    return _manifest(builtin_roles=roles)


def test_removing_a_role_that_active_grants_use_is_a_breaking_change(hub: Harness) -> None:
    site = hub.seed_scopes()
    hub.grant.execute(
        app=hub.app,
        tenant_id=hub.tenant_id,
        membership_id=hub.member(),
        role_code="site_manager",
        scope_instance_id=site,
        expires_at=None,
        actor=ADMIN,
    )

    with pytest.raises(ManifestBreakingChangeError, match="site_manager"):
        hub.publish.execute(app=hub.app, payload=_without_site_manager())


def test_removing_an_unused_role_is_allowed(hub: Harness) -> None:
    assert hub.publish.execute(app=hub.app, payload=_without_site_manager()).created


def _roles_without_site_manager() -> tuple[RoleTemplateSpec, ...]:
    return tuple(
        r for r in AppAccessManifest.model_validate(_manifest()).builtin_roles if r.code != "site_manager"
    )


def _site_lead() -> RoleTemplateSpec:
    return RoleTemplateSpec(
        code="site_lead",
        display_name="Site lead",
        permissions=("inventory:read", "inventory:write"),
        assignable_scope_types=("site",),
    )


def test_a_role_migration_lets_the_role_go_and_rewrites_its_grants(hub: Harness) -> None:
    site = hub.seed_scopes()
    membership = hub.member()
    hub.grant.execute(
        app=hub.app,
        tenant_id=hub.tenant_id,
        membership_id=membership,
        role_code="site_manager",
        scope_instance_id=site,
        expires_at=None,
        actor=ADMIN,
    )
    revision_before = hub.revision
    migrated = _manifest(
        builtin_roles=(*_roles_without_site_manager(), _site_lead()),
        role_migrations={"site_manager": "site_lead"},
    )

    result = hub.publish.execute(app=hub.app, payload=migrated)

    assert result.created
    snapshot = hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id)
    [state] = snapshot.principal_states
    assert [grant.role_code for grant in state.grants] == ["site_lead"]
    assert snapshot.sync_revision == revision_before + 1
    assert hub.batches()[-1].sync_revision == revision_before + 1


def test_a_migration_onto_a_role_that_cannot_hold_the_old_grants_is_refused(hub: Harness) -> None:
    incompatible = _manifest(
        builtin_roles=_roles_without_site_manager(), role_migrations={"site_manager": "admin"}
    )

    with pytest.raises(ManifestBreakingChangeError, match="cannot anchor"):
        hub.publish.execute(app=hub.app, payload=incompatible)


def test_removing_a_scope_type_with_active_instances_is_a_breaking_change(hub: Harness) -> None:
    hub.seed_scopes()
    roles = tuple(r for r in AppAccessManifest.model_validate(_manifest()).builtin_roles if r.code == "admin")
    without_site = _manifest(
        scope_types=(ScopeTypeSpec(code="region", display_name="Region"),), builtin_roles=roles
    )

    with pytest.raises(ManifestBreakingChangeError, match="site"):
        hub.publish.execute(app=hub.app, payload=without_site)


def test_removing_a_permission_a_custom_role_uses_is_a_breaking_change(hub: Harness) -> None:
    hub.define_role.execute(
        app=hub.app,
        tenant_id=hub.tenant_id,
        role_code="reporter",
        display_name="Reporter",
        permissions=["reports:read"],
        assignable_scope_types=[],
        tenant_wide=True,
        actor=ADMIN,
    )
    modules = (
        ModuleSpec(
            code="inventory", display_name="Inventory", permissions=("inventory:read", "inventory:write")
        ),
    )
    roles = tuple(
        RoleTemplateSpec(
            code=r.code,
            display_name=r.display_name,
            permissions=tuple(p for p in r.permissions if p != "reports:read"),
            assignable_scope_types=r.assignable_scope_types,
            tenant_wide=r.tenant_wide,
        )
        for r in AppAccessManifest.model_validate(_manifest()).builtin_roles
    )

    with pytest.raises(ManifestBreakingChangeError, match="reporter"):
        hub.publish.execute(app=hub.app, payload=_manifest(modules=modules, builtin_roles=roles))


# --- scope sync -------------------------------------------------------------------------------


def test_scope_events_need_a_published_manifest() -> None:
    harness = Harness()
    with pytest.raises(ManifestUnavailableError):
        harness.sync.execute(app=harness.app, events=[harness.scope_event("upsert", "region", "north")])


def test_scope_events_need_a_subscribed_tenant(hub: Harness) -> None:
    with pytest.raises(NotSubscribedError):
        hub.sync.execute(
            app=hub.app, events=[hub.scope_event("upsert", "region", "north", tenant_id=uuid4())]
        )


def test_a_batch_is_applied_parent_first_regardless_of_arrival_order(hub: Harness) -> None:
    child_first = [
        hub.scope_event("upsert", "site", "farm-1", "north", occurred_at=NOW + timedelta(seconds=2)),
        hub.scope_event("upsert", "region", "north", occurred_at=NOW + timedelta(seconds=1)),
    ]

    results = hub.sync.execute(app=hub.app, events=child_first)

    assert [(r.external_scope_id, r.outcome) for r in results] == [
        ("north", ScopeOutcome.CREATED),
        ("farm-1", ScopeOutcome.CREATED),
    ]


def test_a_child_whose_parent_has_not_arrived_is_retryable(hub: Harness) -> None:
    with pytest.raises(ScopeParentMissingError):
        hub.sync.execute(app=hub.app, events=[hub.scope_event("upsert", "site", "farm-1", "north")])


def test_replaying_scope_events_is_idempotent(hub: Harness) -> None:
    events = [hub.scope_event("upsert", "region", "north")]
    hub.sync.execute(app=hub.app, events=events)

    [again] = hub.sync.execute(app=hub.app, events=events)

    assert again.outcome is ScopeOutcome.UNCHANGED


def test_an_older_scope_event_never_overrides_a_newer_one(hub: Harness) -> None:
    hub.sync.execute(
        app=hub.app,
        events=[hub.scope_event("upsert", "region", "north", display_name="New name", occurred_at=NOW)],
    )

    [late] = hub.sync.execute(
        app=hub.app,
        events=[
            hub.scope_event(
                "upsert", "region", "north", display_name="Old name", occurred_at=NOW - timedelta(minutes=5)
            )
        ],
    )

    assert late.outcome is ScopeOutcome.IGNORED_STALE
    state = hub.world.tenant(hub.tenant_id)
    assert next(iter(state.scopes.values()))[1].display_name == "New name"


def test_an_event_for_another_application_is_refused(hub: Harness) -> None:
    foreign = ScopeInstanceEvent(
        app_slug="other-app",
        tenant_id=hub.tenant_id,
        operation="upsert",
        scope_type="region",
        external_scope_id="north",
        display_name="North",
        occurred_at=NOW,
    )
    with pytest.raises(AppMismatchError):
        hub.sync.execute(app=hub.app, events=[foreign])


def test_deactivating_a_scope_cuts_the_grants_anchored_under_it(hub: Harness) -> None:
    site = hub.seed_scopes()
    membership = hub.member()
    hub.grant.execute(
        app=hub.app,
        tenant_id=hub.tenant_id,
        membership_id=membership,
        role_code="site_manager",
        scope_instance_id=site,
        expires_at=None,
        actor=ADMIN,
    )
    revision_before = hub.revision

    hub.clock.advance(seconds=5)
    [result] = hub.sync.execute(
        app=hub.app, events=[hub.scope_event("deactivate", "region", "north", occurred_at=hub.clock.now())]
    )

    assert result.outcome is ScopeOutcome.DEACTIVATED
    assert hub.revision == revision_before + 1
    [state] = hub.batches()[-1].principal_states
    assert state.grants == ()
    snapshot = hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id)
    assert snapshot.principal_states[0].grants == ()


def test_deactivating_a_scope_without_grants_does_not_advance_the_revision(hub: Harness) -> None:
    hub.seed_scopes()
    before = (hub.revision, len(hub.world.outbox))

    hub.clock.advance(seconds=5)
    hub.sync.execute(
        app=hub.app, events=[hub.scope_event("deactivate", "site", "farm-1", occurred_at=hub.clock.now())]
    )

    assert (hub.revision, len(hub.world.outbox)) == before


# --- grants -----------------------------------------------------------------------------------


def _grant(hub: Harness, membership: UUID, role: str, scope: UUID | None = None, **kwargs: Any) -> Any:
    return hub.grant.execute(
        app=hub.app,
        tenant_id=hub.tenant_id,
        membership_id=membership,
        role_code=role,
        scope_instance_id=scope,
        expires_at=kwargs.pop("expires_at", None),
        actor=ADMIN,
    )


def test_granting_a_role_stamps_a_revision_audits_and_queues_a_batch(hub: Harness) -> None:
    membership = hub.member()

    outcome = _grant(hub, membership, "admin")

    assert outcome.changed
    assert outcome.sync_revision == 1 == hub.revision
    [batch] = hub.batches()
    assert batch.sync_revision == 1
    assert batch.principal_states[0].grants[0].role_code == "admin"
    assert [entry.action for entry in hub.world.tenant(hub.tenant_id).audit] == ["grant.created"]


def test_granting_the_same_role_twice_is_a_no_op(hub: Harness) -> None:
    membership = hub.member()
    first = _grant(hub, membership, "admin")

    second = _grant(hub, membership, "admin")

    assert not second.changed
    assert second.grant_id == first.grant_id
    assert hub.revision == 1
    assert len(hub.world.outbox) == 1


def test_a_scoped_role_needs_a_scope_of_an_assignable_type(hub: Harness) -> None:
    membership = hub.member()
    with pytest.raises(InvalidGrantScopeError):
        _grant(hub, membership, "site_manager")
    region = hub.seed_scopes() and hub.scope_id("region", "north")
    with pytest.raises(InvalidGrantScopeError, match="anchored"):
        _grant(hub, membership, "site_manager", region)


def test_an_unknown_role_is_refused(hub: Harness) -> None:
    with pytest.raises(UnknownRoleError):
        _grant(hub, hub.member(), "ghost")


def test_an_inactive_membership_cannot_receive_grants(hub: Harness) -> None:
    with pytest.raises(PrincipalInactiveError):
        _grant(hub, hub.member(status="suspended"), "admin")


def test_a_foreign_membership_is_not_found(hub: Harness) -> None:
    with pytest.raises(RegistryEntityNotFoundError):
        _grant(hub, uuid4(), "admin")


def test_a_guest_grant_must_expire(hub: Harness) -> None:
    guest = hub.member(kind=MembershipKind.EXTERNAL_COLLABORATOR)
    with pytest.raises(InvalidGrantExpiryError, match="must expire"):
        _grant(hub, guest, "admin")


def test_a_guest_grant_cannot_outlive_the_membership(hub: Harness) -> None:
    guest = hub.member(kind=MembershipKind.EXTERNAL_COLLABORATOR, expires_at=NOW + timedelta(days=1))
    with pytest.raises(InvalidGrantExpiryError, match="later than the membership"):
        _grant(hub, guest, "admin", expires_at=NOW + timedelta(days=3))


def test_a_guest_grant_defaults_to_the_membership_expiry(hub: Harness) -> None:
    end = NOW + timedelta(days=2)
    guest = hub.member(kind=MembershipKind.EXTERNAL_CLIENT, expires_at=end)

    _grant(hub, guest, "admin")

    assert hub.batches()[-1].principal_states[0].grants[0].expires_at == end


def test_revoking_a_grant_advances_the_revision_and_empties_the_principal(hub: Harness) -> None:
    membership = hub.member()
    granted = _grant(hub, membership, "admin")

    outcome = hub.revoke.execute(app=hub.app, tenant_id=hub.tenant_id, grant_id=granted.grant_id, actor=ADMIN)

    assert outcome.changed
    assert hub.revision == 2
    assert hub.batches()[-1].principal_states[0].grants == ()
    again = hub.revoke.execute(app=hub.app, tenant_id=hub.tenant_id, grant_id=granted.grant_id, actor=ADMIN)
    assert not again.changed
    assert hub.revision == 2


def test_a_failure_after_the_write_rolls_the_whole_change_back(hub: Harness) -> None:
    membership = hub.member()
    hub.store.fail_on_enqueue = True

    with pytest.raises(RuntimeError, match="outbox"):
        _grant(hub, membership, "admin")

    state = hub.world.tenant(hub.tenant_id)
    assert hub.revision == 0
    assert state.grants == {}
    assert state.audit == []
    assert hub.world.outbox == []


def test_revisions_are_independent_per_tenant_and_application(hub: Harness) -> None:
    other_tenant = uuid4()
    hub.world.subscribe(other_tenant, hub.app.app_id)
    other_member = hub.world.add_member(other_tenant).membership_id

    _grant(hub, hub.member(), "admin")
    _grant(hub, hub.member(), "admin")
    hub.grant.execute(
        app=hub.app,
        tenant_id=other_tenant,
        membership_id=other_member,
        role_code="admin",
        scope_instance_id=None,
        expires_at=None,
        actor=ADMIN,
    )

    assert hub.revision == 2
    assert hub.world.revision(other_tenant, hub.app.app_id) == 1


def test_grants_are_refused_for_an_unsubscribed_tenant(hub: Harness) -> None:
    stranger = uuid4()
    member = hub.world.add_member(stranger).membership_id
    with pytest.raises(NotSubscribedError):
        hub.grant.execute(
            app=hub.app,
            tenant_id=stranger,
            membership_id=member,
            role_code="admin",
            scope_instance_id=None,
            expires_at=None,
            actor=ADMIN,
        )


# --- custom roles -----------------------------------------------------------------------------


def _define(hub: Harness, code: str = "reporter", **kwargs: Any) -> Any:
    return hub.define_role.execute(
        app=hub.app,
        tenant_id=hub.tenant_id,
        role_code=code,
        display_name=kwargs.pop("display_name", "Reporter"),
        permissions=kwargs.pop("permissions", ["reports:read"]),
        assignable_scope_types=kwargs.pop("assignable_scope_types", []),
        tenant_wide=kwargs.pop("tenant_wide", True),
        actor=ADMIN,
    )


def test_defining_a_custom_role_queues_it_and_redefining_the_same_is_a_no_op(hub: Harness) -> None:
    role = _define(hub)
    again = _define(hub)

    assert (role.version, again.version) == (1, 1)
    assert hub.revision == 1
    assert hub.batches()[0].custom_roles[0].role_code == "reporter"


def test_changing_a_custom_role_bumps_its_version(hub: Harness) -> None:
    _define(hub)

    changed = _define(hub, permissions=["reports:read", "inventory:read"])

    assert changed.version == 2
    assert hub.revision == 2


def test_a_custom_role_cannot_use_undeclared_permissions_or_builtin_codes(hub: Harness) -> None:
    with pytest.raises(ManifestValidationError, match="undeclared"):
        _define(hub, permissions=["billing:write"])
    with pytest.raises(ManifestValidationError, match="built-in"):
        _define(hub, code="admin")


def test_custom_roles_can_be_disabled_by_the_manifest() -> None:
    harness = Harness()
    harness.publish_manifest(capabilities={"allows_custom_roles": False})
    with pytest.raises(CustomRolesDisabledError):
        _define(harness)


def test_a_custom_role_can_be_granted_and_its_retirement_removes_the_effect(hub: Harness) -> None:
    _define(hub)
    membership = hub.member()
    _grant(hub, membership, "reporter")
    assert hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id).principal_states[0].grants

    hub.deactivate_role.execute(app=hub.app, tenant_id=hub.tenant_id, role_code="reporter", actor=ADMIN)

    snapshot = hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id)
    assert snapshot.principal_states[0].grants == ()
    assert snapshot.custom_roles[0].active is False
    assert hub.batches()[-1].principal_states[0].grants == ()
    with pytest.raises(InvalidGrantScopeError, match="inactive"):
        _grant(hub, hub.member(), "reporter")


# --- snapshot and delivery gates --------------------------------------------------------------


def test_guest_grants_cut_off_automatically_at_expiry(hub: Harness) -> None:
    end = NOW + timedelta(hours=2)
    guest = hub.member(kind=MembershipKind.EXTERNAL_COLLABORATOR, expires_at=end)
    _grant(hub, guest, "admin")

    before = hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id).principal_states[0]
    hub.clock.advance(hours=2, seconds=1)
    after = hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id).principal_states[0]

    assert before.active and before.grants[0].expires_at == end
    assert not after.active
    assert after.grants == ()


def test_an_expired_grant_on_an_active_member_is_dropped_from_the_snapshot(hub: Harness) -> None:
    member = hub.member()
    _grant(hub, member, "admin", expires_at=NOW + timedelta(hours=1))

    hub.clock.advance(hours=2)
    state = hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id).principal_states[0]

    assert state.active
    assert state.grants == ()


def test_an_expired_grant_does_not_block_granting_the_role_again(hub: Harness) -> None:
    member = hub.member()
    first = _grant(hub, member, "admin", expires_at=NOW + timedelta(hours=1))

    hub.clock.advance(hours=2)
    second = _grant(hub, member, "admin")

    assert second.changed
    assert second.grant_id != first.grant_id
    assert hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id).principal_states[0].grants


def test_the_snapshot_needs_a_subscription_and_reports_the_current_revision(hub: Harness) -> None:
    _grant(hub, hub.member(), "admin")
    assert hub.snapshot.execute(app=hub.app, tenant_id=hub.tenant_id).sync_revision == 1
    with pytest.raises(NotSubscribedError):
        hub.snapshot.execute(app=hub.app, tenant_id=uuid4())


class ReferenceReceiver:
    """What an onboarded application does with deliveries (the contract M5 apps implement)."""

    def __init__(self, hub: Harness) -> None:
        self.hub = hub
        self.applied = 0
        self.roles: dict[str, Any] = {}
        self.principals: dict[UUID, Any] = {}
        self.pulls = 0

    def deliver(self, batch: GrantSyncBatch) -> None:
        decision = decide_sync_delivery(applied_revision=self.applied, incoming_revision=batch.sync_revision)
        if decision is SyncDecision.STALE:
            return
        if decision is SyncDecision.GAP:
            self.pull()
            return
        self.roles = {role.role_code: role for role in batch.custom_roles}
        for state in batch.principal_states:
            self.principals[state.principal_id] = state
        self.applied = batch.sync_revision

    def pull(self) -> None:
        self.pulls += 1
        snapshot = self.hub.snapshot.execute(app=self.hub.app, tenant_id=self.hub.tenant_id)
        self.roles = {role.role_code: role for role in snapshot.custom_roles}
        self.principals = {state.principal_id: state for state in snapshot.principal_states}
        self.applied = snapshot.sync_revision

    def view(self) -> dict[UUID, tuple[Any, ...]]:
        return {pid: tuple(state.grants) for pid, state in self.principals.items() if state.grants}


def _busy_tenant(hub: Harness) -> None:
    site = hub.seed_scopes()
    first, second, third = hub.member(), hub.member(), hub.member()
    _grant(hub, first, "admin")
    granted = _grant(hub, second, "site_manager", site)
    _define(hub)
    _grant(hub, third, "reporter")
    hub.revoke.execute(app=hub.app, tenant_id=hub.tenant_id, grant_id=granted.grant_id, actor=ADMIN)


def test_delivery_in_any_order_converges_to_the_snapshot(hub: Harness) -> None:
    _busy_tenant(hub)
    batches = hub.batches()
    assert [b.sync_revision for b in batches] == list(range(1, len(batches) + 1))
    snapshot_view = ReferenceReceiver(hub)
    snapshot_view.pull()

    for order in itertools.islice(itertools.permutations(batches), 120):
        receiver = ReferenceReceiver(hub)
        for batch in order:
            receiver.deliver(batch)
        assert receiver.applied == hub.revision
        assert receiver.view() == snapshot_view.view()


def test_duplicate_deliveries_are_harmless(hub: Harness) -> None:
    _busy_tenant(hub)
    receiver = ReferenceReceiver(hub)

    for batch in hub.batches() + hub.batches():
        receiver.deliver(batch)

    reference = ReferenceReceiver(hub)
    reference.pull()
    assert receiver.view() == reference.view()
    assert receiver.pulls == 0
