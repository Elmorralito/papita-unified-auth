"""In-memory registry store with the same transactional semantics as the SQL adapter.

A transaction works on a copy of the tenant's state and publishes it (with any outbox rows)
only when the block exits without an error, so rollback behaviour can be asserted.
"""

from __future__ import annotations

import copy
from collections.abc import Collection, Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

from papita.auth.contract import AppAccessManifest, ModuleSpec, RoleTemplateSpec, ScopeTypeSpec

from papita_unified_auth.application.registry_ports import (
    AuditEntry,
    CustomRoleUse,
    CustomRoleView,
    GrantItemState,
    GrantView,
    ManifestVersionView,
    MembershipView,
    PrincipalState,
    SubscriptionView,
)
from papita_unified_auth.domain.entities import MembershipKind, RoleSource, ScopeNode
from papita_unified_auth.domain.registry import ScopeRecord, grant_is_effective

NOW = datetime(2026, 12, 20, 12, 0, tzinfo=UTC)
APP_SLUG = "piggies"


class MutableClock:
    """A clock the test can move forward."""

    def __init__(self, now: datetime = NOW) -> None:
        self.current = now

    def now(self) -> datetime:
        return self.current

    def advance(self, **delta: float) -> None:
        self.current += timedelta(**delta)


@dataclass
class MemberRow:
    """A membership plus the principal facts that grant snapshots expose."""

    membership_id: UUID
    principal_id: UUID
    kind: MembershipKind
    status: str
    expires_at: datetime | None
    email: str
    display_name: str
    principal_active: bool = True
    tenant_admin: bool = False


@dataclass
class GrantRow:
    """A stored grant (mutable so revocation and migration can edit it in place)."""

    grant_id: UUID
    app_id: UUID
    membership_id: UUID
    role_source: RoleSource
    role_code: str
    scope_instance_id: UUID | None
    expires_at: datetime | None
    revoked_at: datetime | None
    sync_revision: int


@dataclass
class TenantState:
    """Everything the hub stores for one tenant."""

    subscriptions: dict[UUID, list[Any]] = field(default_factory=dict)  # app_id -> [enabled, revision]
    scopes: dict[UUID, tuple[UUID, ScopeRecord]] = field(default_factory=dict)  # id -> (app_id, record)
    members: dict[UUID, MemberRow] = field(default_factory=dict)
    custom_roles: dict[tuple[UUID, str], CustomRoleView] = field(default_factory=dict)
    grants: dict[UUID, GrantRow] = field(default_factory=dict)
    audit: list[AuditEntry] = field(default_factory=list)


@dataclass
class OutboxRow:
    """A queued grant-sync event."""

    tenant_id: UUID
    app_id: UUID
    payload: dict[str, Any]
    status: str = "pending"
    created_at: datetime = NOW
    last_error: str | None = None


class World:
    """All tenants, manifest versions and the outbox."""

    def __init__(self) -> None:
        self.tenants: dict[UUID, TenantState] = {}
        self.versions: dict[UUID, list[ManifestVersionView]] = {}
        self.outbox: list[OutboxRow] = []

    def tenant(self, tenant_id: UUID) -> TenantState:
        return self.tenants.setdefault(tenant_id, TenantState())

    def subscribe(self, tenant_id: UUID, app_id: UUID, *, enabled: bool = True) -> None:
        self.tenant(tenant_id).subscriptions[app_id] = [enabled, 0]

    def add_member(
        self,
        tenant_id: UUID,
        *,
        kind: MembershipKind = MembershipKind.INTERNAL,
        status: str = "active",
        expires_at: datetime | None = None,
        email: str | None = None,
    ) -> MemberRow:
        member = MemberRow(
            membership_id=uuid4(),
            principal_id=uuid4(),
            kind=kind,
            status=status,
            expires_at=expires_at,
            email=email or f"{uuid4().hex[:8]}@example.com",
            display_name="Member",
        )
        self.tenant(tenant_id).members[member.membership_id] = member
        return member

    def revision(self, tenant_id: UUID, app_id: UUID) -> int:
        return int(self.tenant(tenant_id).subscriptions[app_id][1])


class FakeManifestStore:
    """Manifest registry over a :class:`World`."""

    def __init__(self, world: World) -> None:
        self.world = world

    def active_version(self, app_id: UUID) -> ManifestVersionView | None:
        versions = self.world.versions.get(app_id)
        return versions[-1] if versions else None

    def find_by_sha(self, app_id: UUID, manifest_sha256: str) -> ManifestVersionView | None:
        return next(
            (v for v in self.world.versions.get(app_id, []) if v.manifest_sha256 == manifest_sha256), None
        )

    def referenced_builtin_roles(self, app_id: UUID) -> frozenset[str]:
        return frozenset(
            grant.role_code
            for state in self.world.tenants.values()
            for grant in state.grants.values()
            if grant.app_id == app_id
            and grant.revoked_at is None
            and grant.role_source is RoleSource.MANIFEST_BUILTIN
        )

    def referenced_scope_types(self, app_id: UUID) -> frozenset[str]:
        return frozenset(
            record.scope_type
            for state in self.world.tenants.values()
            for owner, record in state.scopes.values()
            if owner == app_id and record.active
        )

    def custom_role_uses(self, app_id: UUID) -> tuple[CustomRoleUse, ...]:
        return tuple(
            CustomRoleUse(role.role_code, frozenset(role.permissions), frozenset(role.assignable_scope_types))
            for state in self.world.tenants.values()
            for (owner, _), role in state.custom_roles.items()
            if owner == app_id and role.active
        )

    def publish(
        self,
        app_id: UUID,
        *,
        manifest_sha256: str,
        schema_version: str,
        manifest_json: Mapping[str, Any],
    ) -> int:
        versions = self.world.versions.setdefault(app_id, [])
        number = len(versions) + 1
        versions.append(ManifestVersionView(number, manifest_sha256, dict(manifest_json)))
        return number

    def tenants_referencing_roles(self, app_id: UUID, role_codes: Collection[str]) -> tuple[UUID, ...]:
        return tuple(
            tenant_id
            for tenant_id, state in self.world.tenants.items()
            if any(
                g.app_id == app_id and g.revoked_at is None and g.role_code in role_codes
                for g in state.grants.values()
            )
        )


class FakeTx:
    """One tenant transaction over a copy of the tenant's state."""

    def __init__(
        self, tenant_id: UUID, state: TenantState, outbox: list[OutboxRow], *, fail_on_enqueue: bool
    ) -> None:
        self.tenant_id = tenant_id
        self.state = state
        self.outbox = outbox
        self.fail_on_enqueue = fail_on_enqueue

    # revision counter
    def subscription(self, app_id: UUID) -> SubscriptionView | None:
        row = self.state.subscriptions.get(app_id)
        return None if row is None else SubscriptionView(enabled=bool(row[0]), last_sync_revision=int(row[1]))

    def bump_revision(self, app_id: UUID) -> int:
        self.state.subscriptions[app_id][1] += 1
        return int(self.state.subscriptions[app_id][1])

    # scopes
    def find_scope(self, app_id: UUID, scope_type: str, external_scope_id: str) -> ScopeRecord | None:
        for owner, record in self.state.scopes.values():
            if (
                owner == app_id
                and record.scope_type == scope_type
                and record.external_scope_id == external_scope_id
            ):
                return record
        return None

    def get_scope(self, app_id: UUID, scope_id: UUID) -> ScopeNode | None:
        entry = self.state.scopes.get(scope_id)
        if entry is None or entry[0] != app_id:
            return None
        record = entry[1]
        return ScopeNode(
            id=record.id,
            tenant_id=self.tenant_id,
            app_id=app_id,
            scope_type=record.scope_type,
            external_scope_id=record.external_scope_id,
            parent_scope_instance_id=record.parent_id,
            display_name=record.display_name,
            active=record.active,
        )

    def save_scope(self, app_id: UUID, record: ScopeRecord) -> None:
        self.state.scopes[record.id] = (app_id, record)

    def descendant_ids(self, app_id: UUID, scope_id: UUID) -> tuple[UUID, ...]:
        found: list[UUID] = []
        frontier = [scope_id]
        while frontier:
            current = frontier.pop()
            for owner, record in self.state.scopes.values():
                if owner == app_id and record.parent_id == current:
                    found.append(record.id)
                    frontier.append(record.id)
        return tuple(found)

    def set_scopes_active(self, scope_ids: Collection[UUID], *, active: bool, applied_at: datetime) -> None:
        for scope_id in scope_ids:
            owner, record = self.state.scopes[scope_id]
            self.state.scopes[scope_id] = (
                owner,
                ScopeRecord(
                    id=record.id,
                    scope_type=record.scope_type,
                    external_scope_id=record.external_scope_id,
                    parent_id=record.parent_id,
                    display_name=record.display_name,
                    active=active,
                    applied_at=applied_at,
                ),
            )

    # memberships, roles, grants
    def membership(self, membership_id: UUID) -> MembershipView | None:
        row = self.state.members.get(membership_id)
        if row is None:
            return None
        return MembershipView(
            row.membership_id,
            row.principal_id,
            row.kind,
            row.status,
            row.expires_at,
            tenant_admin=row.tenant_admin,
        )

    def custom_roles(self, app_id: UUID) -> tuple[CustomRoleView, ...]:
        return tuple(
            role
            for (owner, _), role in sorted(self.state.custom_roles.items(), key=lambda kv: kv[0][1])
            if owner == app_id
        )

    def save_custom_role(self, app_id: UUID, role: CustomRoleView) -> None:
        self.state.custom_roles[(app_id, role.role_code)] = role

    def find_active_grant(
        self, *, app_id: UUID, membership_id: UUID, role_code: str, scope_instance_id: UUID | None
    ) -> GrantView | None:
        for grant in self.state.grants.values():
            if (
                grant.app_id == app_id
                and grant.membership_id == membership_id
                and grant.role_code == role_code
                and grant.scope_instance_id == scope_instance_id
                and grant.revoked_at is None
            ):
                return _view(grant)
        return None

    def get_grant(self, app_id: UUID, grant_id: UUID) -> GrantView | None:
        grant = self.state.grants.get(grant_id)
        return None if grant is None or grant.app_id != app_id else _view(grant)

    def add_grant(  # noqa: PLR0913 - mirrors the port
        self,
        *,
        app_id: UUID,
        membership_id: UUID,
        role_source: RoleSource,
        role_code: str,
        scope_instance_id: UUID | None,
        granted_by: UUID | None,
        expires_at: datetime | None,
        sync_revision: int,
    ) -> UUID:
        grant_id = uuid4()
        self.state.grants[grant_id] = GrantRow(
            grant_id,
            app_id,
            membership_id,
            role_source,
            role_code,
            scope_instance_id,
            expires_at,
            None,
            sync_revision,
        )
        return grant_id

    def revoke_grant(self, grant_id: UUID, *, at: datetime, sync_revision: int) -> None:
        grant = self.state.grants[grant_id]
        grant.revoked_at = at
        grant.sync_revision = sync_revision

    def membership_ids_with_roles(self, app_id: UUID, role_codes: Collection[str]) -> tuple[UUID, ...]:
        return tuple(
            sorted(
                {
                    g.membership_id
                    for g in self.state.grants.values()
                    if g.app_id == app_id and g.revoked_at is None and g.role_code in role_codes
                }
            )
        )

    def membership_ids_with_grants_at(self, app_id: UUID, scope_ids: Collection[UUID]) -> tuple[UUID, ...]:
        return tuple(
            sorted(
                {
                    g.membership_id
                    for g in self.state.grants.values()
                    if g.app_id == app_id and g.revoked_at is None and g.scope_instance_id in set(scope_ids)
                }
            )
        )

    def migrate_role_grants(self, app_id: UUID, mapping: Mapping[str, str], *, sync_revision: int) -> None:
        for grant in self.state.grants.values():
            if (
                grant.app_id == app_id
                and grant.revoked_at is None
                and grant.role_source is RoleSource.MANIFEST_BUILTIN
                and grant.role_code in mapping
            ):
                grant.role_code = mapping[grant.role_code]
                grant.sync_revision = sync_revision

    def principal_states(
        self, app_id: UUID, membership_ids: Collection[UUID] | None, *, now: datetime
    ) -> tuple[PrincipalState, ...]:
        with_grants = {g.membership_id for g in self.state.grants.values() if g.app_id == app_id}
        selected = with_grants if membership_ids is None else set(membership_ids)
        states: list[PrincipalState] = []
        for membership_id in sorted(selected):
            member = self.state.members.get(membership_id)
            if member is None:
                continue
            member_active = (
                member.principal_active
                and member.status == "active"
                and (member.expires_at is None or member.expires_at > now)
            )
            items = self._effective_items(app_id, membership_id, now) if member_active else ()
            states.append(
                PrincipalState(member.principal_id, member.email, member.display_name, member_active, items)
            )
        return tuple(states)

    def _effective_items(
        self, app_id: UUID, membership_id: UUID, now: datetime
    ) -> tuple[GrantItemState, ...]:
        items: list[GrantItemState] = []
        for grant in self.state.grants.values():
            if grant.app_id != app_id or grant.membership_id != membership_id:
                continue
            if not grant_is_effective(expires_at=grant.expires_at, revoked_at=grant.revoked_at, now=now):
                continue
            if grant.role_source is RoleSource.TENANT_CUSTOM:
                role = self.state.custom_roles.get((app_id, grant.role_code))
                if role is None or not role.active:
                    continue
            scope_type: str | None = None
            external: str | None = None
            if grant.scope_instance_id is not None:
                _, record = self.state.scopes[grant.scope_instance_id]
                if not record.active:
                    continue
                scope_type, external = record.scope_type, record.external_scope_id
            items.append(GrantItemState(grant.role_code, scope_type, external, grant.expires_at))
        return tuple(sorted(items, key=lambda i: (i.role_code, i.external_scope_id or "")))

    # side effects
    def record_audit(self, entry: AuditEntry) -> None:
        self.state.audit.append(entry)

    def enqueue_grant_sync(self, *, app_id: UUID, payload: Mapping[str, Any]) -> None:
        if self.fail_on_enqueue:
            raise RuntimeError("outbox unavailable")
        self.outbox.append(OutboxRow(self.tenant_id, app_id, dict(payload)))


def _view(grant: GrantRow) -> GrantView:
    return GrantView(
        grant.grant_id,
        grant.membership_id,
        grant.role_source,
        grant.role_code,
        grant.scope_instance_id,
        grant.expires_at,
        grant.revoked_at,
    )


class FakeRegistryStore:
    """Opens transactions that commit only on success."""

    def __init__(self, world: World) -> None:
        self.world = world
        self.fail_on_enqueue = False

    @contextmanager
    def transaction(self, tenant_id: UUID) -> Iterator[FakeTx]:
        working = copy.deepcopy(self.world.tenant(tenant_id))
        pending: list[OutboxRow] = []
        yield FakeTx(tenant_id, working, pending, fail_on_enqueue=self.fail_on_enqueue)
        self.world.tenants[tenant_id] = working
        self.world.outbox.extend(pending)


def manifest_payload(**overrides: Any) -> dict[str, Any]:
    values: dict[str, Any] = {
        "app_slug": APP_SLUG,
        "display_name": "Piggies",
        "modules": (
            ModuleSpec(
                code="inventory", display_name="Inventory", permissions=("inventory:read", "inventory:write")
            ),
            ModuleSpec(code="reports", display_name="Reports", permissions=("reports:read",)),
        ),
        "scope_types": (
            ScopeTypeSpec(code="region", display_name="Region"),
            ScopeTypeSpec(code="site", display_name="Site", parent_code="region"),
        ),
        "builtin_roles": (
            RoleTemplateSpec(
                code="admin",
                display_name="Admin",
                permissions=("inventory:read", "inventory:write", "reports:read"),
                tenant_wide=True,
            ),
            RoleTemplateSpec(
                code="site_manager",
                display_name="Site manager",
                permissions=("inventory:read", "inventory:write"),
                assignable_scope_types=("site",),
            ),
        ),
    }
    values.update(overrides)
    return AppAccessManifest(**values).model_dump(mode="json")
