"""In-memory administration store on top of the registry fakes (same commit-on-success semantics)."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from papita_unified_auth.application.admin import AdminContext
from papita_unified_auth.application.admin_ports import (
    AuditFilter,
    AuditPosition,
    AuditRecord,
    ChannelPolicyView,
    LinkedIdentity,
    MemberRecord,
    PrincipalRecord,
    SubscriptionRecord,
    TenantRecord,
)
from papita_unified_auth.application.ports import ProvisionedIdentity, TenantView
from papita_unified_auth.application.registry_ports import (
    AuditEntry,
    GrantView,
    MembershipView,
    SubscribedApp,
    SubscriptionView,
)
from papita_unified_auth.domain.entities import MembershipKind
from papita_unified_auth.domain.errors import (
    AlreadyExistsError,
    DirectoryUnavailableError,
    LastOperatorProtectedError,
    RegistryEntityNotFoundError,
)
from papita_unified_auth.domain.registry import ScopeRecord
from papita_unified_auth.domain.zones import NetworkZone
from papita_unified_auth.infrastructure.sql_admin import _sanitize_outbox_error_class
from registry_fakes import NOW, FakeTx, MemberRow, MutableClock, OutboxRow, TenantState, World
from sso_fakes import FakeSessions

ISSUER = "https://cognito.example.com/pool"
CURSOR_KEY = b"k" * 32


@dataclass
class AdminTenantState(TenantState):
    """Tenant state plus what administration adds."""

    ceilings: dict[UUID, frozenset[NetworkZone]] = field(default_factory=dict)
    policies: dict[tuple[UUID, UUID], ChannelPolicyView] = field(default_factory=dict)
    events: list[AuditRecord] = field(default_factory=list)


class AdminWorld(World):
    """Registry world plus tenants, people and their upstream identities."""

    def __init__(self) -> None:
        super().__init__()
        self.principals: dict[UUID, PrincipalRecord] = {}
        self.identities: dict[UUID, list[LinkedIdentity]] = {}
        self.inactive_tenants: set[UUID] = set()
        self.known_tenants: set[UUID] = set()
        self.slugs: dict[UUID, str] = {}
        self.names: dict[UUID, tuple[str, str]] = {}  # tenant id -> (slug, display name)

    def tenant_record(self, tenant_id: UUID) -> TenantRecord:
        slug, name = self.names.get(tenant_id, (f"tenant-{tenant_id.hex[:8]}", "Tenant"))
        status = "suspended" if tenant_id in self.inactive_tenants else "active"
        return TenantRecord(tenant_id, slug, name, status)

    def tenant(self, tenant_id: UUID) -> AdminTenantState:  # type: ignore[override]
        self.known_tenants.add(tenant_id)
        state = self.tenants.setdefault(tenant_id, AdminTenantState())
        assert isinstance(state, AdminTenantState)
        return state

    def subscribe_app(
        self,
        tenant_id: UUID,
        app_id: UUID,
        slug: str,
        *,
        ceiling: frozenset[NetworkZone] = frozenset({"public", "vpn", "lan"}),
        enabled: bool = True,
    ) -> None:
        self.subscribe(tenant_id, app_id, enabled=enabled)
        self.tenant(tenant_id).ceilings[app_id] = ceiling
        self.slugs[app_id] = slug

    def add_person(  # noqa: PLR0913 - keyword-only test builder
        self,
        tenant_id: UUID,
        *,
        status: str = "active",
        membership_status: str = "active",
        email: str | None = None,
        kind: MembershipKind = MembershipKind.INTERNAL,
        expires_at: datetime | None = None,
        tenant_admin: bool = False,
        platform_operator: bool = False,
    ) -> MemberRow:
        member = self.add_member(
            tenant_id, kind=kind, status=membership_status, expires_at=expires_at, email=email
        )
        member.principal_active = status == "active"
        member.tenant_admin = tenant_admin
        self.principals[member.principal_id] = PrincipalRecord(
            member.principal_id,
            member.email,
            member.display_name,
            status,
            platform_operator=platform_operator,
        )
        self.identities[member.principal_id] = [
            LinkedIdentity(ISSUER, f"sub-{member.principal_id.hex[:12]}", provider="cognito", linked_at=NOW)
        ]
        return member


class FakeAdminTx(FakeTx):
    """Registry transaction extended with the administration operations."""

    def __init__(
        self,
        tenant_id: UUID,
        state: AdminTenantState,
        outbox: list[OutboxRow],
        world: AdminWorld,
        *,
        fail_on_enqueue: bool = False,
    ) -> None:
        super().__init__(tenant_id, state, outbox, fail_on_enqueue=fail_on_enqueue)
        self.state: AdminTenantState = state
        self.world = world
        self.world_now: datetime = NOW

    def subscription(self, app_id: UUID) -> SubscriptionView | None:
        base = super().subscription(app_id)
        if base is None:
            return None
        return SubscriptionView(
            base.enabled, base.last_sync_revision, self.state.ceilings.get(app_id, frozenset())
        )

    def subscribed_apps(self) -> tuple[SubscribedApp, ...]:
        apps = [
            SubscribedApp(app_id, self.world.slugs.get(app_id, "app")) for app_id in self.state.subscriptions
        ]
        return tuple(sorted(apps, key=lambda app: app.slug))

    def subscriptions(self) -> tuple[SubscriptionRecord, ...]:
        records = [
            SubscriptionRecord(
                app_id=app_id,
                app_slug=self.world.slugs.get(app_id, "app"),
                enabled=bool(row[0]),
                zone_ceiling=self.state.ceilings.get(app_id, frozenset()),
                last_sync_revision=int(row[1]),
            )
            for app_id, row in self.state.subscriptions.items()
        ]
        return tuple(sorted(records, key=lambda record: record.app_slug))

    def save_subscription(self, app_id: UUID, *, enabled: bool, zone_ceiling: frozenset[NetworkZone]) -> None:
        row = self.state.subscriptions.get(app_id)
        if row is None:
            self.state.subscriptions[app_id] = [enabled, 0]
        else:
            row[0] = enabled
        self.state.ceilings[app_id] = zone_ceiling

    def tenant_record(self) -> TenantRecord | None:
        if self.tenant_id not in self.world.known_tenants:
            return None
        return self.world.tenant_record(self.tenant_id)

    def update_tenant(self, *, display_name: str | None, status: str | None) -> None:
        slug, name = self.world.names.get(
            self.tenant_id, (self.world.tenant_record(self.tenant_id).slug, "Tenant")
        )
        if display_name is not None:
            name = display_name
        self.world.names[self.tenant_id] = (slug, name)
        if status == "suspended":
            self.world.inactive_tenants.add(self.tenant_id)
        elif status == "active":
            self.world.inactive_tenants.discard(self.tenant_id)

    def members(self) -> tuple[MemberRecord, ...]:
        records = [
            MemberRecord(
                membership_id=member.membership_id,
                principal_id=member.principal_id,
                email=member.email,
                display_name=member.display_name,
                principal_status="active" if member.principal_active else "disabled",
                kind=member.kind,
                status=member.status,
                expires_at=member.expires_at,
                tenant_admin=member.tenant_admin,
            )
            for member in self.state.members.values()
        ]
        return tuple(sorted(records, key=lambda record: record.email))

    def grants(self, app_id: UUID) -> tuple[GrantView, ...]:
        return tuple(
            GrantView(
                grant_id=row.grant_id,
                membership_id=row.membership_id,
                role_source=row.role_source,
                role_code=row.role_code,
                scope_instance_id=row.scope_instance_id,
                expires_at=row.expires_at,
                revoked_at=None,
            )
            for row in self.state.grants.values()
            if row.app_id == app_id and row.revoked_at is None
        )

    def scopes(self, app_id: UUID) -> tuple[ScopeRecord, ...]:
        records = [record for owner, record in self.state.scopes.values() if owner == app_id]
        return tuple(sorted(records, key=lambda record: (record.scope_type, record.display_name)))

    def channel_policy(self, membership_id: UUID, app_id: UUID) -> ChannelPolicyView | None:
        return self.state.policies.get((membership_id, app_id))

    def channel_policies(self, app_id: UUID) -> tuple[ChannelPolicyView, ...]:
        return tuple(p for (_, owner), p in sorted(self.state.policies.items(), key=str) if owner == app_id)

    def save_channel_policy(self, policy: ChannelPolicyView) -> None:
        self.state.policies[(policy.membership_id, policy.app_id)] = policy

    def find_membership_of(self, principal_id: UUID) -> MembershipView | None:
        for member in self.state.members.values():
            if member.principal_id == principal_id:
                return MembershipView(
                    member.membership_id,
                    member.principal_id,
                    member.kind,
                    member.status,
                    member.expires_at,
                    tenant_admin=member.tenant_admin,
                )
        return None

    def add_membership(
        self,
        *,
        principal_id: UUID,
        kind: MembershipKind,
        invited_by: UUID | None,
        expires_at: datetime | None,
    ) -> UUID:
        principal = self.world.principals[principal_id]
        member = MemberRow(
            uuid4(),
            principal_id,
            kind,
            "invited",
            expires_at,
            principal.email,
            principal.display_name,
            principal_active=principal.status == "active",
        )
        self.state.members[member.membership_id] = member
        return member.membership_id

    def set_membership_status(self, membership_id: UUID, status: str) -> None:
        self.state.members[membership_id].status = status

    def set_membership_tenant_admin(self, membership_id: UUID, *, tenant_admin: bool) -> None:
        self.state.members[membership_id].tenant_admin = tenant_admin

    def outbox_sync_metrics(self, app_id: UUID, *, now: datetime) -> tuple[int, int | None, str | None]:
        matching = [
            row
            for row in self.world.outbox
            if row.tenant_id == self.tenant_id and row.app_id == app_id and row.status in ("pending", "dead")
        ]
        pending_created = [row.created_at for row in matching if row.status == "pending"]
        errored = [(row.created_at, row.last_error) for row in matching if row.last_error]
        pending_count = len(pending_created)
        oldest_age = max(0, int((now - min(pending_created)).total_seconds())) if pending_created else None
        last_error_class = (
            _sanitize_outbox_error_class(max(errored, key=lambda item: item[0])[1]) if errored else None
        )
        return pending_count, oldest_age, last_error_class

    def record_audit(self, entry: AuditEntry) -> None:
        super().record_audit(entry)
        self.state.events.append(
            AuditRecord(
                event_id=uuid4(),
                occurred_at=self.world_now,
                actor_principal_id=entry.actor_principal_id,
                actor_type=entry.actor_type,
                action=entry.action,
                target_type=entry.target_type,
                target_id=entry.target_id,
                network_zone=None,
                correlation_id=None,
                metadata=dict(entry.metadata),
            )
        )

    def list_audit(
        self, audit_filter: AuditFilter, *, after: AuditPosition | None, limit: int
    ) -> tuple[AuditRecord, ...]:
        rows = sorted(self.state.events, key=lambda r: (r.occurred_at, r.event_id), reverse=True)
        out: list[AuditRecord] = []
        for row in rows:
            if audit_filter.action is not None and row.action != audit_filter.action:
                continue
            if audit_filter.actor_principal_id not in (None, row.actor_principal_id):
                continue
            if audit_filter.target_type is not None and row.target_type != audit_filter.target_type:
                continue
            if audit_filter.target_id is not None and row.target_id != audit_filter.target_id:
                continue
            if audit_filter.network_zone is not None and row.network_zone != audit_filter.network_zone:
                continue
            if audit_filter.correlation_id not in (None, row.correlation_id):
                continue
            if audit_filter.since is not None and row.occurred_at < audit_filter.since:
                continue
            if audit_filter.until is not None and row.occurred_at >= audit_filter.until:
                continue
            if after is not None and (row.occurred_at, row.event_id) >= (after.occurred_at, after.event_id):
                continue
            out.append(row)
        return tuple(out[:limit])


class FakeAdminStore:
    """Transactions that commit only on success, plus the global lookups."""

    def __init__(self, world: AdminWorld, clock: MutableClock) -> None:
        self.world = world
        self.clock = clock
        self.fail_on_enqueue = False

    @contextmanager
    def transaction(self, tenant_id: UUID) -> Iterator[FakeAdminTx]:
        working = copy.deepcopy(self.world.tenant(tenant_id))
        pending: list[OutboxRow] = []
        tx = FakeAdminTx(tenant_id, working, pending, self.world, fail_on_enqueue=self.fail_on_enqueue)
        tx.world_now = self.clock.now()
        yield tx
        self.world.tenants[tenant_id] = working
        self.world.outbox.extend(pending)

    def get_tenant(self, tenant_id: UUID) -> TenantView | None:
        if tenant_id not in self.world.known_tenants:
            return None
        return TenantView(tenant_id=tenant_id, active=tenant_id not in self.world.inactive_tenants)

    def tenant_ids(self) -> tuple[UUID, ...]:
        return tuple(sorted(self.world.known_tenants))

    def list_tenants(self) -> tuple[TenantRecord, ...]:
        records = [self.world.tenant_record(tenant_id) for tenant_id in self.world.known_tenants]
        return tuple(sorted(records, key=lambda record: record.slug))

    def get_tenant_record(self, tenant_id: UUID) -> TenantRecord | None:
        return self.world.tenant_record(tenant_id) if tenant_id in self.world.known_tenants else None

    def create_tenant(
        self, *, tenant_id: UUID, slug: str, display_name: str, audit: AuditEntry
    ) -> TenantRecord:
        if any(record.slug.lower() == slug.lower() for record in self.list_tenants()):
            raise AlreadyExistsError("a tenant with this slug already exists")
        self.world.known_tenants.add(tenant_id)
        self.world.names[tenant_id] = (slug, display_name)
        with self.transaction(tenant_id) as tx:
            tx.record_audit(audit)
        return self.world.tenant_record(tenant_id)

    def find_principal_by_email(self, email: str) -> PrincipalRecord | None:
        return next((p for p in self.world.principals.values() if p.email.lower() == email.lower()), None)

    def get_principal(self, principal_id: UUID) -> PrincipalRecord | None:
        return self.world.principals.get(principal_id)

    def create_principal(self, *, email: str, display_name: str) -> PrincipalRecord:
        record = PrincipalRecord(uuid4(), email, display_name, "invited")
        self.world.principals[record.principal_id] = record
        return record

    def link_identity(self, *, principal_id: UUID, issuer: str, subject: str) -> None:
        links = self.world.identities.setdefault(principal_id, [])
        if LinkedIdentity(issuer, subject) not in links:
            links.append(LinkedIdentity(issuer, subject))

    def identities(self, principal_id: UUID) -> tuple[LinkedIdentity, ...]:
        return tuple(self.world.identities.get(principal_id, ()))

    def set_principal_status(self, principal_id: UUID, status: str) -> None:
        old = self.world.principals[principal_id]
        self.world.principals[principal_id] = PrincipalRecord(
            principal_id,
            old.email,
            old.display_name,
            status,
            platform_operator=old.platform_operator,
        )
        for state in self.world.tenants.values():
            for member in state.members.values():
                if member.principal_id == principal_id:
                    member.principal_active = status == "active"

    def list_platform_operators(self) -> tuple[PrincipalRecord, ...]:
        ops = [p for p in self.world.principals.values() if p.platform_operator]
        return tuple(sorted(ops, key=lambda item: item.email))

    def count_active_platform_operators(self, *, excluding: UUID | None = None) -> int:
        return sum(
            1
            for p in self.world.principals.values()
            if p.platform_operator and p.status == "active" and p.principal_id != excluding
        )

    def set_platform_operator(
        self,
        principal_id: UUID,
        *,
        platform_operator: bool,
        audit: AuditEntry,
        require_remaining_active: bool = True,
    ) -> tuple[PrincipalRecord, bool]:
        from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID  # noqa: PLC0415

        current = self.world.principals.get(principal_id)
        if current is None:
            raise RegistryEntityNotFoundError("the principal does not exist")
        if (
            not platform_operator
            and require_remaining_active
            and current.platform_operator
            and current.status == "active"
            and self.count_active_platform_operators(excluding=principal_id) == 0
        ):
            raise LastOperatorProtectedError("cannot demote the last active platform operator")
        changed = current.platform_operator != platform_operator
        updated = PrincipalRecord(
            current.principal_id,
            current.email,
            current.display_name,
            current.status,
            platform_operator=platform_operator,
        )
        self.world.principals[principal_id] = updated
        if changed:
            with self.transaction(SYSTEM_AUDIT_TENANT_ID) as tx:
                tx.record_audit(audit)
        return updated, changed


class FakeDirectory:
    """Upstream directory double that records every call and can be told to fail."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []
        self.fail_with: Exception | None = None
        self.issued: dict[str, str] = {}
        self.mfa_by_subject: dict[str, bool | None] = {}
        self.default_mfa: bool | None = False

    def _maybe_fail(self) -> None:
        if self.fail_with is not None:
            raise self.fail_with

    def invite_user(self, *, email: str, display_name: str) -> ProvisionedIdentity:
        self.calls.append(("invite", email))
        self._maybe_fail()
        subject = self.issued.setdefault(email, f"sub-{uuid4().hex[:12]}")
        return ProvisionedIdentity(ISSUER, subject, email)

    def disable_user(self, *, subject: str) -> None:
        self.calls.append(("disable", subject))
        self._maybe_fail()

    def enable_user(self, *, subject: str) -> None:
        self.calls.append(("enable", subject))
        self._maybe_fail()

    def sign_out(self, *, subject: str) -> None:
        self.calls.append(("sign_out", subject))
        self._maybe_fail()

    def mfa_enrolled(self, *, subject: str) -> bool | None:
        self.calls.append(("mfa_enrolled", subject))
        self._maybe_fail()
        return self.mfa_by_subject.get(subject, self.default_mfa)


def directory_down() -> DirectoryUnavailableError:
    """The error the real adapter raises."""
    return DirectoryUnavailableError("AdminCreateUser failed (ServiceUnavailable)")


@dataclass
class AdminRig:
    """Use-case context plus the doubles behind it."""

    context: AdminContext
    world: AdminWorld
    store: FakeAdminStore
    sessions: FakeSessions
    directory: FakeDirectory
    clock: MutableClock
    tenant_id: UUID = field(default_factory=uuid4)
    app_id: UUID = field(default_factory=uuid4)
    extras: dict[str, Any] = field(default_factory=dict)


def make_admin_rig(*, with_directory: bool = True) -> AdminRig:
    """A tenant subscribed to one application with a vpn+lan ceiling."""
    world = AdminWorld()
    clock = MutableClock()
    store = FakeAdminStore(world, clock)
    sessions = FakeSessions()
    directory = FakeDirectory()
    rig = AdminRig(
        context=AdminContext(
            store=store,  # type: ignore[arg-type]
            sessions=sessions,  # type: ignore[arg-type]
            clock=clock,
            cursor_key=CURSOR_KEY,
            directory=directory if with_directory else None,  # type: ignore[arg-type]
        ),
        world=world,
        store=store,
        sessions=sessions,
        directory=directory,
        clock=clock,
    )
    world.subscribe_app(rig.tenant_id, rig.app_id, "piggies", ceiling=frozenset({"vpn", "lan"}))
    return rig
