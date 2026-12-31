"""PostgreSQL adapters for the contract registry.

Manifests and registrations are global (Ring 1) and read through an audited unscoped session.
Everything that belongs to a tenant runs in a tenant-pinned session so row-level security applies.

Cross-tenant questions (which roles or scope types does *any* tenant still use?) cannot be asked
through an unscoped session: policies are forced and bound to the application role, so an
unscoped session would see no tenant rows and silently answer "nothing". They are answered by
visiting each tenant in its own pinned session instead.
"""

from __future__ import annotations

from collections.abc import Collection, Iterator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from papita.data import TenantSessionFactory
from papita.data.outbox import OutboxWriter
from sqlalchemy import func, select, update
from sqlalchemy.orm import Session, aliased

from papita_unified_auth.application.registry_ports import (
    AuditEntry,
    CustomRoleUse,
    CustomRoleView,
    GrantItemState,
    GrantView,
    ManifestVersionView,
    MembershipView,
    PrincipalState,
    RegistryTx,
    SubscriptionView,
)
from papita_unified_auth.domain.entities import MembershipKind, RoleSource, ScopeNode
from papita_unified_auth.domain.registry import ScopeRecord, grant_is_effective
from papita_unified_auth.domain.zones import parse_zone_set
from papita_unified_auth.infrastructure.models import (
    OUTBOX_TABLE,
    AppManifestVersionModel,
    AppRegistrationModel,
    AuditEventModel,
    CustomRoleDefinitionModel,
    PrincipalModel,
    PrincipalRoleGrantModel,
    ScopeInstanceModel,
    TenantAppSubscriptionModel,
    TenantMembershipModel,
    TenantModel,
)

GRANT_SYNC_TOPIC = "grants.sync"


def _aware(value: datetime | None) -> datetime | None:
    """PostgreSQL returns aware timestamps; normalise defensively so comparisons never mix kinds."""
    if value is not None and value.tzinfo is None:
        return value.replace(tzinfo=UTC)
    return value


def _version_view(row: AppManifestVersionModel) -> ManifestVersionView:
    return ManifestVersionView(row.version_number, row.manifest_sha256, dict(row.manifest_json))


class SqlManifestStore:
    """Global manifest registry (:class:`ManifestStorePort`)."""

    def __init__(self, sessions: TenantSessionFactory) -> None:
        self._sessions = sessions

    def active_version(self, app_id: UUID) -> ManifestVersionView | None:
        """The manifest version the application registration points at."""
        with self._sessions.unscoped_session(reason="active manifest lookup") as session:
            row = session.scalars(
                select(AppManifestVersionModel)
                .join(
                    AppRegistrationModel,
                    AppRegistrationModel.active_manifest_version_id == AppManifestVersionModel.id,
                )
                .where(AppRegistrationModel.id == app_id)
            ).one_or_none()
            return None if row is None else _version_view(row)

    def find_by_sha(self, app_id: UUID, manifest_sha256: str) -> ManifestVersionView | None:
        """A stored version with this fingerprint."""
        with self._sessions.unscoped_session(reason="manifest fingerprint lookup") as session:
            row = session.scalars(
                select(AppManifestVersionModel).where(
                    AppManifestVersionModel.app_id == app_id,
                    AppManifestVersionModel.manifest_sha256 == manifest_sha256,
                )
            ).one_or_none()
            return None if row is None else _version_view(row)

    def publish(
        self,
        app_id: UUID,
        *,
        manifest_sha256: str,
        schema_version: str,
        manifest_json: Mapping[str, Any],
    ) -> int:
        """Insert the next version and activate it; the registration row lock serialises publishers."""
        with self._sessions.unscoped_session(reason="manifest publication") as session, session.begin():
            registration = session.scalars(
                select(AppRegistrationModel).where(AppRegistrationModel.id == app_id).with_for_update()
            ).one()
            latest = session.scalar(
                select(func.max(AppManifestVersionModel.version_number)).where(
                    AppManifestVersionModel.app_id == app_id
                )
            )
            version = AppManifestVersionModel(
                app_id=app_id,
                version_number=(latest or 0) + 1,
                schema_version=schema_version,
                manifest_sha256=manifest_sha256,
                manifest_json=dict(manifest_json),
            )
            session.add(version)
            session.flush()
            registration.active_manifest_version_id = version.id
            return version.version_number

    # -- cross-tenant questions, answered one tenant at a time ---------------------------------

    def referenced_builtin_roles(self, app_id: UUID) -> frozenset[str]:
        """Built-in role codes still held through non-revoked grants in any tenant."""
        roles: set[str] = set()
        for tenant_id in self._tenant_ids():
            with self._sessions.tenant_session(tenant_id) as session:
                roles.update(
                    session.scalars(
                        select(PrincipalRoleGrantModel.role_code)
                        .where(
                            PrincipalRoleGrantModel.tenant_id == tenant_id,
                            PrincipalRoleGrantModel.app_id == app_id,
                            PrincipalRoleGrantModel.role_source == RoleSource.MANIFEST_BUILTIN.value,
                            PrincipalRoleGrantModel.revoked_at.is_(None),
                        )
                        .distinct()
                    )
                )
        return frozenset(roles)

    def referenced_scope_types(self, app_id: UUID) -> frozenset[str]:
        """Scope types of active scope instances in any tenant."""
        kinds: set[str] = set()
        for tenant_id in self._tenant_ids():
            with self._sessions.tenant_session(tenant_id) as session:
                kinds.update(
                    session.scalars(
                        select(ScopeInstanceModel.scope_type)
                        .where(
                            ScopeInstanceModel.tenant_id == tenant_id,
                            ScopeInstanceModel.app_id == app_id,
                            ScopeInstanceModel.active.is_(True),
                        )
                        .distinct()
                    )
                )
        return frozenset(kinds)

    def custom_role_uses(self, app_id: UUID) -> tuple[CustomRoleUse, ...]:
        """Active custom roles in any tenant."""
        uses: list[CustomRoleUse] = []
        for tenant_id in self._tenant_ids():
            with self._sessions.tenant_session(tenant_id) as session:
                rows = session.scalars(
                    select(CustomRoleDefinitionModel).where(
                        CustomRoleDefinitionModel.tenant_id == tenant_id,
                        CustomRoleDefinitionModel.app_id == app_id,
                        CustomRoleDefinitionModel.active.is_(True),
                    )
                )
                uses.extend(
                    CustomRoleUse(
                        row.role_code, frozenset(row.permissions), frozenset(row.assignable_scope_types)
                    )
                    for row in rows
                )
        return tuple(uses)

    def tenants_referencing_roles(self, app_id: UUID, role_codes: Collection[str]) -> tuple[UUID, ...]:
        """Tenants holding non-revoked built-in grants of any of ``role_codes``."""
        found: list[UUID] = []
        for tenant_id in self._tenant_ids():
            with self._sessions.tenant_session(tenant_id) as session:
                hit = session.scalar(
                    select(PrincipalRoleGrantModel.id)
                    .where(
                        PrincipalRoleGrantModel.tenant_id == tenant_id,
                        PrincipalRoleGrantModel.app_id == app_id,
                        PrincipalRoleGrantModel.role_source == RoleSource.MANIFEST_BUILTIN.value,
                        PrincipalRoleGrantModel.role_code.in_(list(role_codes)),
                        PrincipalRoleGrantModel.revoked_at.is_(None),
                    )
                    .limit(1)
                )
                if hit is not None:
                    found.append(tenant_id)
        return tuple(found)

    def _tenant_ids(self) -> list[UUID]:
        with self._sessions.unscoped_session(reason="enumerate tenants for a manifest check") as session:
            return list(session.scalars(select(TenantModel.id).order_by(TenantModel.id)))


class SqlRegistryStore:
    """Opens tenant-pinned transactions (:class:`RegistryStorePort`)."""

    def __init__(self, sessions: TenantSessionFactory) -> None:
        self._sessions = sessions

    @contextmanager
    def transaction(self, tenant_id: UUID) -> Iterator[RegistryTx]:
        """Commit on success, roll back on any error; the outbox row shares the transaction."""
        with self._sessions.tenant_session(tenant_id) as session, session.begin():
            yield SqlRegistryTx(session, tenant_id)


class SqlRegistryTx:
    """:class:`RegistryTx` over one tenant-pinned SQLAlchemy session."""

    def __init__(self, session: Session, tenant_id: UUID) -> None:
        self._s = session
        self._tenant_id = tenant_id
        self._outbox = OutboxWriter(session, OUTBOX_TABLE)

    # -- revision counter -----------------------------------------------------------------------

    def subscription(self, app_id: UUID) -> SubscriptionView | None:
        """Subscription row, locked for the rest of the transaction."""
        row = self._s.scalars(
            select(TenantAppSubscriptionModel)
            .where(
                TenantAppSubscriptionModel.tenant_id == self._tenant_id,
                TenantAppSubscriptionModel.app_id == app_id,
            )
            .with_for_update()
        ).one_or_none()
        if row is None:
            return None
        return SubscriptionView(
            enabled=row.enabled,
            last_sync_revision=row.last_sync_revision,
            zone_ceiling=parse_zone_set(row.zone_ceiling),
        )

    def bump_revision(self, app_id: UUID) -> int:
        """Atomically advance the counter; concurrent writers queue on the row lock."""
        revision = self._s.execute(
            update(TenantAppSubscriptionModel)
            .where(
                TenantAppSubscriptionModel.tenant_id == self._tenant_id,
                TenantAppSubscriptionModel.app_id == app_id,
            )
            .values(last_sync_revision=TenantAppSubscriptionModel.last_sync_revision + 1)
            .returning(TenantAppSubscriptionModel.last_sync_revision)
            .execution_options(synchronize_session=False)
        ).scalar_one()
        return int(revision)

    # -- scopes ---------------------------------------------------------------------------------

    def find_scope(self, app_id: UUID, scope_type: str, external_scope_id: str) -> ScopeRecord | None:
        """Scope node by the application's own identifiers."""
        row = self._s.scalars(
            select(ScopeInstanceModel).where(
                ScopeInstanceModel.tenant_id == self._tenant_id,
                ScopeInstanceModel.app_id == app_id,
                ScopeInstanceModel.scope_type == scope_type,
                ScopeInstanceModel.external_scope_id == external_scope_id,
            )
        ).one_or_none()
        return None if row is None else _scope_record(row)

    def get_scope(self, app_id: UUID, scope_id: UUID) -> ScopeNode | None:
        """Scope node by hub id."""
        row = self._scope_row(app_id, scope_id)
        if row is None:
            return None
        return ScopeNode(
            id=row.id,
            tenant_id=row.tenant_id,
            app_id=row.app_id,
            scope_type=row.scope_type,
            external_scope_id=row.external_scope_id,
            parent_scope_instance_id=row.parent_scope_instance_id,
            display_name=row.display_name,
            active=row.active,
        )

    def save_scope(self, app_id: UUID, record: ScopeRecord) -> None:
        """Insert or update by id; ``synced_at`` carries the event time of the last applied change."""
        row = self._scope_row(app_id, record.id)
        if row is None:
            row = ScopeInstanceModel(id=record.id, tenant_id=self._tenant_id, app_id=app_id)
            self._s.add(row)
        row.scope_type = record.scope_type
        row.external_scope_id = record.external_scope_id
        row.parent_scope_instance_id = record.parent_id
        row.display_name = record.display_name
        row.active = record.active
        row.synced_at = record.applied_at
        self._s.flush()

    def descendant_ids(self, app_id: UUID, scope_id: UUID) -> tuple[UUID, ...]:
        """Transitive children via a recursive CTE."""
        tree = (
            select(ScopeInstanceModel.id)
            .where(
                ScopeInstanceModel.tenant_id == self._tenant_id,
                ScopeInstanceModel.app_id == app_id,
                ScopeInstanceModel.parent_scope_instance_id == scope_id,
            )
            .cte("scope_tree", recursive=True)
        )
        child = aliased(ScopeInstanceModel)
        tree = tree.union_all(
            select(child.id).where(
                child.tenant_id == self._tenant_id, child.parent_scope_instance_id == tree.c.id
            )
        )
        return tuple(self._s.scalars(select(tree.c.id)))

    def set_scopes_active(self, scope_ids: Collection[UUID], *, active: bool, applied_at: datetime) -> None:
        """Flip availability of several nodes."""
        if not scope_ids:
            return
        self._s.execute(
            update(ScopeInstanceModel)
            .where(
                ScopeInstanceModel.tenant_id == self._tenant_id, ScopeInstanceModel.id.in_(list(scope_ids))
            )
            .values(active=active, synced_at=applied_at)
            .execution_options(synchronize_session=False)
        )

    def _scope_row(self, app_id: UUID, scope_id: UUID) -> ScopeInstanceModel | None:
        return self._s.scalars(
            select(ScopeInstanceModel).where(
                ScopeInstanceModel.tenant_id == self._tenant_id,
                ScopeInstanceModel.app_id == app_id,
                ScopeInstanceModel.id == scope_id,
            )
        ).one_or_none()

    # -- memberships, roles, grants -------------------------------------------------------------

    def membership(self, membership_id: UUID) -> MembershipView | None:
        """Membership by id."""
        row = self._s.scalars(
            select(TenantMembershipModel).where(
                TenantMembershipModel.tenant_id == self._tenant_id,
                TenantMembershipModel.id == membership_id,
            )
        ).one_or_none()
        if row is None:
            return None
        return MembershipView(
            membership_id=row.id,
            principal_id=row.principal_id,
            kind=MembershipKind(row.membership_kind),
            status=row.status,
            expires_at=_aware(row.expires_at),
            tenant_admin=bool(row.tenant_admin),
        )

    def custom_roles(self, app_id: UUID) -> tuple[CustomRoleView, ...]:
        """Every custom role of the tenant for ``app_id``."""
        rows = self._s.scalars(
            select(CustomRoleDefinitionModel)
            .where(
                CustomRoleDefinitionModel.tenant_id == self._tenant_id,
                CustomRoleDefinitionModel.app_id == app_id,
            )
            .order_by(CustomRoleDefinitionModel.role_code)
        )
        return tuple(_role_view(row) for row in rows)

    def save_custom_role(self, app_id: UUID, role: CustomRoleView) -> None:
        """Insert or update by ``role_code``."""
        row = self._s.scalars(
            select(CustomRoleDefinitionModel).where(
                CustomRoleDefinitionModel.tenant_id == self._tenant_id,
                CustomRoleDefinitionModel.app_id == app_id,
                CustomRoleDefinitionModel.role_code == role.role_code,
            )
        ).one_or_none()
        if row is None:
            row = CustomRoleDefinitionModel(
                tenant_id=self._tenant_id, app_id=app_id, role_code=role.role_code
            )
            self._s.add(row)
        row.display_name = role.display_name
        row.permissions = list(role.permissions)
        row.assignable_scope_types = list(role.assignable_scope_types)
        row.tenant_wide = role.tenant_wide
        row.version = role.version
        row.active = role.active
        self._s.flush()

    def find_active_grant(
        self, *, app_id: UUID, membership_id: UUID, role_code: str, scope_instance_id: UUID | None
    ) -> GrantView | None:
        """A non-revoked grant with exactly this role and scope (newest first)."""
        scope_match = (
            PrincipalRoleGrantModel.scope_instance_id.is_(None)
            if scope_instance_id is None
            else PrincipalRoleGrantModel.scope_instance_id == scope_instance_id
        )
        row = self._s.scalars(
            select(PrincipalRoleGrantModel)
            .where(
                PrincipalRoleGrantModel.tenant_id == self._tenant_id,
                PrincipalRoleGrantModel.app_id == app_id,
                PrincipalRoleGrantModel.membership_id == membership_id,
                PrincipalRoleGrantModel.role_code == role_code,
                PrincipalRoleGrantModel.revoked_at.is_(None),
                scope_match,
            )
            .order_by(PrincipalRoleGrantModel.created_at.desc())
            .limit(1)
        ).one_or_none()
        return None if row is None else _grant_view(row)

    def get_grant(self, app_id: UUID, grant_id: UUID) -> GrantView | None:
        """Grant by id."""
        row = self._s.scalars(
            select(PrincipalRoleGrantModel).where(
                PrincipalRoleGrantModel.tenant_id == self._tenant_id,
                PrincipalRoleGrantModel.app_id == app_id,
                PrincipalRoleGrantModel.id == grant_id,
            )
        ).one_or_none()
        return None if row is None else _grant_view(row)

    def add_grant(  # noqa: PLR0913 - keyword-only port mirroring the stored grant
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
        """Persist a grant stamped with the revision that introduced it."""
        row = PrincipalRoleGrantModel(
            tenant_id=self._tenant_id,
            app_id=app_id,
            membership_id=membership_id,
            role_source=role_source.value,
            role_code=role_code,
            scope_instance_id=scope_instance_id,
            granted_by=granted_by,
            expires_at=expires_at,
            sync_revision=sync_revision,
        )
        self._s.add(row)
        self._s.flush()
        return row.id

    def revoke_grant(self, grant_id: UUID, *, at: datetime, sync_revision: int) -> None:
        """Mark revoked and restamp with the revoking revision."""
        self._s.execute(
            update(PrincipalRoleGrantModel)
            .where(
                PrincipalRoleGrantModel.tenant_id == self._tenant_id, PrincipalRoleGrantModel.id == grant_id
            )
            .values(revoked_at=at, sync_revision=sync_revision)
            .execution_options(synchronize_session=False)
        )

    def membership_ids_with_roles(self, app_id: UUID, role_codes: Collection[str]) -> tuple[UUID, ...]:
        """Memberships holding a non-revoked grant of any of ``role_codes``."""
        return tuple(
            self._s.scalars(
                select(PrincipalRoleGrantModel.membership_id)
                .where(
                    PrincipalRoleGrantModel.tenant_id == self._tenant_id,
                    PrincipalRoleGrantModel.app_id == app_id,
                    PrincipalRoleGrantModel.role_code.in_(list(role_codes)),
                    PrincipalRoleGrantModel.revoked_at.is_(None),
                )
                .distinct()
                .order_by(PrincipalRoleGrantModel.membership_id)
            )
        )

    def membership_ids_with_grants_at(self, app_id: UUID, scope_ids: Collection[UUID]) -> tuple[UUID, ...]:
        """Memberships holding a non-revoked grant anchored at any of ``scope_ids``."""
        if not scope_ids:
            return ()
        return tuple(
            self._s.scalars(
                select(PrincipalRoleGrantModel.membership_id)
                .where(
                    PrincipalRoleGrantModel.tenant_id == self._tenant_id,
                    PrincipalRoleGrantModel.app_id == app_id,
                    PrincipalRoleGrantModel.scope_instance_id.in_(list(scope_ids)),
                    PrincipalRoleGrantModel.revoked_at.is_(None),
                )
                .distinct()
                .order_by(PrincipalRoleGrantModel.membership_id)
            )
        )

    def migrate_role_grants(self, app_id: UUID, mapping: Mapping[str, str], *, sync_revision: int) -> None:
        """Rewrite built-in grants of removed roles to their replacements."""
        for old_code, new_code in mapping.items():
            self._s.execute(
                update(PrincipalRoleGrantModel)
                .where(
                    PrincipalRoleGrantModel.tenant_id == self._tenant_id,
                    PrincipalRoleGrantModel.app_id == app_id,
                    PrincipalRoleGrantModel.role_source == RoleSource.MANIFEST_BUILTIN.value,
                    PrincipalRoleGrantModel.role_code == old_code,
                    PrincipalRoleGrantModel.revoked_at.is_(None),
                )
                .values(role_code=new_code, sync_revision=sync_revision)
                .execution_options(synchronize_session=False)
            )

    # -- effective state ------------------------------------------------------------------------

    def principal_states(
        self, app_id: UUID, membership_ids: Collection[UUID] | None, *, now: datetime
    ) -> tuple[PrincipalState, ...]:
        """Effective authorization per principal.

        A member counts as active only while the principal and the membership are active and the
        membership has not expired. Their grants count while not revoked, not expired, anchored
        at an active scope, and (for custom roles) while the role is active.
        """
        grants = self._grants_of(app_id, membership_ids)
        selected = sorted({grant.membership_id for grant in grants} | set(membership_ids or ()))
        if not selected:
            return ()
        people = self._members(selected)
        roles = {role.role_code: role for role in self.custom_roles(app_id)}
        scopes = self._scopes_of(app_id, {g.scope_instance_id for g in grants if g.scope_instance_id})
        states: list[PrincipalState] = []
        for membership_id in selected:
            member = people.get(membership_id)
            if member is None:
                continue
            membership, principal = member
            expires_at = _aware(membership.expires_at)
            active = (
                principal.status == "active"
                and membership.status == "active"
                and (expires_at is None or expires_at > now)
            )
            items = (
                _effective_items([g for g in grants if g.membership_id == membership_id], roles, scopes, now)
                if active
                else ()
            )
            states.append(
                PrincipalState(
                    principal_id=principal.id,
                    email=principal.primary_email,
                    display_name=principal.display_name,
                    active=active,
                    grants=items,
                )
            )
        return tuple(states)

    def _grants_of(
        self, app_id: UUID, membership_ids: Collection[UUID] | None
    ) -> list[PrincipalRoleGrantModel]:
        query = select(PrincipalRoleGrantModel).where(
            PrincipalRoleGrantModel.tenant_id == self._tenant_id,
            PrincipalRoleGrantModel.app_id == app_id,
        )
        if membership_ids is not None:
            if not membership_ids:
                return []
            query = query.where(PrincipalRoleGrantModel.membership_id.in_(list(membership_ids)))
        return list(self._s.scalars(query))

    def _members(
        self, membership_ids: list[UUID]
    ) -> dict[UUID, tuple[TenantMembershipModel, PrincipalModel]]:
        rows = self._s.execute(
            select(TenantMembershipModel, PrincipalModel)
            .join(PrincipalModel, PrincipalModel.id == TenantMembershipModel.principal_id)
            .where(
                TenantMembershipModel.tenant_id == self._tenant_id,
                TenantMembershipModel.id.in_(membership_ids),
            )
        )
        return {membership.id: (membership, principal) for membership, principal in rows}

    def _scopes_of(self, app_id: UUID, scope_ids: set[UUID | None]) -> dict[UUID, ScopeInstanceModel]:
        wanted = [scope_id for scope_id in scope_ids if scope_id is not None]
        if not wanted:
            return {}
        rows = self._s.scalars(
            select(ScopeInstanceModel).where(
                ScopeInstanceModel.tenant_id == self._tenant_id,
                ScopeInstanceModel.app_id == app_id,
                ScopeInstanceModel.id.in_(wanted),
            )
        )
        return {row.id: row for row in rows}

    # -- side effects ---------------------------------------------------------------------------

    def record_audit(self, entry: AuditEntry) -> None:
        """Append one audit event inside the transaction."""
        self._s.add(
            AuditEventModel(
                tenant_id=self._tenant_id,
                actor_principal_id=entry.actor_principal_id,
                actor_type=entry.actor_type,
                action=entry.action,
                target_type=entry.target_type,
                target_id=entry.target_id,
                network_zone=None,
                metadata_json=dict(entry.metadata),
            )
        )

    def enqueue_grant_sync(self, *, app_id: UUID, payload: Mapping[str, Any]) -> None:
        """Write the batch to the transactional outbox; the relay delivers it after commit."""
        self._outbox.add(GRANT_SYNC_TOPIC, {"app_id": str(app_id), "batch": dict(payload)})


def _scope_record(row: ScopeInstanceModel) -> ScopeRecord:
    applied_at = _aware(row.synced_at)
    if applied_at is None:  # pragma: no cover - the column is NOT NULL
        raise ValueError("scope instance has no sync time")
    return ScopeRecord(
        id=row.id,
        scope_type=row.scope_type,
        external_scope_id=row.external_scope_id,
        parent_id=row.parent_scope_instance_id,
        display_name=row.display_name,
        active=row.active,
        applied_at=applied_at,
    )


def _role_view(row: CustomRoleDefinitionModel) -> CustomRoleView:
    return CustomRoleView(
        role_code=row.role_code,
        display_name=row.display_name,
        permissions=tuple(row.permissions),
        assignable_scope_types=tuple(row.assignable_scope_types),
        tenant_wide=row.tenant_wide,
        version=row.version,
        active=row.active,
    )


def _grant_view(row: PrincipalRoleGrantModel) -> GrantView:
    return GrantView(
        grant_id=row.id,
        membership_id=row.membership_id,
        role_source=RoleSource(row.role_source),
        role_code=row.role_code,
        scope_instance_id=row.scope_instance_id,
        expires_at=_aware(row.expires_at),
        revoked_at=_aware(row.revoked_at),
    )


def _effective_items(
    grants: list[PrincipalRoleGrantModel],
    roles: Mapping[str, CustomRoleView],
    scopes: Mapping[UUID, ScopeInstanceModel],
    now: datetime,
) -> tuple[GrantItemState, ...]:
    items: list[GrantItemState] = []
    for grant in grants:
        expires_at = _aware(grant.expires_at)
        if not grant_is_effective(expires_at=expires_at, revoked_at=_aware(grant.revoked_at), now=now):
            continue
        if grant.role_source == RoleSource.TENANT_CUSTOM.value:
            role = roles.get(grant.role_code)
            if role is None or not role.active:
                continue
        scope_type: str | None = None
        external_id: str | None = None
        if grant.scope_instance_id is not None:
            scope = scopes.get(grant.scope_instance_id)
            if scope is None or not scope.active:
                continue
            scope_type, external_id = scope.scope_type, scope.external_scope_id
        items.append(GrantItemState(grant.role_code, scope_type, external_id, expires_at))
    return tuple(sorted(items, key=lambda item: (item.role_code, item.external_scope_id or "")))


def query_administered_tenant_ids(sessions: TenantSessionFactory, principal_id: UUID) -> frozenset[UUID]:
    """Return active tenants where ``principal_id`` holds an active, non-expired ``tenant_admin`` row."""
    now = datetime.now(UTC)
    with sessions.unscoped_session(reason="tenant admin active tenant enumeration") as session:
        principal_status = session.scalar(
            select(PrincipalModel.status).where(PrincipalModel.id == principal_id)
        )
        if principal_status != "active":
            return frozenset()
        tenant_ids = list(
            session.scalars(
                select(TenantModel.id).where(TenantModel.status == "active").order_by(TenantModel.id)
            )
        )
    administered: set[UUID] = set()
    for tenant_id in tenant_ids:
        with sessions.tenant_session(tenant_id) as session:
            row = session.execute(
                select(TenantMembershipModel.expires_at).where(
                    TenantMembershipModel.tenant_id == tenant_id,
                    TenantMembershipModel.principal_id == principal_id,
                    TenantMembershipModel.status == "active",
                    TenantMembershipModel.tenant_admin.is_(True),
                )
            ).one_or_none()
            if row is None:
                continue
            expires_at = _aware(row.expires_at)
            if expires_at is not None and expires_at <= now:
                continue
            administered.add(tenant_id)
    return frozenset(administered)


class SqlAdminDirectory:
    """Operator and delegated tenant-admin lookup (:class:`AdminDirectoryPort`)."""

    def __init__(self, sessions: TenantSessionFactory) -> None:
        self._sessions = sessions

    def is_platform_operator(self, principal_id: UUID) -> bool:
        """Only an active principal flagged ``platform_operator`` qualifies."""
        with self._sessions.unscoped_session(reason="platform operator check") as session:
            row = session.execute(
                select(PrincipalModel.platform_operator, PrincipalModel.status).where(
                    PrincipalModel.id == principal_id
                )
            ).one_or_none()
        return row is not None and bool(row.platform_operator) and row.status == "active"

    def administered_tenant_ids(self, principal_id: UUID) -> frozenset[UUID]:
        """Active tenants where ``principal_id`` holds an active, non-expired ``tenant_admin`` row."""
        return query_administered_tenant_ids(self._sessions, principal_id)
