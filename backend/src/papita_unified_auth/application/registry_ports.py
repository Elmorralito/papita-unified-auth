"""Ports of the contract registry: manifests (global) and tenant-scoped grants, scopes and outbox."""

from __future__ import annotations

from collections.abc import Collection, Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from papita_unified_auth.domain.entities import MembershipKind, RoleSource, ScopeNode
from papita_unified_auth.domain.registry import ScopeRecord
from papita_unified_auth.domain.zones import NetworkZone

# --- read models ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ManifestVersionView:
    """One immutable stored version of an application's access manifest."""

    version_number: int
    manifest_sha256: str
    manifest_json: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class CustomRoleUse:
    """What an active tenant custom role relies on, checked before a manifest drops it."""

    role_code: str
    permissions: frozenset[str]
    assignable_scope_types: frozenset[str]


@dataclass(frozen=True, slots=True)
class SubscriptionView:
    """A tenant's enablement of one application and its last issued sync revision."""

    enabled: bool
    last_sync_revision: int
    zone_ceiling: frozenset[NetworkZone] = frozenset()


class AppRef(Protocol):
    """Anything that names an application: the id and slug a sync batch needs."""

    @property
    def app_id(self) -> UUID:
        """Application id."""
        ...

    @property
    def slug(self) -> str:
        """Application slug."""
        ...


@dataclass(frozen=True, slots=True)
class SubscribedApp:
    """An application a tenant is subscribed to."""

    app_id: UUID
    slug: str


@dataclass(frozen=True, slots=True)
class MembershipView:
    """A principal's membership of the tenant, as grants need it."""

    membership_id: UUID
    principal_id: UUID
    kind: MembershipKind
    status: str
    expires_at: datetime | None
    tenant_admin: bool = False


@dataclass(frozen=True, slots=True)
class CustomRoleView:
    """Tenant-defined role validated against the application manifest."""

    role_code: str
    display_name: str
    permissions: tuple[str, ...]
    assignable_scope_types: tuple[str, ...]
    tenant_wide: bool
    version: int
    active: bool


@dataclass(frozen=True, slots=True)
class GrantView:
    """A stored grant of a role to a membership."""

    grant_id: UUID
    membership_id: UUID
    role_source: RoleSource
    role_code: str
    scope_instance_id: UUID | None
    expires_at: datetime | None
    revoked_at: datetime | None


@dataclass(frozen=True, slots=True)
class GrantItemState:
    """One effective grant of a principal, with its scope as the application knows it."""

    role_code: str
    scope_type: str | None
    external_scope_id: str | None
    expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class PrincipalState:
    """The complete effective authorization of one principal inside a tenant and application."""

    principal_id: UUID
    email: str
    display_name: str
    active: bool
    grants: tuple[GrantItemState, ...]


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """One governance audit record written inside the same transaction as the change."""

    actor_principal_id: UUID | None
    actor_type: str
    action: str
    target_type: str
    target_id: str
    metadata: Mapping[str, Any]


# --- ports ------------------------------------------------------------------------------------


class ManifestStorePort(Protocol):
    """Global (cross-tenant) manifest registry."""

    def active_version(self, app_id: UUID) -> ManifestVersionView | None:
        """The manifest currently in force for ``app_id``."""
        ...

    def find_by_sha(self, app_id: UUID, manifest_sha256: str) -> ManifestVersionView | None:
        """Any stored version of ``app_id`` with this fingerprint."""
        ...

    def referenced_builtin_roles(self, app_id: UUID) -> frozenset[str]:
        """Built-in role codes referenced by non-revoked grants in any tenant."""
        ...

    def referenced_scope_types(self, app_id: UUID) -> frozenset[str]:
        """Scope types of active scope instances in any tenant."""
        ...

    def custom_role_uses(self, app_id: UUID) -> tuple[CustomRoleUse, ...]:
        """Active custom roles of any tenant for ``app_id``."""
        ...

    def publish(
        self,
        app_id: UUID,
        *,
        manifest_sha256: str,
        schema_version: str,
        manifest_json: Mapping[str, Any],
    ) -> int:
        """Store the next version and make it the active one atomically; returns its number."""
        ...

    def tenants_referencing_roles(self, app_id: UUID, role_codes: Collection[str]) -> tuple[UUID, ...]:
        """Tenants holding non-revoked grants of any of ``role_codes``."""
        ...


class RegistryTx(Protocol):
    """One tenant-scoped transaction; row-level security pins every call to the tenant."""

    # revision counter
    def subscription(self, app_id: UUID) -> SubscriptionView | None:
        """The tenant's subscription to ``app_id`` (row-locked for the transaction)."""
        ...

    def bump_revision(self, app_id: UUID) -> int:
        """Advance and return the per-(tenant, application) sync revision."""
        ...

    # scopes
    def find_scope(self, app_id: UUID, scope_type: str, external_scope_id: str) -> ScopeRecord | None:
        """Stored scope node addressed by the application's own identifiers."""
        ...

    def get_scope(self, app_id: UUID, scope_id: UUID) -> ScopeNode | None:
        """Stored scope node addressed by its hub id."""
        ...

    def save_scope(self, app_id: UUID, record: ScopeRecord) -> None:
        """Insert or update a scope node by id."""
        ...

    def descendant_ids(self, app_id: UUID, scope_id: UUID) -> tuple[UUID, ...]:
        """Every transitive child of ``scope_id``."""
        ...

    def set_scopes_active(self, scope_ids: Collection[UUID], *, active: bool, applied_at: datetime) -> None:
        """Flip availability of several scope nodes."""
        ...

    # memberships, roles, grants
    def membership(self, membership_id: UUID) -> MembershipView | None:
        """Membership by id."""
        ...

    def custom_roles(self, app_id: UUID) -> tuple[CustomRoleView, ...]:
        """Every custom role of the tenant for ``app_id``, inactive ones included."""
        ...

    def save_custom_role(self, app_id: UUID, role: CustomRoleView) -> None:
        """Insert or update a custom role by ``role_code``."""
        ...

    def find_active_grant(
        self, *, app_id: UUID, membership_id: UUID, role_code: str, scope_instance_id: UUID | None
    ) -> GrantView | None:
        """A non-revoked grant with exactly this role and scope."""
        ...

    def get_grant(self, app_id: UUID, grant_id: UUID) -> GrantView | None:
        """Grant by id."""
        ...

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
        """Persist a new grant stamped with its sync revision; returns its id."""
        ...

    def revoke_grant(self, grant_id: UUID, *, at: datetime, sync_revision: int) -> None:
        """Mark a grant revoked."""
        ...

    def membership_ids_with_roles(self, app_id: UUID, role_codes: Collection[str]) -> tuple[UUID, ...]:
        """Memberships with non-revoked grants of any of ``role_codes``."""
        ...

    def membership_ids_with_grants_at(self, app_id: UUID, scope_ids: Collection[UUID]) -> tuple[UUID, ...]:
        """Memberships with non-revoked grants anchored at any of ``scope_ids``."""
        ...

    def migrate_role_grants(self, app_id: UUID, mapping: Mapping[str, str], *, sync_revision: int) -> None:
        """Rewrite built-in grants of removed roles to their replacements."""
        ...

    def principal_states(
        self, app_id: UUID, membership_ids: Collection[UUID] | None, *, now: datetime
    ) -> tuple[PrincipalState, ...]:
        """Effective authorization per principal; ``None`` selects every principal with a grant."""
        ...

    # side effects in the same transaction
    def record_audit(self, entry: AuditEntry) -> None:
        """Append one audit event."""
        ...

    def enqueue_grant_sync(self, *, app_id: UUID, payload: Mapping[str, Any]) -> None:
        """Write a ``GrantSyncBatch`` to the transactional outbox."""
        ...


class RegistryStorePort(Protocol):
    """Opens tenant-scoped transactions; commits on success and rolls back on any error."""

    def transaction(self, tenant_id: UUID) -> AbstractContextManager[RegistryTx]:
        """A transaction bound to ``tenant_id``."""
        ...


class AdminDirectoryPort(Protocol):
    """Who may govern access across the platform or inside delegated tenants."""

    def is_platform_operator(self, principal_id: UUID) -> bool:
        """True for an active principal flagged as platform operator."""
        ...

    def administered_tenant_ids(self, principal_id: UUID) -> frozenset[UUID]:
        """Active tenants where ``principal_id`` holds an active, non-expired ``tenant_admin`` row."""
        ...
