"""Ports of access administration: channel policies, audit queries, invitations and lifecycle."""

from __future__ import annotations

from collections.abc import Mapping
from contextlib import AbstractContextManager
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Protocol
from uuid import UUID

from papita_unified_auth.application.ports import TenantView
from papita_unified_auth.application.registry_ports import (
    AuditEntry,
    GrantView,
    MembershipView,
    RegistryTx,
    SubscribedApp,
)
from papita_unified_auth.domain.entities import MembershipKind, MfaEnrollmentStatus
from papita_unified_auth.domain.registry import ScopeRecord
from papita_unified_auth.domain.zones import NetworkZone

# --- read models ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ChannelPolicyView:
    """A member's network-zone and MFA rules for one application."""

    membership_id: UUID
    app_id: UUID
    allowed_zones: frozenset[NetworkZone]
    require_mfa: bool
    max_ticket_ttl_seconds: int


@dataclass(frozen=True, slots=True)
class AuditRecord:
    """One stored audit event as the explorer returns it."""

    event_id: UUID
    occurred_at: datetime
    actor_principal_id: UUID | None
    actor_type: str
    action: str
    target_type: str
    target_id: str
    network_zone: str | None
    correlation_id: str | None
    metadata: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class AuditFilter:
    """Optional narrowing of an audit query; every field left ``None`` matches everything."""

    action: str | None = None
    actor_principal_id: UUID | None = None
    target_type: str | None = None
    target_id: str | None = None
    network_zone: str | None = None
    correlation_id: str | None = None
    since: datetime | None = None
    until: datetime | None = None


@dataclass(frozen=True, slots=True)
class AuditPosition:
    """Keyset position: events are ordered newest first by ``(occurred_at, event_id)``."""

    occurred_at: datetime
    event_id: UUID


@dataclass(frozen=True, slots=True)
class PrincipalRecord:
    """A canonical person as the administration needs to see them."""

    principal_id: UUID
    email: str
    display_name: str
    status: str
    platform_operator: bool = False


@dataclass(frozen=True, slots=True)
class LinkedIdentity:
    """One upstream identity linked to a principal."""

    issuer: str
    subject: str
    provider: str = "cognito"
    linked_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class LinkedIdentityView:
    """Safe representation of a linked upstream identity without exposing raw ``subject``."""

    provider: str
    issuer: str
    linked_at: datetime | None = None


@dataclass(frozen=True, slots=True)
class SyncStatusView:
    """Outbox grant-sync delivery health for one ``(tenant, application)`` pair."""

    app_slug: str
    last_sync_revision: int
    pending_outbox_count: int
    oldest_pending_age_seconds: int | None
    last_delivery_error_class: str | None


@dataclass(frozen=True, slots=True)
class TenantRecord:
    """A tenant organisation as the administration sees it."""

    tenant_id: UUID
    slug: str
    display_name: str
    status: str


@dataclass(frozen=True, slots=True)
class SubscriptionRecord:
    """A tenant's enablement of one application, with the zone ceiling it grants."""

    app_id: UUID
    app_slug: str
    enabled: bool
    zone_ceiling: frozenset[NetworkZone]
    last_sync_revision: int


@dataclass(frozen=True, slots=True)
class MemberRecord:
    """A tenant member as the directory shows them: the person plus their membership."""

    membership_id: UUID
    principal_id: UUID
    email: str
    display_name: str
    principal_status: str
    kind: MembershipKind
    status: str
    expires_at: datetime | None
    tenant_admin: bool = False
    mfa_status: MfaEnrollmentStatus = MfaEnrollmentStatus.UNKNOWN
    linked_identities: tuple[LinkedIdentityView, ...] = ()


# --- ports ------------------------------------------------------------------------------------


class AdminTx(RegistryTx, Protocol):
    """Tenant-scoped transaction extended with the administration operations."""

    def subscribed_apps(self) -> tuple[SubscribedApp, ...]:
        """Every application the tenant has a subscription row for, ordered by slug."""
        ...

    def subscriptions(self) -> tuple[SubscriptionRecord, ...]:
        """Every subscription of the tenant, disabled ones included, ordered by application slug."""
        ...

    def save_subscription(self, app_id: UUID, *, enabled: bool, zone_ceiling: frozenset[NetworkZone]) -> None:
        """Create the subscription (revision 0) or change its enablement and ceiling."""
        ...

    def tenant_record(self) -> TenantRecord | None:
        """The tenant this transaction is bound to."""
        ...

    def update_tenant(self, *, display_name: str | None, status: str | None) -> None:
        """Change the display name and/or status of the tenant; ``None`` leaves a field alone."""
        ...

    def members(self) -> tuple[MemberRecord, ...]:
        """Every member of the tenant, whatever their status, ordered by email."""
        ...

    def grants(self, app_id: UUID) -> tuple[GrantView, ...]:
        """Every non-revoked grant of the tenant for ``app_id`` (expired ones included), oldest first."""
        ...

    def scopes(self, app_id: UUID) -> tuple[ScopeRecord, ...]:
        """Every synced scope node of the tenant for ``app_id``, inactive ones included."""
        ...

    def channel_policy(self, membership_id: UUID, app_id: UUID) -> ChannelPolicyView | None:
        """The member's channel policy for ``app_id``, if one was set."""
        ...

    def channel_policies(self, app_id: UUID) -> tuple[ChannelPolicyView, ...]:
        """Every member channel policy of the tenant for ``app_id``."""
        ...

    def save_channel_policy(self, policy: ChannelPolicyView) -> None:
        """Insert or replace the policy of ``(membership, app)``."""
        ...

    def find_membership_of(self, principal_id: UUID) -> MembershipView | None:
        """The principal's membership of this tenant, if any."""
        ...

    def add_membership(
        self,
        *,
        principal_id: UUID,
        kind: MembershipKind,
        invited_by: UUID | None,
        expires_at: datetime | None,
    ) -> UUID:
        """Create an ``invited`` membership and return its id."""
        ...

    def set_membership_status(self, membership_id: UUID, status: str) -> None:
        """Move a membership to ``status``."""
        ...

    def set_membership_tenant_admin(self, membership_id: UUID, *, tenant_admin: bool) -> None:
        """Promote or demote a tenant membership's delegated ``tenant_admin`` flag."""
        ...

    def outbox_sync_metrics(self, app_id: UUID, *, now: datetime) -> tuple[int, int | None, str | None]:
        """Return ``(pending_count, oldest_pending_age_seconds, last_error_class)`` for ``app_id``."""
        ...

    def list_audit(
        self, audit_filter: AuditFilter, *, after: AuditPosition | None, limit: int
    ) -> tuple[AuditRecord, ...]:
        """Newest-first events matching ``audit_filter`` that come after ``after``."""
        ...


class AdminStorePort(Protocol):
    """Tenant transactions plus the global (unscoped) lookups administration needs."""

    def transaction(self, tenant_id: UUID) -> AbstractContextManager[AdminTx]:
        """A transaction bound to ``tenant_id``."""
        ...

    def get_tenant(self, tenant_id: UUID) -> TenantView | None:
        """The tenant, if it exists."""
        ...

    def tenant_ids(self) -> tuple[UUID, ...]:
        """Every tenant id, for operations that must visit each tenant."""
        ...

    def list_tenants(self) -> tuple[TenantRecord, ...]:
        """Every tenant ordered by slug."""
        ...

    def get_tenant_record(self, tenant_id: UUID) -> TenantRecord | None:
        """The tenant with its name and status, if it exists."""
        ...

    def create_tenant(
        self, *, tenant_id: UUID, slug: str, display_name: str, audit: AuditEntry
    ) -> TenantRecord:
        """Create an ``active`` tenant and write ``audit`` in its scope in the same transaction.

        Raises:
            AlreadyExistsError: when ``slug`` is taken (compared case-insensitively).
        """
        ...

    def find_principal_by_email(self, email: str) -> PrincipalRecord | None:
        """Principal by normalised email."""
        ...

    def get_principal(self, principal_id: UUID) -> PrincipalRecord | None:
        """Principal by id."""
        ...

    def create_principal(self, *, email: str, display_name: str) -> PrincipalRecord:
        """Create a principal in ``invited`` state."""
        ...

    def link_identity(self, *, principal_id: UUID, issuer: str, subject: str) -> None:
        """Link an upstream identity; linking the same pair twice is a no-op."""
        ...

    def identities(self, principal_id: UUID) -> tuple[LinkedIdentity, ...]:
        """Upstream identities linked to the principal."""
        ...

    def set_principal_status(self, principal_id: UUID, status: str) -> None:
        """Move a principal to ``status``."""
        ...

    def list_platform_operators(self) -> tuple[PrincipalRecord, ...]:
        """Every principal flagged ``platform_operator``, ordered by email."""
        ...

    def count_active_platform_operators(self, *, excluding: UUID | None = None) -> int:
        """Count principals with ``platform_operator = true`` and ``status = 'active'``."""
        ...

    def set_platform_operator(
        self,
        principal_id: UUID,
        *,
        platform_operator: bool,
        audit: AuditEntry,
        require_remaining_active: bool = True,
    ) -> tuple[PrincipalRecord, bool]:
        """Set ``platform_operator`` and record ``audit`` atomically under ``SYSTEM_AUDIT_TENANT_ID``.

        Raises:
            RegistryEntityNotFoundError: when ``principal_id`` does not exist.
            LastOperatorProtectedError: when ``require_remaining_active`` is true and this change
                would leave zero active platform operators.
        """
        ...
