"""Core domain entities, lifecycle enums and monotonic sync-revision primitives."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum
from uuid import UUID

from papita_unified_auth.domain.errors import StaleSyncRevisionError


class TenantStatus(StrEnum):
    """Lifecycle states of a tenant organization."""

    ACTIVE = "active"
    SUSPENDED = "suspended"


class PrincipalStatus(StrEnum):
    """Lifecycle states of a canonical cross-application principal."""

    INVITED = "invited"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    DISABLED = "disabled"


class MembershipKind(StrEnum):
    """Relationship category between a principal and a tenant."""

    INTERNAL = "internal"
    EXTERNAL_COLLABORATOR = "external_collaborator"
    EXTERNAL_CLIENT = "external_client"


class MembershipStatus(StrEnum):
    """Lifecycle states of a principal's membership inside one tenant."""

    INVITED = "invited"
    ACTIVE = "active"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class AppStatus(StrEnum):
    """Lifecycle states of an onboarded application."""

    ACTIVE = "active"
    DISABLED = "disabled"


class RoleSource(StrEnum):
    """Origin of a role assigned in ``principal_role_grant``."""

    MANIFEST_BUILTIN = "manifest_builtin"
    TENANT_CUSTOM = "tenant_custom"


class MfaEnrollmentStatus(StrEnum):
    """Tri-state second-factor enrollment visibility from the upstream directory."""

    ENROLLED = "enrolled"
    NOT_ENROLLED = "not_enrolled"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ScopeNode:
    """Synced application resource scope node within a tenant."""

    id: UUID
    tenant_id: UUID
    app_id: UUID
    scope_type: str
    external_scope_id: str
    parent_scope_instance_id: UUID | None
    display_name: str
    active: bool = True


@dataclass(frozen=True, slots=True)
class SyncRevision:
    """Monotonic per-(tenant_id, app_id) revision guarding outbox grant delivery."""

    value: int

    def __post_init__(self) -> None:
        if self.value < 0:
            raise ValueError("sync revision must be non-negative")

    def next_revision(self) -> SyncRevision:
        """Return the next strictly greater revision."""
        return SyncRevision(self.value + 1)

    def ensure_newer(self, incoming: int) -> SyncRevision:
        """Accept ``incoming`` only when strictly newer than ``self.value``."""
        if incoming <= self.value:
            raise StaleSyncRevisionError(
                f"incoming sync_revision {incoming} is not newer than applied {self.value}"
            )
        return SyncRevision(incoming)
