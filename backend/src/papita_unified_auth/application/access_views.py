"""Read-only views the operator console needs: who is in a tenant and what they may do where."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from papita_unified_auth.application.admin import AdminContext
from papita_unified_auth.application.admin_ports import MemberRecord
from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.application.registry_ports import GrantView
from papita_unified_auth.domain.errors import RegistryEntityNotFoundError
from papita_unified_auth.domain.registry import ScopeRecord


@dataclass(frozen=True, slots=True)
class ReadMembers:
    """The member directory of one tenant."""

    context: AdminContext

    def execute(self, tenant_id: UUID) -> tuple[MemberRecord, ...]:
        """Every member of the tenant ordered by email; an unknown tenant is reported as not found."""
        if self.context.store.get_tenant(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        with self.context.store.transaction(tenant_id) as tx:
            return tx.members()


@dataclass(frozen=True, slots=True)
class ReadAccessState:
    """The grants and scope tree of one tenant and application, for the grant drawer."""

    context: AdminContext

    def grants(self, *, app: RegisteredAppView, tenant_id: UUID) -> tuple[GrantView, ...]:
        """Non-revoked grants; the caller decides how to show the expired ones."""
        self._require_tenant(tenant_id)
        with self.context.store.transaction(tenant_id) as tx:
            return tx.grants(app.app_id)

    def scopes(self, *, app: RegisteredAppView, tenant_id: UUID) -> tuple[ScopeRecord, ...]:
        """Every synced scope node, so the console can build the cascading pickers."""
        self._require_tenant(tenant_id)
        with self.context.store.transaction(tenant_id) as tx:
            return tx.scopes(app.app_id)

    def _require_tenant(self, tenant_id: UUID) -> None:
        if self.context.store.get_tenant(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
