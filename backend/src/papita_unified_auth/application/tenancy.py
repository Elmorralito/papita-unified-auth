"""Use cases of tenancy administration: tenants and their application subscriptions."""

from __future__ import annotations

from dataclasses import dataclass, replace
from typing import Any
from uuid import UUID, uuid4

from papita_unified_auth.application.admin import AdminContext
from papita_unified_auth.application.admin_ports import AdminTx, SubscriptionRecord, TenantRecord
from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.application.registry import Actor
from papita_unified_auth.application.registry_ports import AuditEntry
from papita_unified_auth.domain.entities import TenantStatus
from papita_unified_auth.domain.errors import (
    DelegatedAdminForbiddenError,
    InvalidSubscriptionError,
    InvalidTenantError,
    RegistryEntityNotFoundError,
)
from papita_unified_auth.domain.tenancy import (
    normalize_display_name,
    normalize_tenant_slug,
    validate_subscription_ceiling,
)
from papita_unified_auth.domain.zones import NetworkZone


def _audit(actor: Actor, *, action: str, target_type: str, target_id: str, **metadata: Any) -> AuditEntry:
    return AuditEntry(
        actor_principal_id=actor.principal_id,
        actor_type=actor.actor_type,
        action=action,
        target_type=target_type,
        target_id=target_id,
        metadata=metadata,
    )


def _require_tenant(tx: AdminTx) -> TenantRecord:
    record = tx.tenant_record()
    if record is None:
        raise RegistryEntityNotFoundError("the tenant does not exist")
    return record


# --- tenants ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadTenants:
    """Read tenants."""

    context: AdminContext

    def all(self, *, actor: Actor | None = None) -> tuple[TenantRecord, ...]:
        """Every tenant ordered by slug (narrowed to administered tenants for a ``tenant_admin``)."""
        records = self.context.store.list_tenants()
        if actor is not None and not actor.is_platform_operator:
            return tuple(record for record in records if record.tenant_id in actor.administered_tenant_ids)
        return records

    def one(self, tenant_id: UUID) -> TenantRecord:
        """One tenant; an unknown id is reported as not found."""
        record = self.context.store.get_tenant_record(tenant_id)
        if record is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        return record


@dataclass(frozen=True, slots=True)
class CreateTenant:
    """Create an active tenant. It has no applications and no members until an operator adds them."""

    context: AdminContext

    def execute(self, *, slug: str, display_name: str, actor: Actor) -> TenantRecord:
        """Validate, store and audit the tenant in one transaction.

        Raises:
            InvalidTenantError: for a malformed slug or name.
            AlreadyExistsError: when the slug is taken.
        """
        normalized_slug = normalize_tenant_slug(slug)
        name = normalize_display_name(display_name)
        tenant_id = uuid4()
        return self.context.store.create_tenant(
            tenant_id=tenant_id,
            slug=normalized_slug,
            display_name=name,
            audit=_audit(
                actor,
                action="tenant.created",
                target_type="tenant",
                target_id=str(tenant_id),
                slug=normalized_slug,
            ),
        )


@dataclass(frozen=True, slots=True)
class UpdateTenant:
    """Rename a tenant or suspend and resume it.

    A suspended tenant cannot sign anyone in, issue invitations or renew channel tickets, so its
    members lose access to every application within one ticket lifetime.
    """

    context: AdminContext

    def execute(
        self, *, tenant_id: UUID, display_name: str | None, status: str | None, actor: Actor
    ) -> TenantRecord:
        """Apply the requested changes; repeating a request that changes nothing is a no-op.

        Raises:
            InvalidTenantError: when nothing is requested, the name is malformed or the status unknown.
            RegistryEntityNotFoundError: when the tenant does not exist.
        """
        if display_name is None and status is None:
            raise InvalidTenantError("nothing to change: give a display name or a status")
        name = None if display_name is None else normalize_display_name(display_name)
        if status is not None and status not in {item.value for item in TenantStatus}:
            raise InvalidTenantError("the status must be 'active' or 'suspended'")
        if self.context.store.get_tenant_record(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        with self.context.store.transaction(tenant_id) as tx:
            current = _require_tenant(tx)
            new_name = name if name is not None and name != current.display_name else None
            new_status = status if status is not None and status != current.status else None
            if new_name is None and new_status is None:
                return current
            tx.update_tenant(display_name=new_name, status=new_status)
            if new_name is not None:
                tx.record_audit(
                    _audit(
                        actor,
                        action="tenant.renamed",
                        target_type="tenant",
                        target_id=str(tenant_id),
                    )
                )
            if new_status is not None:
                tx.record_audit(
                    _audit(
                        actor,
                        action=(
                            "tenant.suspended" if new_status == TenantStatus.SUSPENDED else "tenant.resumed"
                        ),
                        target_type="tenant",
                        target_id=str(tenant_id),
                        previous=current.status,
                    )
                )
            return replace(
                current,
                display_name=current.display_name if new_name is None else new_name,
                status=current.status if new_status is None else new_status,
            )


# --- subscriptions ----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadSubscriptions:
    """Read a tenant's subscriptions."""

    context: AdminContext

    def all(self, tenant_id: UUID) -> tuple[SubscriptionRecord, ...]:
        """Every subscription of the tenant, disabled ones included."""
        if self.context.store.get_tenant_record(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        with self.context.store.transaction(tenant_id) as tx:
            return tx.subscriptions()


@dataclass(frozen=True, slots=True)
class SetSubscription:
    """Enable, narrow or disable a tenant's access to one application."""

    context: AdminContext

    def execute(
        self,
        *,
        app: RegisteredAppView,
        tenant_id: UUID,
        enabled: bool,
        zone_ceiling: list[str] | None,
        actor: Actor,
    ) -> SubscriptionRecord:
        """Create or change the subscription and audit it.

        The ceiling may only narrow the application's allowed zones. A new subscription must state
        one; an existing one keeps its ceiling when none is given, so disabling never needs one.
        Member channel policies are not rewritten: a narrower ceiling shrinks every member's
        effective zones at their next ticket renewal, and a wider one does not widen a member.

        Raises:
            RegistryEntityNotFoundError: when the tenant does not exist.
            InvalidSubscriptionError: for a bad ceiling, a missing ceiling on a new subscription, or
                enabling an application that is disabled.
        """
        if self.context.store.get_tenant_record(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        with self.context.store.transaction(tenant_id) as tx:
            current = next((item for item in tx.subscriptions() if item.app_id == app.app_id), None)
            if not actor.is_platform_operator:
                if current is None:
                    raise DelegatedAdminForbiddenError(
                        "only a platform operator can subscribe a tenant to a new application"
                    )
                ceiling = self._ceiling(app, current, zone_ceiling)
                if not ceiling <= current.zone_ceiling:
                    raise DelegatedAdminForbiddenError(
                        "a tenant administrator cannot widen the platform subscription zone ceiling"
                    )
            else:
                ceiling = self._ceiling(app, current, zone_ceiling)
            if enabled and not app.active and (current is None or not current.enabled):
                raise InvalidSubscriptionError("a disabled application cannot be enabled for a tenant")
            tx.save_subscription(app.app_id, enabled=enabled, zone_ceiling=ceiling)
            tx.record_audit(
                _audit(
                    actor,
                    action="subscription.created" if current is None else "subscription.updated",
                    target_type="tenant_app_subscription",
                    target_id=str(app.app_id),
                    app=app.slug,
                    enabled=enabled,
                    zone_ceiling=sorted(ceiling),
                    previous_enabled=None if current is None else current.enabled,
                    previous_zone_ceiling=None if current is None else sorted(current.zone_ceiling),
                )
            )
            return SubscriptionRecord(
                app_id=app.app_id,
                app_slug=app.slug,
                enabled=enabled,
                zone_ceiling=ceiling,
                last_sync_revision=0 if current is None else current.last_sync_revision,
            )

    @staticmethod
    def _ceiling(
        app: RegisteredAppView, current: SubscriptionRecord | None, requested: list[str] | None
    ) -> frozenset[NetworkZone]:
        if requested is not None:
            return validate_subscription_ceiling(requested, app_allowed_zones=app.allowed_zones)
        if current is None:
            raise InvalidSubscriptionError("a new subscription needs a zone ceiling")
        return current.zone_ceiling
