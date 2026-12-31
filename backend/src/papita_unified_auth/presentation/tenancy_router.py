"""Tenancy administration HTTP surface (``/api/v1/admin``, vpn or lan only, operator + MFA session).

Tenants and the applications each tenant is subscribed to, with the zone ceiling the subscription
grants. Routers only validate, authorize and map; every unsafe route requires an idempotency key.
"""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Response
from papita.web import IdempotencyKey, require_zones
from pydantic import BaseModel, ConfigDict, Field

from papita_unified_auth.application.admin_ports import SubscriptionRecord, TenantRecord
from papita_unified_auth.presentation.admin_router import AdminDep
from papita_unified_auth.presentation.registry_router import (
    ActorDep,
    AppSlug,
    PlatformOperatorDep,
    RegistryDep,
    TenantAdminDep,
    target_app,
)

_NO_STORE = {"Cache-Control": "no-store"}

Zone = Literal["public", "vpn", "lan"]

tenancy_router = APIRouter(
    prefix="/v1/admin",
    tags=["admin"],
    dependencies=[Depends(require_zones("vpn", "lan"))],
)


# --- tenants ----------------------------------------------------------------------------------


class TenantCreateRequest(BaseModel):
    """A new tenant organisation."""

    model_config = ConfigDict(extra="forbid")

    slug: Annotated[str, Field(min_length=1, max_length=63)]
    display_name: Annotated[str, Field(min_length=1, max_length=255)]


class TenantUpdateRequest(BaseModel):
    """Rename a tenant, suspend it or resume it; at least one field is required."""

    model_config = ConfigDict(extra="forbid")

    display_name: Annotated[str, Field(min_length=1, max_length=255)] | None = None
    status: Literal["active", "suspended"] | None = None


class TenantResponse(BaseModel):
    """A tenant."""

    tenant_id: UUID
    slug: str
    display_name: str
    status: str


class TenantList(BaseModel):
    """Every tenant, ordered by slug."""

    items: list[TenantResponse]


def _tenant_response(record: TenantRecord) -> TenantResponse:
    return TenantResponse(
        tenant_id=record.tenant_id,
        slug=record.slug,
        display_name=record.display_name,
        status=record.status,
    )


@tenancy_router.get("/tenants", response_model=TenantList)
def list_tenants(actor: ActorDep, admin: AdminDep, response: Response) -> TenantList:
    """Every tenant (narrowed to administered tenants for a delegated ``tenant_admin``)."""
    response.headers.update(_NO_STORE)
    return TenantList(items=[_tenant_response(record) for record in admin.read_tenants.all(actor=actor)])


@tenancy_router.post("/tenants", response_model=TenantResponse, status_code=201)
def create_tenant(
    body: TenantCreateRequest,
    actor: PlatformOperatorDep,
    admin: AdminDep,
    _idempotency_key: IdempotencyKey,
) -> TenantResponse:
    """Create an active tenant with no applications and no members."""
    record = admin.create_tenant.execute(slug=body.slug, display_name=body.display_name, actor=actor)
    return _tenant_response(record)


@tenancy_router.get("/tenants/{tenant_id}", response_model=TenantResponse)
def get_tenant(
    tenant_id: UUID, _actor: TenantAdminDep, admin: AdminDep, response: Response
) -> TenantResponse:
    """One tenant."""
    response.headers.update(_NO_STORE)
    return _tenant_response(admin.read_tenants.one(tenant_id))


@tenancy_router.patch("/tenants/{tenant_id}", response_model=TenantResponse)
def update_tenant(
    tenant_id: UUID,
    body: TenantUpdateRequest,
    actor: PlatformOperatorDep,
    admin: AdminDep,
    _idempotency_key: IdempotencyKey,
) -> TenantResponse:
    """Rename, suspend or resume a tenant; a suspended tenant loses access within one ticket lifetime."""
    record = admin.update_tenant.execute(
        tenant_id=tenant_id, display_name=body.display_name, status=body.status, actor=actor
    )
    return _tenant_response(record)


# --- subscriptions ----------------------------------------------------------------------------


class SubscriptionRequest(BaseModel):
    """Enable, narrow or disable a tenant's access to one application.

    ``zone_ceiling`` is required for a new subscription and optional afterwards, so disabling or
    re-enabling keeps the ceiling that was set.
    """

    model_config = ConfigDict(extra="forbid")

    enabled: bool
    zone_ceiling: Annotated[list[Zone], Field(min_length=1, max_length=3)] | None = None


class SubscriptionResponse(BaseModel):
    """A tenant's subscription to one application."""

    app_slug: str
    enabled: bool
    zone_ceiling: list[str]
    last_sync_revision: int


class SubscriptionList(BaseModel):
    """Every subscription of a tenant, disabled ones included."""

    items: list[SubscriptionResponse]


def _subscription_response(record: SubscriptionRecord) -> SubscriptionResponse:
    return SubscriptionResponse(
        app_slug=record.app_slug,
        enabled=record.enabled,
        zone_ceiling=sorted(record.zone_ceiling),
        last_sync_revision=record.last_sync_revision,
    )


@tenancy_router.get("/tenants/{tenant_id}/subscriptions", response_model=SubscriptionList)
def list_subscriptions(
    tenant_id: UUID, _actor: TenantAdminDep, admin: AdminDep, response: Response
) -> SubscriptionList:
    """Every application the tenant is, or was, subscribed to."""
    response.headers.update(_NO_STORE)
    return SubscriptionList(
        items=[_subscription_response(record) for record in admin.read_subscriptions.all(tenant_id)]
    )


@tenancy_router.put("/tenants/{tenant_id}/apps/{app_slug}/subscription", response_model=SubscriptionResponse)
def set_subscription(  # noqa: PLR0913, PLR0917 - path ids, body, actor and dependencies of one operation
    tenant_id: UUID,
    app_slug: AppSlug,
    body: SubscriptionRequest,
    actor: TenantAdminDep,
    registry: RegistryDep,
    admin: AdminDep,
    _idempotency_key: IdempotencyKey,
) -> SubscriptionResponse:
    """Enable, narrow or disable the tenant's access; members' effective zones follow at renewal."""
    record = admin.set_subscription.execute(
        app=target_app(registry, app_slug),
        tenant_id=tenant_id,
        enabled=body.enabled,
        zone_ceiling=None if body.zone_ceiling is None else list(body.zone_ceiling),
        actor=actor,
    )
    return _subscription_response(record)
