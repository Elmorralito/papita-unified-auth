"""Access registry HTTP surface: application contract sync and operator governance.

- Internal (machine credential, cluster only, ``/internal/v1``): an application publishes its
  access manifest, reports scope instance changes and pulls a grants snapshot to reconcile.
- Admin (``/api/v1/admin``, vpn or lan only): a platform operator with a live, MFA-verified
  broker session grants and revokes roles and manages tenant custom roles.

Routers validate, authorize, map schemas and call a use case; every rule lives in the
application layer.
"""

import re
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Body, Depends, Header, Request, Response
from fastapi import Path as PathParam
from papita.auth.contract import ScopeInstanceEvent
from papita.core.errors import ForbiddenError, ServiceUnavailableError
from papita.web import IdempotencyKey, client_ip, require_zones
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from papita_unified_auth.application.ports import (
    BrokerSessionPort,
    BrokerSessionRecord,
    RegisteredAppView,
)
from papita_unified_auth.application.registry import Actor, GrantOutcome, GrantsSnapshot
from papita_unified_auth.domain.errors import (
    AppMismatchError,
    MfaRequiredForZoneError,
    RegistryEntityNotFoundError,
    SsoSessionInvalidError,
)
from papita_unified_auth.infrastructure.wiring import AdminServices, RegistryServices, SsoServices
from papita_unified_auth.presentation.machine_auth import authenticate_machine
from papita_unified_auth.presentation.sso_router import SESSION_COOKIE

_SLUG_PATTERN = r"^[a-z0-9][a-z0-9-]{0,62}$"
_CODE_PATTERN = r"^[a-z][a-z0-9_.-]{0,63}$"
_NO_STORE = {"Cache-Control": "no-store"}

AppSlug = Annotated[str, PathParam(pattern=_SLUG_PATTERN)]
RoleCode = Annotated[str, PathParam(pattern=_CODE_PATTERN)]

internal_router = APIRouter(prefix="/internal/v1", tags=["registry-internal"])
admin_router = APIRouter(
    prefix="/v1/admin",
    tags=["admin"],
    dependencies=[Depends(require_zones("vpn", "lan"))],
)


def get_registry(request: Request) -> RegistryServices:
    """Services built at start-up."""
    services: RegistryServices | None = getattr(request.app.state, "registry", None)
    if services is None:
        raise ServiceUnavailableError("the access registry is not available")
    return services


RegistryDep = Annotated[RegistryServices, Depends(get_registry)]
ClientIpDep = Annotated[str | None, Depends(client_ip)]


def authenticate_registry_app(
    registry: RegistryDep,
    ip: ClientIpDep,
    authorization: Annotated[str | None, Header()] = None,
) -> RegisteredAppView:
    """Resolve the calling application from its bearer machine credential."""
    return authenticate_machine(
        repository=registry.repository,
        limiter=registry.machine_limiter,
        client_ip=ip,
        authorization=authorization,
    )


AppDep = Annotated[RegisteredAppView, Depends(authenticate_registry_app)]


# --- internal: application contract -----------------------------------------------------------


class PublishedManifestResponse(BaseModel):
    """Result of publishing a manifest."""

    version_number: int
    manifest_sha256: str
    created: bool


@internal_router.post("/manifests", response_model=PublishedManifestResponse)
def publish_manifest(
    app: AppDep,
    registry: RegistryDep,
    _idempotency_key: IdempotencyKey,
    payload: Annotated[dict[str, Any], Body()],
) -> PublishedManifestResponse:
    """Publish the application's access manifest; republishing identical content is a no-op."""
    published = registry.publish.execute(app=app, payload=payload)
    return PublishedManifestResponse(
        version_number=published.version_number,
        manifest_sha256=published.manifest_sha256,
        created=published.created,
    )


class ScopeSyncRequest(BaseModel):
    """A batch of scope instance changes, in any order."""

    model_config = ConfigDict(extra="forbid")

    events: Annotated[list[ScopeInstanceEvent], Field(min_length=1, max_length=100)]


class ScopeSyncItem(BaseModel):
    """Effect of one event."""

    external_scope_id: str
    outcome: str


class ScopeSyncResponse(BaseModel):
    """Per-event outcomes in the order they were applied."""

    results: list[ScopeSyncItem]


@internal_router.post("/scopes/sync", response_model=ScopeSyncResponse)
def sync_scopes(
    app: AppDep,
    registry: RegistryDep,
    _idempotency_key: IdempotencyKey,
    body: ScopeSyncRequest,
) -> ScopeSyncResponse:
    """Apply scope create, rename and archive events; idempotent and last-writer-wins."""
    results = registry.sync_scopes.execute(app=app, events=body.events)
    return ScopeSyncResponse(
        results=[
            ScopeSyncItem(external_scope_id=r.external_scope_id, outcome=r.outcome.value) for r in results
        ]
    )


@internal_router.get("/apps/{app_slug}/tenants/{tenant_id}/grants-snapshot", response_model=GrantsSnapshot)
def pull_grants_snapshot(
    app: AppDep,
    registry: RegistryDep,
    app_slug: AppSlug,
    tenant_id: UUID,
    response: Response,
) -> GrantsSnapshot:
    """The tenant's full effective authorization for the calling application, for reconciliation."""
    if app_slug != app.slug:
        raise AppMismatchError("an application may only read its own snapshot")
    response.headers.update(_NO_STORE)
    return registry.snapshot.execute(app=app, tenant_id=tenant_id)


# --- admin: governance ------------------------------------------------------------------------


_BEARER_SESSION = re.compile(r"^Bearer ([A-Za-z0-9_-]{16,512})$")


def _session_id(request: Request) -> str | None:
    """The broker session id from the cookie, or from a bearer header the console's BFF forwards.

    The BFF reads the httpOnly cookie server-side and forwards its value as ``Authorization:
    Bearer``; the id is opaque and is checked against the server-side store either way, so a
    token that is not a live session id (a machine credential, say) simply finds no session.
    """
    cookie = request.cookies.get(SESSION_COOKIE)
    if cookie:
        return cookie
    match = _BEARER_SESSION.fullmatch(request.headers.get("authorization", ""))
    return None if match is None else match.group(1)


def _active_console_session(request: Request) -> BrokerSessionRecord | None:
    """Resolve the active broker/admin session from ``app.state.sso`` or ``app.state.admin``."""
    session_id = _session_id(request)
    if not session_id:
        return None
    sso: SsoServices | None = getattr(request.app.state, "sso", None)
    if sso is not None:
        return sso.sessions.get_active(session_id)
    admin: AdminServices | None = getattr(request.app.state, "admin", None)
    sessions: BrokerSessionPort | None = getattr(admin, "sessions", None) if admin is not None else None
    if sessions is not None:
        return sessions.get_active(session_id)
    raise ServiceUnavailableError("console session store is not available")


def authenticate_admin(
    request: Request,
    registry: RegistryDep,
) -> Actor:
    """A live, MFA-verified console session of an active platform operator or delegated tenant admin."""
    record = _active_console_session(request)
    if record is None:
        raise SsoSessionInvalidError("no active session")
    if not record.mfa_verified:
        raise MfaRequiredForZoneError("administration requires a multi-factor session")
    if registry.admins.is_platform_operator(record.principal_id):
        return Actor(principal_id=record.principal_id, actor_type="platform_operator")
    administered = registry.admins.administered_tenant_ids(record.principal_id)
    if administered:
        return Actor(
            principal_id=record.principal_id,
            actor_type="tenant_admin",
            administered_tenant_ids=administered,
        )
    raise ForbiddenError("platform operator or tenant admin role required", code="ADMIN_FORBIDDEN")


def authenticate_platform_operator(actor: Annotated[Actor, Depends(authenticate_admin)]) -> Actor:
    """Restrict platform-wide routes strictly to active ``platform_operator`` sessions."""
    if not actor.is_platform_operator:
        raise ForbiddenError("platform operator role required", code="ADMIN_FORBIDDEN")
    return actor


def authenticate_tenant_admin(
    tenant_id: UUID,
    actor: Annotated[Actor, Depends(authenticate_admin)],
) -> Actor:
    """Restrict ``/tenants/{tenant_id}/...`` routes to an operator or that tenant's ``tenant_admin``."""
    if not actor.can_administer_tenant(tenant_id):
        raise ForbiddenError("not authorized to administer this tenant", code="ADMIN_FORBIDDEN")
    return actor


ActorDep = Annotated[Actor, Depends(authenticate_admin)]
PlatformOperatorDep = Annotated[Actor, Depends(authenticate_platform_operator)]
TenantAdminDep = Annotated[Actor, Depends(authenticate_tenant_admin)]


def target_app(registry: RegistryServices, app_slug: str) -> RegisteredAppView:
    app = registry.repository.get_app_by_slug(app_slug)
    if app is None or not app.active:
        raise RegistryEntityNotFoundError("the application does not exist")
    return app


class GrantRequest(BaseModel):
    """Give a membership a role, tenant-wide or at one scope instance."""

    model_config = ConfigDict(extra="forbid")

    membership_id: UUID
    role_code: Annotated[str, Field(pattern=_CODE_PATTERN)]
    scope_instance_id: UUID | None = None
    expires_at: AwareDatetime | None = None


class GrantResponse(BaseModel):
    """Outcome of a grant or revoke."""

    grant_id: UUID
    sync_revision: int
    changed: bool


def _grant_response(outcome: GrantOutcome) -> GrantResponse:
    return GrantResponse(
        grant_id=outcome.grant_id, sync_revision=outcome.sync_revision, changed=outcome.changed
    )


@admin_router.post(
    "/tenants/{tenant_id}/apps/{app_slug}/grants",
    response_model=GrantResponse,
    status_code=201,
)
def grant_role(
    tenant_id: UUID,
    app_slug: AppSlug,
    body: GrantRequest,
    actor: TenantAdminDep,
    registry: RegistryDep,
    _idempotency_key: IdempotencyKey,
) -> GrantResponse:
    """Grant a role; granting the same role at the same scope again changes nothing."""
    outcome = registry.grant.execute(
        app=target_app(registry, app_slug),
        tenant_id=tenant_id,
        membership_id=body.membership_id,
        role_code=body.role_code,
        scope_instance_id=body.scope_instance_id,
        expires_at=body.expires_at,
        actor=actor,
    )
    return _grant_response(outcome)


@admin_router.delete(
    "/tenants/{tenant_id}/apps/{app_slug}/grants/{grant_id}",
    response_model=GrantResponse,
)
def revoke_grant(
    tenant_id: UUID,
    app_slug: AppSlug,
    grant_id: UUID,
    actor: TenantAdminDep,
    registry: RegistryDep,
    _idempotency_key: IdempotencyKey,
) -> GrantResponse:
    """Revoke a grant; revoking an already revoked grant changes nothing."""
    outcome = registry.revoke.execute(
        app=target_app(registry, app_slug), tenant_id=tenant_id, grant_id=grant_id, actor=actor
    )
    return _grant_response(outcome)


class CustomRoleRequest(BaseModel):
    """Definition of a tenant custom role, validated against the application's manifest."""

    model_config = ConfigDict(extra="forbid")

    display_name: Annotated[str, Field(min_length=1, max_length=120)]
    permissions: Annotated[list[str], Field(max_length=500)]
    assignable_scope_types: Annotated[list[str], Field(max_length=32)] = []
    tenant_wide: bool = False


class CustomRoleResponse(BaseModel):
    """Stored custom role."""

    role_code: str
    display_name: str
    version: int
    permissions: list[str]
    assignable_scope_types: list[str]
    tenant_wide: bool
    active: bool


@admin_router.put(
    "/tenants/{tenant_id}/apps/{app_slug}/custom-roles/{role_code}",
    response_model=CustomRoleResponse,
)
def define_custom_role(  # noqa: PLR0913, PLR0917 - path ids, body, actor and dependencies of one operation
    tenant_id: UUID,
    app_slug: AppSlug,
    role_code: RoleCode,
    body: CustomRoleRequest,
    actor: TenantAdminDep,
    registry: RegistryDep,
    _idempotency_key: IdempotencyKey,
) -> CustomRoleResponse:
    """Create or change a custom role; an unchanged definition keeps its version."""
    role = registry.define_role.execute(
        app=target_app(registry, app_slug),
        tenant_id=tenant_id,
        role_code=role_code,
        display_name=body.display_name,
        permissions=body.permissions,
        assignable_scope_types=body.assignable_scope_types,
        tenant_wide=body.tenant_wide,
        actor=actor,
    )
    return CustomRoleResponse(
        role_code=role.role_code,
        display_name=role.display_name,
        version=role.version,
        permissions=list(role.permissions),
        assignable_scope_types=list(role.assignable_scope_types),
        tenant_wide=role.tenant_wide,
        active=role.active,
    )


@admin_router.delete("/tenants/{tenant_id}/apps/{app_slug}/custom-roles/{role_code}", status_code=204)
def deactivate_custom_role(
    tenant_id: UUID,
    app_slug: AppSlug,
    role_code: RoleCode,
    actor: TenantAdminDep,
    registry: RegistryDep,
    _idempotency_key: IdempotencyKey,
) -> Response:
    """Retire a custom role; its grants stop being effective at once."""
    registry.deactivate_role.execute(
        app=target_app(registry, app_slug), tenant_id=tenant_id, role_code=role_code, actor=actor
    )
    return Response(status_code=204, headers=_NO_STORE)


@admin_router.get("/tenants/{tenant_id}/apps/{app_slug}/grants-snapshot", response_model=GrantsSnapshot)
def admin_grants_snapshot(
    tenant_id: UUID,
    app_slug: AppSlug,
    _actor: TenantAdminDep,
    registry: RegistryDep,
    response: Response,
) -> GrantsSnapshot:
    """What the application should currently believe about the tenant's grants."""
    response.headers.update(_NO_STORE)
    return registry.snapshot.execute(app=target_app(registry, app_slug), tenant_id=tenant_id)
