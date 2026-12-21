"""Access administration HTTP surface (``/api/v1/admin``, vpn or lan only, operator + MFA session).

Channel policies, the audit explorer, invitations and the member and person lifecycle. Same
authorization as the grant routes; routers only validate, authorize and map. Every unsafe route
requires an idempotency key.
"""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Query, Request, Response
from fastapi import Path as PathParam
from papita.core.errors import ServiceUnavailableError
from papita.core.pagination import PageRequest
from papita.web import IdempotencyKey, require_zones
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from papita_unified_auth.application.admin_ports import AuditFilter, AuditRecord, ChannelPolicyView
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.domain.entities import MembershipKind
from papita_unified_auth.infrastructure.wiring import AdminServices
from papita_unified_auth.presentation.registry_router import (
    ActorDep,
    AppSlug,
    RegistryDep,
    target_app,
)

_NO_STORE = {"Cache-Control": "no-store"}
_ACTION_PATTERN = r"^[a-z0-9][a-z0-9_.:-]{0,127}$"
_TYPE_PATTERN = r"^[a-z0-9][a-z0-9_.:-]{0,63}$"
_CORRELATION_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$"

Zone = Literal["public", "vpn", "lan"]

governance_router = APIRouter(
    prefix="/v1/admin",
    tags=["admin"],
    dependencies=[Depends(require_zones("vpn", "lan"))],
)


def get_admin(request: Request) -> AdminServices:
    """Services built at start-up."""
    services: AdminServices | None = getattr(request.app.state, "admin", None)
    if services is None:
        raise ServiceUnavailableError("access administration is not available")
    return services


AdminDep = Annotated[AdminServices, Depends(get_admin)]
MembershipId = Annotated[UUID, PathParam()]


# --- channel policies -------------------------------------------------------------------------


class ChannelPolicyRequest(BaseModel):
    """Where, how long and with which MFA one member may reach one application."""

    model_config = ConfigDict(extra="forbid")

    allowed_zones: Annotated[list[Zone], Field(min_length=1, max_length=3)]
    require_mfa: bool = False
    max_ticket_ttl_seconds: Annotated[int, Field(ge=60, le=900)] = 900


class ChannelPolicyResponse(BaseModel):
    """Stored channel policy."""

    membership_id: UUID
    allowed_zones: list[str]
    require_mfa: bool
    max_ticket_ttl_seconds: int


class ChannelPolicyList(BaseModel):
    """Every member policy of a tenant for one application."""

    items: list[ChannelPolicyResponse]


def _policy_response(policy: ChannelPolicyView) -> ChannelPolicyResponse:
    return ChannelPolicyResponse(
        membership_id=policy.membership_id,
        allowed_zones=sorted(policy.allowed_zones),
        require_mfa=policy.require_mfa,
        max_ticket_ttl_seconds=policy.max_ticket_ttl_seconds,
    )


@governance_router.put(
    "/tenants/{tenant_id}/apps/{app_slug}/members/{membership_id}/channel-policy",
    response_model=ChannelPolicyResponse,
)
def set_channel_policy(  # noqa: PLR0913, PLR0917 - path ids, body, actor and dependencies of one operation
    tenant_id: UUID,
    app_slug: AppSlug,
    membership_id: MembershipId,
    body: ChannelPolicyRequest,
    actor: ActorDep,
    registry: RegistryDep,
    admin: AdminDep,
    _idempotency_key: IdempotencyKey,
) -> ChannelPolicyResponse:
    """Set the member's zones, MFA need and ticket lifetime within the app and subscription ceilings."""
    policy = admin.set_channel_policy.execute(
        app=target_app(registry, app_slug),
        tenant_id=tenant_id,
        membership_id=membership_id,
        allowed_zones=list(body.allowed_zones),
        require_mfa=body.require_mfa,
        max_ticket_ttl_seconds=body.max_ticket_ttl_seconds,
        actor=actor,
    )
    return _policy_response(policy)


@governance_router.get(
    "/tenants/{tenant_id}/apps/{app_slug}/members/{membership_id}/channel-policy",
    response_model=ChannelPolicyResponse,
)
def get_channel_policy(  # noqa: PLR0913, PLR0917 - path ids and dependencies of one operation
    tenant_id: UUID,
    app_slug: AppSlug,
    membership_id: MembershipId,
    _actor: ActorDep,
    registry: RegistryDep,
    admin: AdminDep,
    response: Response,
) -> ChannelPolicyResponse:
    """The member's channel policy; a member without one has no access to the application."""
    response.headers.update(_NO_STORE)
    return _policy_response(
        admin.read_channel_policies.one(
            app=target_app(registry, app_slug), tenant_id=tenant_id, membership_id=membership_id
        )
    )


@governance_router.get(
    "/tenants/{tenant_id}/apps/{app_slug}/channel-policies", response_model=ChannelPolicyList
)
def list_channel_policies(
    tenant_id: UUID,
    app_slug: AppSlug,
    _actor: ActorDep,
    registry: RegistryDep,
    admin: AdminDep,
    response: Response,
) -> ChannelPolicyList:
    """Every member policy of the tenant for the application."""
    response.headers.update(_NO_STORE)
    policies = admin.read_channel_policies.all(app=target_app(registry, app_slug), tenant_id=tenant_id)
    return ChannelPolicyList(items=[_policy_response(policy) for policy in policies])


# --- directory and access state -----------------------------------------------------------------


class MemberResponse(BaseModel):
    """One member of a tenant: the person and their membership."""

    membership_id: UUID
    principal_id: UUID
    email: str
    display_name: str
    principal_status: str
    kind: str
    status: str
    expires_at: AwareDatetime | None


class MemberList(BaseModel):
    """Every member of a tenant."""

    items: list[MemberResponse]


class GrantItemResponse(BaseModel):
    """A stored, non-revoked grant of a role to a membership."""

    grant_id: UUID
    membership_id: UUID
    role_source: str
    role_code: str
    scope_instance_id: UUID | None
    expires_at: AwareDatetime | None


class GrantItemList(BaseModel):
    """The non-revoked grants of a tenant for one application."""

    items: list[GrantItemResponse]


class ScopeNodeResponse(BaseModel):
    """One synced scope node of an application."""

    scope_instance_id: UUID
    scope_type: str
    external_scope_id: str
    parent_scope_instance_id: UUID | None
    display_name: str
    active: bool


class ScopeNodeList(BaseModel):
    """The scope tree of a tenant for one application, flat, parents by id."""

    items: list[ScopeNodeResponse]


@governance_router.get("/tenants/{tenant_id}/members", response_model=MemberList)
def list_members(tenant_id: UUID, _actor: ActorDep, admin: AdminDep, response: Response) -> MemberList:
    """The tenant's member directory, ordered by email."""
    response.headers.update(_NO_STORE)
    return MemberList(
        items=[
            MemberResponse(
                membership_id=member.membership_id,
                principal_id=member.principal_id,
                email=member.email,
                display_name=member.display_name,
                principal_status=member.principal_status,
                kind=member.kind.value,
                status=member.status,
                expires_at=member.expires_at,
            )
            for member in admin.read_members.execute(tenant_id)
        ]
    )


@governance_router.get("/tenants/{tenant_id}/apps/{app_slug}/grants", response_model=GrantItemList)
def list_grants(
    tenant_id: UUID,
    app_slug: AppSlug,
    _actor: ActorDep,
    registry: RegistryDep,
    admin: AdminDep,
    response: Response,
) -> GrantItemList:
    """The tenant's non-revoked grants for the application, expired ones included."""
    response.headers.update(_NO_STORE)
    grants = admin.read_access.grants(app=target_app(registry, app_slug), tenant_id=tenant_id)
    return GrantItemList(
        items=[
            GrantItemResponse(
                grant_id=grant.grant_id,
                membership_id=grant.membership_id,
                role_source=grant.role_source.value,
                role_code=grant.role_code,
                scope_instance_id=grant.scope_instance_id,
                expires_at=grant.expires_at,
            )
            for grant in grants
        ]
    )


@governance_router.get("/tenants/{tenant_id}/apps/{app_slug}/scopes", response_model=ScopeNodeList)
def list_scopes(
    tenant_id: UUID,
    app_slug: AppSlug,
    _actor: ActorDep,
    registry: RegistryDep,
    admin: AdminDep,
    response: Response,
) -> ScopeNodeList:
    """The scope nodes the application synced for the tenant, for the cascading pickers."""
    response.headers.update(_NO_STORE)
    scopes = admin.read_access.scopes(app=target_app(registry, app_slug), tenant_id=tenant_id)
    return ScopeNodeList(
        items=[
            ScopeNodeResponse(
                scope_instance_id=scope.id,
                scope_type=scope.scope_type,
                external_scope_id=scope.external_scope_id,
                parent_scope_instance_id=scope.parent_id,
                display_name=scope.display_name,
                active=scope.active,
            )
            for scope in scopes
        ]
    )


# --- audit explorer ---------------------------------------------------------------------------


class AuditEventResponse(BaseModel):
    """One audit event."""

    event_id: UUID
    occurred_at: AwareDatetime
    actor_principal_id: UUID | None
    actor_type: str
    action: str
    target_type: str
    target_id: str
    network_zone: str | None
    correlation_id: str | None
    metadata: dict[str, object]


class AuditPage(BaseModel):
    """A page of audit events, newest first, and the cursor of the next page."""

    items: list[AuditEventResponse]
    next_cursor: str | None


def _audit_response(record: AuditRecord) -> AuditEventResponse:
    return AuditEventResponse(
        event_id=record.event_id,
        occurred_at=record.occurred_at,
        actor_principal_id=record.actor_principal_id,
        actor_type=record.actor_type,
        action=record.action,
        target_type=record.target_type,
        target_id=record.target_id,
        network_zone=record.network_zone,
        correlation_id=record.correlation_id,
        metadata=dict(record.metadata),
    )


def _audit_page(  # noqa: PLR0913 - the filters are the operation's query surface
    admin: AdminServices,
    tenant_id: UUID,
    *,
    action: str | None,
    actor_principal_id: UUID | None,
    target_type: str | None,
    target_id: str | None,
    zone: Zone | None,
    correlation_id: str | None,
    since: AwareDatetime | None,
    until: AwareDatetime | None,
    limit: int,
    cursor: str | None,
) -> AuditPage:
    page = admin.audit.execute(
        tenant_id=tenant_id,
        audit_filter=AuditFilter(
            action=action,
            actor_principal_id=actor_principal_id,
            target_type=target_type,
            target_id=target_id,
            network_zone=zone,
            correlation_id=correlation_id,
            since=since,
            until=until,
        ),
        page=PageRequest(limit=limit, cursor=cursor),
    )
    return AuditPage(items=[_audit_response(record) for record in page.items], next_cursor=page.next_cursor)


@governance_router.get("/tenants/{tenant_id}/audit-events", response_model=AuditPage)
def list_audit_events(  # noqa: PLR0913, PLR0917 - filters are the operation's query surface
    tenant_id: UUID,
    _actor: ActorDep,
    admin: AdminDep,
    response: Response,
    action: Annotated[str | None, Query(pattern=_ACTION_PATTERN)] = None,
    actor_principal_id: UUID | None = None,
    target_type: Annotated[str | None, Query(pattern=_TYPE_PATTERN)] = None,
    target_id: Annotated[str | None, Query(max_length=255)] = None,
    zone: Zone | None = None,
    correlation_id: Annotated[str | None, Query(max_length=128, pattern=_CORRELATION_PATTERN)] = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=2048)] = None,
) -> AuditPage:
    """Audit events of the tenant, newest first; follow ``next_cursor`` until it is ``null``."""
    response.headers.update(_NO_STORE)
    return _audit_page(
        admin,
        tenant_id,
        action=action,
        actor_principal_id=actor_principal_id,
        target_type=target_type,
        target_id=target_id,
        zone=zone,
        correlation_id=correlation_id,
        since=since,
        until=until,
        limit=limit,
        cursor=cursor,
    )


@governance_router.get("/platform/audit-events", response_model=AuditPage)
def list_platform_audit_events(  # noqa: PLR0913, PLR0917 - filters are the operation's query surface
    _actor: ActorDep,
    admin: AdminDep,
    response: Response,
    action: Annotated[str | None, Query(pattern=_ACTION_PATTERN)] = None,
    actor_principal_id: UUID | None = None,
    target_type: Annotated[str | None, Query(pattern=_TYPE_PATTERN)] = None,
    target_id: Annotated[str | None, Query(max_length=255)] = None,
    zone: Zone | None = None,
    correlation_id: Annotated[str | None, Query(max_length=128, pattern=_CORRELATION_PATTERN)] = None,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=2048)] = None,
) -> AuditPage:
    """Platform-level audit events (application registration, credential rotation), newest first."""
    response.headers.update(_NO_STORE)
    return _audit_page(
        admin,
        SYSTEM_AUDIT_TENANT_ID,
        action=action,
        actor_principal_id=actor_principal_id,
        target_type=target_type,
        target_id=target_id,
        zone=zone,
        correlation_id=correlation_id,
        since=since,
        until=until,
        limit=limit,
        cursor=cursor,
    )


# --- invitations and lifecycle ----------------------------------------------------------------


class InvitationRequest(BaseModel):
    """Invite one person into the tenant."""

    model_config = ConfigDict(extra="forbid")

    email: Annotated[str, Field(min_length=3, max_length=320)]
    display_name: Annotated[str, Field(min_length=1, max_length=255)]
    kind: MembershipKind = MembershipKind.INTERNAL
    expires_at: AwareDatetime | None = None


class InvitationResponse(BaseModel):
    """What the invitation did."""

    principal_id: UUID
    membership_id: UUID
    membership_status: str
    created_principal: bool
    created_membership: bool


@governance_router.post("/tenants/{tenant_id}/invitations", response_model=InvitationResponse)
def invite_member(
    tenant_id: UUID,
    body: InvitationRequest,
    actor: ActorDep,
    admin: AdminDep,
    response: Response,
    _idempotency_key: IdempotencyKey,
) -> InvitationResponse:
    """Invite a person; an existing person or membership is returned unchanged (200)."""
    outcome = admin.invite.execute(
        tenant_id=tenant_id,
        email=body.email,
        display_name=body.display_name,
        kind=body.kind,
        expires_at=body.expires_at,
        actor=actor,
    )
    response.status_code = 201 if outcome.created_membership else 200
    return InvitationResponse(
        principal_id=outcome.principal_id,
        membership_id=outcome.membership_id,
        membership_status=outcome.membership_status,
        created_principal=outcome.created_principal,
        created_membership=outcome.created_membership,
    )


class MembershipStatusRequest(BaseModel):
    """Target status of a membership."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "suspended", "revoked"]


class MembershipStatusResponse(BaseModel):
    """Outcome of a membership status change."""

    membership_id: UUID
    status: str
    changed: bool
    apps_notified: int


@governance_router.put(
    "/tenants/{tenant_id}/memberships/{membership_id}/status", response_model=MembershipStatusResponse
)
def set_membership_status(
    tenant_id: UUID,
    membership_id: MembershipId,
    body: MembershipStatusRequest,
    actor: ActorDep,
    admin: AdminDep,
    _idempotency_key: IdempotencyKey,
) -> MembershipStatusResponse:
    """Suspend, reinstate or revoke a member; leaving ``active`` ends their sessions and syncs apps."""
    outcome = admin.membership_status.execute(
        tenant_id=tenant_id, membership_id=membership_id, status=body.status, actor=actor
    )
    return MembershipStatusResponse(
        membership_id=outcome.membership_id,
        status=outcome.status,
        changed=outcome.changed,
        apps_notified=outcome.apps_notified,
    )


class PrincipalStatusRequest(BaseModel):
    """Target status of a person across the whole platform."""

    model_config = ConfigDict(extra="forbid")

    status: Literal["active", "disabled"]


class PrincipalStatusResponse(BaseModel):
    """Outcome of a person-wide status change."""

    principal_id: UUID
    status: str
    changed: bool
    tenants_notified: int


@governance_router.put("/principals/{principal_id}/status", response_model=PrincipalStatusResponse)
def set_principal_status(
    principal_id: UUID,
    body: PrincipalStatusRequest,
    actor: ActorDep,
    admin: AdminDep,
    _idempotency_key: IdempotencyKey,
) -> PrincipalStatusResponse:
    """Disable or re-enable a person everywhere; repeat the call until it succeeds if it fails midway."""
    outcome = admin.principal_status.execute(principal_id=principal_id, status=body.status, actor=actor)
    return PrincipalStatusResponse(
        principal_id=outcome.principal_id,
        status=outcome.status,
        changed=outcome.changed,
        tenants_notified=outcome.tenants_notified,
    )


class SignOutResponse(BaseModel):
    """Outcome of a forced sign-out."""

    sessions_revoked: int


@governance_router.post("/principals/{principal_id}/sign-out", response_model=SignOutResponse)
def sign_out_principal(
    principal_id: UUID,
    actor: ActorDep,
    admin: AdminDep,
    _idempotency_key: IdempotencyKey,
) -> SignOutResponse:
    """End every session of the person at the broker and upstream, without disabling them."""
    return SignOutResponse(sessions_revoked=admin.sign_out.execute(principal_id=principal_id, actor=actor))
