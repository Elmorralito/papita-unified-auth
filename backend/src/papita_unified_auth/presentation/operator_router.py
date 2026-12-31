"""Operator console session HTTP surface (``/api/v1/admin/session``, vpn or lan only).

``/login`` starts the sign-in of a platform operator or delegated tenant admin, ``/break-glass``
redeems a CLI-issued LAN-only recovery ticket during WAN/Cognito outages, and ``/me`` reports
the signed-in console actor and their delegated scope.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import RedirectResponse
from papita.redis import raise_if_limited
from papita.web import AccessZone, IdempotencyKey, require_zones
from pydantic import BaseModel, ConfigDict, Field

from papita_unified_auth.presentation.admin_router import AdminDep
from papita_unified_auth.presentation.registry_router import ActorDep
from papita_unified_auth.presentation.sso_router import SESSION_COOKIE, ClientIpDep, SsoDep

_NO_STORE = {"Cache-Control": "no-store"}
_OPAQUE_TICKET_PATTERN = r"^[A-Za-z0-9_-]{16,512}$"

operator_router = APIRouter(
    prefix="/v1/admin/session",
    tags=["admin"],
    dependencies=[Depends(require_zones("vpn", "lan"))],
)


class OperatorResponse(BaseModel):
    """The signed-in console actor (platform operator or delegated tenant admin)."""

    principal_id: str
    email: str
    display_name: str
    status: str
    actor_type: str
    platform_operator: bool
    administered_tenant_ids: list[str]


class BreakGlassLoginRequest(BaseModel):
    """Redeem a single-use CLI-issued break-glass recovery ticket on the management LAN."""

    model_config = ConfigDict(extra="forbid")

    ticket: Annotated[str, Field(min_length=16, max_length=512, pattern=_OPAQUE_TICKET_PATTERN)]


@operator_router.get("/login", status_code=302, response_class=RedirectResponse)
def login(
    zone: AccessZone,
    sso: SsoDep,
    ip: ClientIpDep,
    return_to: Annotated[str, Query(max_length=256)] = "/",
) -> RedirectResponse:
    """Start the console sign-in with its own dedicated rate-limiter keyspace."""
    raise_if_limited(sso.operator_login_limiter.hit(ip or "unknown"))
    upstream_url = sso.start_operator.execute(return_path=return_to, zone=zone)
    return RedirectResponse(upstream_url, status_code=302, headers=_NO_STORE)


@operator_router.post(
    "/break-glass",
    response_model=OperatorResponse,
    dependencies=[Depends(require_zones("lan"))],
)
def break_glass_login(
    body: BreakGlassLoginRequest,
    zone: AccessZone,
    admin: AdminDep,
    ip: ClientIpDep,
    response: Response,
    _idempotency_key: IdempotencyKey,
) -> OperatorResponse:
    """Redeem a single-use LAN break-glass ticket when WAN or AWS Cognito is unreachable."""
    raise_if_limited(admin.break_glass_limiter.hit(ip or "unknown"))
    session_id = admin.redeem_break_glass.execute(ticket=body.ticket, zone=zone)
    record = admin.sessions.get_active(session_id)
    if record is None:  # pragma: no cover - freshly created session
        raise ValueError("break-glass session disappeared after creation")
    principal = admin.read_operator.execute(record.principal_id)
    response.headers.update(_NO_STORE)
    response.set_cookie(
        SESSION_COOKIE,
        session_id,
        max_age=admin.admin_session_cookie_max_age,
        secure=True,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return OperatorResponse(
        principal_id=str(principal.principal_id),
        email=principal.email,
        display_name=principal.display_name,
        status=principal.status,
        actor_type="platform_operator",
        platform_operator=True,
        administered_tenant_ids=[],
    )


@operator_router.get("/me", response_model=OperatorResponse)
def me(actor: ActorDep, admin: AdminDep, response: Response) -> OperatorResponse:
    """The console actor behind the live, MFA-verified session."""
    response.headers.update(_NO_STORE)
    if actor.principal_id is None:  # pragma: no cover - a console session always has a principal
        raise ValueError("operator session without a principal")
    record = admin.read_operator.execute(actor.principal_id)
    return OperatorResponse(
        principal_id=str(record.principal_id),
        email=record.email,
        display_name=record.display_name,
        status=record.status,
        actor_type=actor.actor_type,
        platform_operator=actor.is_platform_operator,
        administered_tenant_ids=sorted(str(tid) for tid in actor.administered_tenant_ids),
    )
