"""Operator console session HTTP surface (``/api/v1/admin/session``, vpn or lan only).

``/login`` starts the sign-in of a platform operator (no application, no tenant) and ``/me``
tells the console who is signed in. The upstream callback is the shared broker callback; it opens
the same broker session the admin routes already require, so signing out is the shared
``POST /api/v1/sso/logout``.
"""

from typing import Annotated

from fastapi import APIRouter, Depends, Query, Response
from fastapi.responses import RedirectResponse
from papita.redis import raise_if_limited
from papita.web import AccessZone, require_zones
from pydantic import BaseModel

from papita_unified_auth.presentation.admin_router import AdminDep
from papita_unified_auth.presentation.registry_router import ActorDep
from papita_unified_auth.presentation.sso_router import ClientIpDep, SsoDep

_NO_STORE = {"Cache-Control": "no-store"}

operator_router = APIRouter(
    prefix="/v1/admin/session",
    tags=["admin"],
    dependencies=[Depends(require_zones("vpn", "lan"))],
)


class OperatorResponse(BaseModel):
    """The signed-in platform operator."""

    principal_id: str
    email: str
    display_name: str
    status: str


@operator_router.get("/login", status_code=302, response_class=RedirectResponse)
def login(
    zone: AccessZone,
    sso: SsoDep,
    ip: ClientIpDep,
    return_to: Annotated[str, Query(max_length=256)] = "/",
) -> RedirectResponse:
    """Start the operator sign-in; redirects to the upstream hosted sign-in."""
    raise_if_limited(sso.authorize_limiter.hit(ip or "unknown"))
    upstream_url = sso.start_operator.execute(return_path=return_to, zone=zone)
    return RedirectResponse(upstream_url, status_code=302, headers=_NO_STORE)


@operator_router.get("/me", response_model=OperatorResponse)
def me(actor: ActorDep, admin: AdminDep, response: Response) -> OperatorResponse:
    """The operator behind the live, MFA-verified session."""
    response.headers.update(_NO_STORE)
    if actor.principal_id is None:  # pragma: no cover - an operator session always has a principal
        raise ValueError("operator session without a principal")
    record = admin.read_operator.execute(actor.principal_id)
    return OperatorResponse(
        principal_id=str(record.principal_id),
        email=record.email,
        display_name=record.display_name,
        status=record.status,
    )
