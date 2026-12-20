"""Single sign-on HTTP surface.

Three groups of routes, all thin: validate, call a use case, map the result.

- Public (browser, through the edge): ``/v1/sso/authorize``, ``/v1/sso/cognito/callback``,
  ``/v1/sso/logout`` and the JWKS under ``/.well-known``.
- Internal (application BFF, machine credential): ``/internal/v1/sso/token`` and
  ``/internal/v1/channel/renew``. They are mounted outside the public ``/api`` prefix, so the
  edge never routes them; they are reachable only inside the cluster.
- The network zone comes from the trusted edge via ``AccessZone``; a spoofed header from any
  other peer is refused there.
"""

from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import RedirectResponse
from papita.auth import api_tokens
from papita.core.errors import ServiceUnavailableError
from papita.redis import raise_if_limited
from papita.web import AccessZone, IdempotencyKey, client_ip
from pydantic import BaseModel, ConfigDict, Field

from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.domain.errors import M2MAuthenticationError, UpstreamAuthenticationFailedError
from papita_unified_auth.infrastructure.wiring import SsoServices

SESSION_COOKIE = "__Host-pua_sso"
M2M_CREDENTIAL_PREFIX = "pua_"
_NO_STORE = "no-store"
_SLUG_PATTERN = r"^[a-z0-9][a-z0-9-]{0,62}$"
_OPAQUE_ID_PATTERN = r"^[A-Za-z0-9_-]+$"

public_router = APIRouter(prefix="/v1/sso", tags=["sso"])
internal_router = APIRouter(prefix="/internal/v1", tags=["sso-internal"])
wellknown_router = APIRouter(prefix="/.well-known", tags=["sso"])


def get_sso(request: Request) -> SsoServices:
    """Services built at start-up; unavailable when the broker is not configured."""
    services: SsoServices | None = getattr(request.app.state, "sso", None)
    if services is None:
        raise ServiceUnavailableError("single sign-on is not configured")
    return services


SsoDep = Annotated[SsoServices, Depends(get_sso)]
ClientIpDep = Annotated[str | None, Depends(client_ip)]


def authenticate_app(
    sso: SsoDep,
    ip: ClientIpDep,
    authorization: Annotated[str | None, Header()] = None,
) -> RegisteredAppView:
    """Resolve the calling application from its bearer machine credential.

    Raises:
        M2MAuthenticationError: the header is missing, malformed or matches no active application.
    """
    raise_if_limited(sso.token_limiter.hit(ip or "unknown"))
    if authorization is None or not authorization.startswith("Bearer "):
        raise M2MAuthenticationError("a bearer machine credential is required")
    presented = authorization.removeprefix("Bearer ").strip()
    if not api_tokens.looks_like_token(presented, M2M_CREDENTIAL_PREFIX):
        raise M2MAuthenticationError("the machine credential is malformed")
    app = sso.repository.get_app_by_m2m_hash(api_tokens.hash_token(presented))
    if app is None or not app.active:
        raise M2MAuthenticationError("the machine credential is not recognised")
    return app


AppDep = Annotated[RegisteredAppView, Depends(authenticate_app)]

ZoneSlug = Annotated[str, Query(min_length=1, max_length=63, pattern=_SLUG_PATTERN)]


@public_router.get("/authorize", status_code=302, response_class=RedirectResponse)
def authorize(  # noqa: PLR0913, PLR0917 - one parameter per OIDC authorize query field and dependency
    zone: AccessZone,
    sso: SsoDep,
    ip: ClientIpDep,
    client_id: Annotated[str, Query(min_length=1, max_length=63, pattern=_SLUG_PATTERN)],
    tenant: ZoneSlug,
    redirect_uri: Annotated[str, Query(min_length=1, max_length=512)],
    state: Annotated[str, Query(min_length=16, max_length=512)],
    code_challenge: Annotated[str, Query(min_length=43, max_length=43)],
    code_challenge_method: Annotated[Literal["S256"], Query()],
) -> RedirectResponse:
    """Start a sign-in for an application; redirects to the upstream hosted sign-in."""
    raise_if_limited(sso.authorize_limiter.hit(ip or "unknown"))
    upstream_url = sso.start.execute(
        app_slug=client_id,
        tenant_slug=tenant,
        redirect_uri=redirect_uri,
        client_state=state,
        client_code_challenge=code_challenge,
        zone=zone,
    )
    return RedirectResponse(upstream_url, status_code=302, headers={"Cache-Control": _NO_STORE})


@public_router.get("/cognito/callback", status_code=302, response_class=RedirectResponse)
def cognito_callback(
    zone: AccessZone,
    sso: SsoDep,
    ip: ClientIpDep,
    state: Annotated[str, Query(min_length=16, max_length=512)],
    code: Annotated[str | None, Query(max_length=2048)] = None,
) -> RedirectResponse:
    """Verify the upstream login, open the broker session and redirect back with a single-use code.

    A missing ``code`` (the upstream reported an error) is treated as an authentication failure.
    """
    raise_if_limited(sso.callback_limiter.hit(ip or "unknown"))
    if code is None:
        raise UpstreamAuthenticationFailedError("the upstream sign-in was not completed")
    outcome = sso.complete.execute(server_state=state, upstream_code=code, zone=zone)
    response = RedirectResponse(outcome.redirect_url, status_code=302, headers={"Cache-Control": _NO_STORE})
    response.set_cookie(
        SESSION_COOKIE,
        outcome.session_id,
        max_age=sso.session_cookie_max_age,
        secure=True,
        httponly=True,
        samesite="lax",
        path="/",
    )
    return response


@public_router.post("/logout", status_code=204)
def logout(
    request: Request,
    sso: SsoDep,
    _idempotency_key: IdempotencyKey,
) -> Response:
    """End the broker session behind the cookie and clear it."""
    session_id = request.cookies.get(SESSION_COOKIE)
    if session_id:
        sso.logout.execute(broker_session_id=session_id)
    response = Response(status_code=204, headers={"Cache-Control": _NO_STORE})
    response.delete_cookie(SESSION_COOKIE, path="/", secure=True, httponly=True, samesite="lax")
    return response


class TokenExchangeRequest(BaseModel):
    """Redeem a single-use authorization code with the client's PKCE verifier."""

    model_config = ConfigDict(extra="forbid")

    code: Annotated[str, Field(min_length=16, max_length=512, pattern=_OPAQUE_ID_PATTERN)]
    code_verifier: Annotated[str, Field(min_length=43, max_length=128, pattern=r"^[A-Za-z0-9._~-]+$")]


class TokenBundleResponse(BaseModel):
    """Identity token for the BFF and the zone-bound channel ticket for the browser."""

    id_token: str
    id_token_expires_in: int
    channel_ticket: str
    channel_ticket_expires_in: int


@internal_router.post("/sso/token", response_model=TokenBundleResponse)
def exchange_code(
    body: TokenExchangeRequest,
    zone: AccessZone,
    sso: SsoDep,
    app: AppDep,
    response: Response,
) -> TokenBundleResponse:
    """Exchange an authorization code for tokens. The code is consumed on first use."""
    bundle = sso.exchange.execute(
        app_slug=app.slug, code=body.code, code_verifier=body.code_verifier, zone=zone
    )
    response.headers["Cache-Control"] = _NO_STORE
    return TokenBundleResponse(
        id_token=bundle.id_token.token,
        id_token_expires_in=bundle.id_token.expires_in,
        channel_ticket=bundle.channel_ticket.token,
        channel_ticket_expires_in=bundle.channel_ticket.expires_in,
    )


class ChannelRenewRequest(BaseModel):
    """Renew a channel ticket for a live broker session."""

    model_config = ConfigDict(extra="forbid")

    broker_session_id: Annotated[str, Field(min_length=22, max_length=256, pattern=_OPAQUE_ID_PATTERN)]
    tenant_id: UUID


class ChannelRenewResponse(BaseModel):
    """A fresh channel ticket."""

    channel_ticket: str
    channel_ticket_expires_in: int


@internal_router.post("/channel/renew", response_model=ChannelRenewResponse)
def renew_channel(
    body: ChannelRenewRequest,
    zone: AccessZone,
    sso: SsoDep,
    app: AppDep,
    response: Response,
    _idempotency_key: IdempotencyKey,
) -> ChannelRenewResponse:
    """Re-evaluate policy for a live session and mint a new channel ticket."""
    ticket = sso.renew.execute(
        app_slug=app.slug,
        broker_session_id=body.broker_session_id,
        tenant_id=body.tenant_id,
        zone=zone,
    )
    response.headers["Cache-Control"] = _NO_STORE
    return ChannelRenewResponse(channel_ticket=ticket.token, channel_ticket_expires_in=ticket.expires_in)


@wellknown_router.get("/jwks.json")
def jwks(sso: SsoDep, response: Response) -> dict[str, object]:
    """Public keys for the channel and app-identity purposes; never includes private material."""
    response.headers["Cache-Control"] = "public, max-age=300"
    return dict(sso.tokens.public_jwks("channel", "app_identity"))
