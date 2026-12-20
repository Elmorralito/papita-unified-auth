"""ES256 token broker: identity tokens for applications and zone-bound channel tickets.

The channel ticket is verified at the edge in RAM (Envoy ``jwt_authn`` against the cached
JWKS). :func:`verify_channel_ticket` reproduces those checks so they can be tested here:
signature, ``pur == "channel"``, ``app`` and ``zone``.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import UUID

from papita.auth.errors import InvalidTokenError
from papita.auth.tokens import KeySpec, TokenService, VerifiedToken

from papita_unified_auth.application.ports import SignedToken
from papita_unified_auth.domain.zones import NetworkZone

APP_IDENTITY_PURPOSE = "app_identity"
CHANNEL_PURPOSE = "channel"
APP_IDENTITY_AUDIENCE = "papita-app-identity"
CHANNEL_AUDIENCE = "papita-channel"
APP_IDENTITY_TTL = timedelta(minutes=5)
CHANNEL_TICKET_TTL = timedelta(minutes=15)
_CLOCK_LEEWAY = timedelta(seconds=10)


def build_token_service(
    *, issuer: str, channel_private_key: str, app_identity_private_key: str
) -> TokenService:
    """Token service with one ES256 key per purpose (``TokenService`` rejects shared keys)."""
    return TokenService(
        {
            APP_IDENTITY_PURPOSE: KeySpec(
                issuer=issuer,
                audience=APP_IDENTITY_AUDIENCE,
                ttl=APP_IDENTITY_TTL,
                algorithm="ES256",
                private_key=app_identity_private_key,
            ),
            CHANNEL_PURPOSE: KeySpec(
                issuer=issuer,
                audience=CHANNEL_AUDIENCE,
                ttl=CHANNEL_TICKET_TTL,
                algorithm="ES256",
                private_key=channel_private_key,
            ),
        },
        leeway=_CLOCK_LEEWAY,
    )


class PapitaTokenMint:
    """``TokenMintPort`` backed by :class:`papita.auth.tokens.TokenService`."""

    def __init__(self, tokens: TokenService) -> None:
        self._tokens = tokens

    def app_identity(self, *, principal_id: UUID, app_slug: str, tenant_id: UUID) -> SignedToken:
        """Identity token for the application BFF (five minutes)."""
        issued = self._tokens.issue(
            APP_IDENTITY_PURPOSE,
            str(principal_id),
            claims={"app": app_slug, "tid": str(tenant_id)},
        )
        return SignedToken(token=issued.token, expires_in=issued.expires_in)

    def channel_ticket(  # noqa: PLR0913 - keyword-only claim set; one argument per signed claim
        self,
        *,
        principal_id: UUID,
        app_slug: str,
        tenant_id: UUID,
        zone: NetworkZone,
        ttl_seconds: int,
        mfa_verified: bool,
        session_digest: str,
    ) -> SignedToken:
        """Zone-bound channel ticket, lifetime bounded by the member's policy."""
        issued = self._tokens.issue(
            CHANNEL_PURPOSE,
            str(principal_id),
            claims={
                "app": app_slug,
                "tid": str(tenant_id),
                "zone": zone,
                "mfa": mfa_verified,
                "sid_digest": session_digest,
            },
            ttl=timedelta(seconds=ttl_seconds),
        )
        return SignedToken(token=issued.token, expires_in=issued.expires_in)


def verify_channel_ticket(
    tokens: TokenService, token: str, *, app_slug: str, zone: NetworkZone
) -> VerifiedToken:
    """Mirror of the edge check: authentic channel ticket bound to ``app_slug`` and ``zone``.

    Raises:
        InvalidTokenError: any check fails.
    """
    verified = tokens.verify(CHANNEL_PURPOSE, token)
    claims: dict[str, Any] = dict(verified.claims)
    if claims.get("app") != app_slug:
        raise InvalidTokenError("application")
    if claims.get("zone") != zone:
        raise InvalidTokenError("zone")
    return verified


__all__ = [
    "APP_IDENTITY_PURPOSE",
    "CHANNEL_PURPOSE",
    "PapitaTokenMint",
    "build_token_service",
    "verify_channel_ticket",
]
