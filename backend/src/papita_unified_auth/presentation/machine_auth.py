"""Machine-to-machine authentication shared by every ``/internal`` route.

An application presents ``Authorization: Bearer pua_...``; only the SHA-256 digest of that
credential is stored, so a database read never reveals a usable credential.
"""

from __future__ import annotations

from papita.auth import api_tokens
from papita.redis import SlidingWindowRateLimiter, raise_if_limited

from papita_unified_auth.application.ports import BrokerRepositoryPort, RegisteredAppView
from papita_unified_auth.domain.apps import M2M_CREDENTIAL_PREFIX
from papita_unified_auth.domain.errors import M2MAuthenticationError


def authenticate_machine(
    *,
    repository: BrokerRepositoryPort,
    limiter: SlidingWindowRateLimiter,
    client_ip: str | None,
    authorization: str | None,
) -> RegisteredAppView:
    """Resolve the calling application from its bearer credential.

    Raises:
        M2MAuthenticationError: the header is missing, malformed or matches no active application.
    """
    raise_if_limited(limiter.hit(client_ip or "unknown"))
    if authorization is None or not authorization.startswith("Bearer "):
        raise M2MAuthenticationError("a bearer machine credential is required")
    presented = authorization.removeprefix("Bearer ").strip()
    if not api_tokens.looks_like_token(presented, M2M_CREDENTIAL_PREFIX):
        raise M2MAuthenticationError("the machine credential is malformed")
    app = repository.get_app_by_m2m_hash(api_tokens.hash_token(presented))
    if app is None or not app.active:
        raise M2MAuthenticationError("the machine credential is not recognised")
    return app
