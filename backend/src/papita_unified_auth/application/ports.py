"""Ports the use cases depend on; infrastructure provides the adapters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from papita_unified_auth.domain.zones import NetworkZone


class Clock(Protocol):
    """Source of the current UTC time, injected so use cases stay deterministic."""

    def now_iso(self) -> str:
        """Current UTC time in ISO 8601."""
        ...


@dataclass(frozen=True, slots=True)
class ProvisionedIdentity:
    """Result returned by the upstream identity directory when inviting a user."""

    issuer: str
    subject: str
    email: str


class IdentityDirectoryPort(Protocol):
    """Upstream authentication directory lifecycle port (AWS Cognito in production)."""

    def invite_user(self, *, email: str, display_name: str) -> ProvisionedIdentity:
        """Create or resolve an invited user in the upstream authentication pool."""
        ...

    def disable_user(self, *, subject: str) -> None:
        """Disable upstream sign-in and revoke upstream refresh tokens for ``subject``."""
        ...

    def enable_user(self, *, subject: str) -> None:
        """Re-enable upstream sign-in for ``subject``."""
        ...


@dataclass(frozen=True, slots=True)
class BrokerSessionRecord:
    """Server-side SSO session stored in fail-closed Redis."""

    session_id: str
    principal_id: UUID
    mfa_verified: bool
    authenticated_at: datetime
    expires_at: datetime


class BrokerSessionPort(Protocol):
    """Fail-closed server-side session store for ``__Host-pua_sso``."""

    def create(self, *, principal_id: UUID, mfa_verified: bool) -> BrokerSessionRecord:
        """Mint and persist a new broker SSO session."""
        ...

    def get_active(self, session_id: str) -> BrokerSessionRecord | None:
        """Load an active broker session, sliding idle timeout when valid."""
        ...

    def revoke_all_for_principal(self, principal_id: UUID) -> int:
        """Immediately revoke every active broker session belonging to ``principal_id``."""
        ...


@dataclass(frozen=True, slots=True)
class IssuedAuthzCode:
    """Single-use OIDC authorization code record bound to PKCE S256 and zone."""

    principal_id: UUID
    broker_session_id: str
    app_slug: str
    tenant_id: UUID | None
    redirect_uri: str
    code_challenge_s256: str
    nonce: str | None
    verified_zone: NetworkZone
    mfa_verified: bool


class AuthzCodeStorePort(Protocol):
    """Atomic single-use authorization code store (60-second TTL, ``GETDEL``)."""

    def issue(self, record: IssuedAuthzCode) -> str:
        """Persist ``record`` for 60 seconds and return the opaque code."""
        ...

    def consume_once(self, code: str) -> IssuedAuthzCode | None:
        """Atomically read and delete ``code``, returning ``None`` if absent or replayed."""
        ...
