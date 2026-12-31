"""Ports the use cases depend on; infrastructure provides the adapters."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Protocol
from uuid import UUID

from papita_unified_auth.domain.zones import EffectiveZonePolicy, NetworkZone


class Clock(Protocol):
    """Source of the current UTC time, injected so use cases stay deterministic."""

    def now(self) -> datetime:
        """Current timezone-aware UTC time."""
        ...


@dataclass(frozen=True, slots=True)
class ProvisionedIdentity:
    """Result returned by the upstream identity directory when inviting a user."""

    issuer: str
    subject: str
    email: str


class IdentityDirectoryPort(Protocol):
    """Upstream authentication directory lifecycle port (AWS Cognito admin API, Milestone M3)."""

    def invite_user(self, *, email: str, display_name: str) -> ProvisionedIdentity:
        """Create or resolve an invited user in the upstream authentication pool."""
        ...

    def disable_user(self, *, subject: str) -> None:
        """Disable upstream sign-in and revoke upstream refresh tokens for ``subject``."""
        ...

    def enable_user(self, *, subject: str) -> None:
        """Re-enable upstream sign-in for ``subject``."""
        ...

    def sign_out(self, *, subject: str) -> None:
        """Invalidate every upstream session and refresh token of ``subject`` without disabling them."""
        ...

    def mfa_enrolled(self, *, subject: str) -> bool | None:
        """Return whether ``subject`` has a second factor enrolled, or ``None`` if undetermined."""
        ...


@dataclass(frozen=True, slots=True)
class UpstreamIdentity:
    """A verified upstream identity reduced to what the broker needs."""

    issuer: str
    subject: str
    mfa_verified: bool


class UpstreamOidcPort(Protocol):
    """Upstream OpenID Connect provider (AWS Cognito hosted UI) used for AuthN."""

    def authorization_url(self, *, state: str, nonce: str, code_challenge: str) -> str:
        """Authorize URL carrying the broker's own PKCE challenge, state and nonce."""
        ...

    def exchange_code(self, *, code: str, code_verifier: str) -> str:
        """Exchange an upstream authorization code for a raw ID token."""
        ...

    def verify_id_token(self, id_token: str, *, nonce: str) -> UpstreamIdentity:
        """Verify an ID token against the provider's keys and the expected nonce."""
        ...


@dataclass(frozen=True, slots=True)
class LoginTransaction:
    """Server-side record of one in-flight login, keyed by the upstream ``state``."""

    app_slug: str
    tenant_id: UUID
    client_redirect_uri: str
    client_state: str
    client_code_challenge: str
    zone: NetworkZone
    upstream_nonce: str
    upstream_code_verifier: str
    purpose: str = "app"
    """``app`` for an application sign-in, ``operator`` for the operator console."""


OPERATOR_PURPOSE = "operator"


class LoginTransactionStorePort(Protocol):
    """Single-use, short-lived login transactions."""

    def issue(self, transaction: LoginTransaction) -> str:
        """Persist ``transaction`` and return the opaque server-side state."""
        ...

    def consume(self, state: str) -> LoginTransaction | None:
        """Atomically read and delete the transaction for ``state``; ``None`` if absent."""
        ...


@dataclass(frozen=True, slots=True)
class IssuedAuthzCode:
    """Single-use broker authorization code bound to PKCE S256, the app and the verified zone."""

    principal_id: UUID
    broker_session_id: str
    app_slug: str
    tenant_id: UUID
    code_challenge_s256: str
    verified_zone: NetworkZone
    mfa_verified: bool


class AuthzCodeStorePort(Protocol):
    """Atomic single-use authorization code store."""

    def issue(self, record: IssuedAuthzCode) -> str:
        """Persist ``record`` for a short TTL and return the opaque code."""
        ...

    def consume_once(self, code: str) -> IssuedAuthzCode | None:
        """Atomically read and delete ``code``, returning ``None`` if absent or replayed."""
        ...


@dataclass(frozen=True, slots=True)
class BrokerSessionRecord:
    """Live broker SSO session as seen by the use cases (the id is never logged)."""

    session_id: str
    principal_id: UUID
    tenant_id: UUID
    mfa_verified: bool
    admin_session: bool = False


class RefusalAuditBudgetPort(Protocol):
    """Bounds how many refusals for one upstream identity are written to the audit trail."""

    def allow(self, key: str) -> bool:
        """``True`` while ``key`` still has audit budget; each call spends one unit."""
        ...


class BrokerSessionPort(Protocol):
    """Fail-closed server-side session store behind ``__Host-pua_sso``."""

    def create(
        self,
        *,
        principal_id: UUID,
        tenant_id: UUID,
        mfa_verified: bool,
        admin_session: bool = False,
    ) -> str:
        """Start a session and return its id."""
        ...

    def get_active(self, session_id: str) -> BrokerSessionRecord | None:
        """Validate a session, sliding its idle timeout; ``None`` when absent or expired."""
        ...

    def revoke(self, session_id: str) -> bool:
        """End one session; ``True`` when it existed."""
        ...

    def revoke_all(self, principal_id: UUID) -> int:
        """End every session of ``principal_id``; returns how many were removed."""
        ...


@dataclass(frozen=True, slots=True)
class RegisteredAppView:
    """Registered application as needed by the broker."""

    app_id: UUID
    slug: str
    active: bool
    allowed_zones: frozenset[NetworkZone]
    require_mfa_zones: frozenset[NetworkZone]
    callback_uris: frozenset[str]


@dataclass(frozen=True, slots=True)
class TenantView:
    """Tenant lookup result."""

    tenant_id: UUID
    active: bool


@dataclass(frozen=True, slots=True)
class PrincipalView:
    """Principal linked to an upstream identity."""

    principal_id: UUID
    active: bool
    awaiting_first_sign_in: bool = False
    platform_operator: bool = False
    administered_tenant_ids: frozenset[UUID] = frozenset()


@dataclass(frozen=True, slots=True)
class BreakGlassTicket:
    """Single-use LAN break-glass recovery ticket issued from the CLI."""

    principal_id: UUID


class BreakGlassTicketStorePort(Protocol):
    """Atomic single-use store for LAN-only operator break-glass tickets."""

    def issue(self, *, principal_id: UUID, ttl_seconds: int) -> str:
        """Persist a single-use recovery ticket and return its plaintext secret once."""
        ...

    def consume_once(self, ticket: str) -> BreakGlassTicket | None:
        """Atomically read and delete ``ticket``; ``None`` when absent, expired or replayed."""
        ...


class BrokerRepositoryPort(Protocol):
    """Read and audit access the broker needs before and during a tenant session."""

    def get_app_by_slug(self, slug: str) -> RegisteredAppView | None:
        """Registered application with ``slug``, if any."""
        ...

    def get_app_by_m2m_hash(self, token_hash: str) -> RegisteredAppView | None:
        """Application whose machine credential hashes to ``token_hash``."""
        ...

    def get_tenant_by_slug(self, slug: str) -> TenantView | None:
        """Tenant with ``slug``, if any."""
        ...

    def find_principal_by_identity(self, issuer: str, subject: str) -> PrincipalView | None:
        """Principal linked to the upstream ``(issuer, subject)`` pair."""
        ...

    def get_principal_view(self, principal_id: UUID) -> PrincipalView | None:
        """Principal lookup by id for console/break-glass verification."""
        ...

    def activate_first_sign_in(self, *, tenant_id: UUID, principal_id: UUID) -> None:
        """Turn an invited principal and its invited membership in ``tenant_id`` active.

        Called only after the upstream directory verified the identity, which is the proof that the
        invited person controls the address. Suspended, disabled or revoked states are never touched.
        """
        ...

    def load_policy(
        self, *, tenant_id: UUID, principal_id: UUID, app: RegisteredAppView
    ) -> EffectiveZonePolicy:
        """Three-layer zone policy inputs for the principal in the tenant for the app.

        Missing membership, subscription or channel policy rows yield an inactive or empty
        policy, which denies access (fail closed).
        """
        ...

    def record_audit(  # noqa: PLR0913 - keyword-only port mirroring the stored record fields
        self,
        *,
        tenant_id: UUID,
        principal_id: UUID | None,
        action: str,
        target_type: str,
        target_id: str,
        zone: NetworkZone | None,
    ) -> None:
        """Append one audit event inside the tenant's scope."""
        ...


@dataclass(frozen=True, slots=True)
class SignedToken:
    """A signed token and its lifetime in seconds."""

    token: str
    expires_in: int


class TokenMintPort(Protocol):
    """Signs the broker's ES256 tokens."""

    def app_identity(self, *, principal_id: UUID, app_slug: str, tenant_id: UUID) -> SignedToken:
        """Short-lived identity token for the application BFF."""
        ...

    def channel_ticket(  # noqa: PLR0913 - keyword-only port mirroring the stored record fields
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
        """Zone-bound channel ticket verified at the edge without a network hop."""
        ...
