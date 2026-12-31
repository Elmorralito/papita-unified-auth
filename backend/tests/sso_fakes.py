"""In-memory doubles for the SSO ports and a fake Redis client.

Key material is generated at run time, so no credential-shaped value is committed.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from papita.auth.tokens import TokenService
from papita.redis import RateLimitDecision

from papita_unified_auth.application.ports import (
    BreakGlassTicket,
    BrokerSessionRecord,
    IssuedAuthzCode,
    LoginTransaction,
    PrincipalView,
    RegisteredAppView,
    TenantView,
    UpstreamIdentity,
)
from papita_unified_auth.application.sso import (
    CompleteCognitoCallback,
    ExchangeSsoCode,
    LogoutSso,
    RedeemBreakGlassTicket,
    RenewChannelTicket,
    SsoContext,
    StartOperatorSignIn,
    StartSsoAuthorize,
)
from papita_unified_auth.domain.zones import EffectiveZonePolicy, NetworkZone
from papita_unified_auth.infrastructure.tokens import PapitaTokenMint, build_token_service
from papita_unified_auth.infrastructure.wiring import SsoServices

ISSUER = "https://auth.example.com"
APP_SLUG = "piggies"
TENANT_SLUG = "acme"
REDIRECT_URI = "https://app.example.com/callback"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


def ec_private_pem() -> str:
    """A fresh P-256 private key in PEM form, generated at run time."""
    key = ec.generate_private_key(ec.SECP256R1())
    raw = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return raw.decode("ascii")


def client_verifier() -> str:
    """A PKCE verifier of valid length and alphabet."""
    return secrets.token_urlsafe(48)


def client_state() -> str:
    """An opaque client-side ``state`` value within the accepted length range."""
    return secrets.token_urlsafe(24)


class FixedClock:
    """Clock pinned to ``NOW`` so policy evaluation is deterministic."""

    def now(self) -> datetime:
        return NOW


class FakeTransactions:
    """Single-use login transactions held in a dict."""

    def __init__(self) -> None:
        self._items: dict[str, LoginTransaction] = {}

    def issue(self, transaction: LoginTransaction) -> str:
        state = secrets.token_urlsafe(32)
        self._items[state] = transaction
        return state

    def consume(self, state: str) -> LoginTransaction | None:
        return self._items.pop(state, None)


class FakeCodes:
    """Single-use authorization codes held in a dict."""

    def __init__(self) -> None:
        self._items: dict[str, IssuedAuthzCode] = {}

    def issue(self, record: IssuedAuthzCode) -> str:
        code = secrets.token_urlsafe(32)
        self._items[code] = record
        return code

    def consume_once(self, code: str) -> IssuedAuthzCode | None:
        return self._items.pop(code, None)


class FakeRefusalAuditBudget:
    """Counts spends per key and allows the first ``limit`` of them, like the Redis-backed limiter."""

    def __init__(self, *, limit: int) -> None:
        self._limit = limit
        self._spent: dict[str, int] = {}

    def allow(self, key: str) -> bool:
        self._spent[key] = self._spent.get(key, 0) + 1
        return self._spent[key] <= self._limit


class FakeSessions:
    """Broker sessions held in a dict; revocation removes them."""

    def __init__(self) -> None:
        self.items: dict[str, BrokerSessionRecord] = {}

    def create(
        self,
        *,
        principal_id: UUID,
        tenant_id: UUID,
        mfa_verified: bool,
        admin_session: bool = False,
    ) -> str:
        session_id = secrets.token_urlsafe(32)
        self.items[session_id] = BrokerSessionRecord(
            session_id=session_id,
            principal_id=principal_id,
            tenant_id=tenant_id,
            mfa_verified=mfa_verified,
            admin_session=admin_session,
        )
        return session_id

    def get_active(self, session_id: str) -> BrokerSessionRecord | None:
        return self.items.get(session_id)

    def revoke(self, session_id: str) -> bool:
        return self.items.pop(session_id, None) is not None

    def revoke_all(self, principal_id: UUID) -> int:
        doomed = [sid for sid, record in self.items.items() if record.principal_id == principal_id]
        for session_id in doomed:
            del self.items[session_id]
        return len(doomed)


class FakeUpstream:
    """Upstream OIDC double that returns a configured identity."""

    def __init__(self, identity: UpstreamIdentity) -> None:
        self.identity = identity

    def authorization_url(self, *, state: str, nonce: str, code_challenge: str) -> str:
        return (
            "https://login.example.com/oauth2/authorize"
            f"?state={state}&nonce={nonce}&code_challenge={code_challenge}"
        )

    def exchange_code(self, *, code: str, code_verifier: str) -> str:
        return "raw-upstream-id-token"

    def verify_id_token(self, id_token: str, *, nonce: str) -> UpstreamIdentity:
        return self.identity


class FakeBreakGlassTickets:
    """Single-use break-glass tickets held in a dict."""

    def __init__(self) -> None:
        self._items: dict[str, UUID] = {}

    def issue(self, *, principal_id: UUID, ttl_seconds: int = 300) -> str:
        ticket = secrets.token_urlsafe(32)
        self._items[ticket] = principal_id
        return ticket

    def consume_once(self, ticket: str) -> BreakGlassTicket | None:
        principal_id = self._items.pop(ticket, None)
        return None if principal_id is None else BreakGlassTicket(principal_id=principal_id)


@dataclass
class FakeRepository:
    """Broker read model and audit sink backed by plain collections."""

    tenant_id: UUID
    principal_id: UUID
    app: RegisteredAppView
    policy: EffectiveZonePolicy
    principal_active: bool = True
    awaiting_first_sign_in: bool = False
    platform_operator: bool = False
    administered_tenant_ids: frozenset[UUID] = frozenset()
    activations: list[tuple[UUID, UUID]] = field(default_factory=list)
    audit: list[dict[str, Any]] = field(default_factory=list)
    m2m_hashes: dict[str, str] = field(default_factory=dict)

    def get_app_by_slug(self, slug: str) -> RegisteredAppView | None:
        return self.app if slug == self.app.slug else None

    def get_app_by_m2m_hash(self, token_hash: str) -> RegisteredAppView | None:
        slug = self.m2m_hashes.get(token_hash)
        return self.app if slug == self.app.slug else None

    def get_tenant_by_slug(self, slug: str) -> TenantView | None:
        return TenantView(tenant_id=self.tenant_id, active=True) if slug == TENANT_SLUG else None

    def find_principal_by_identity(self, issuer: str, subject: str) -> PrincipalView | None:
        if subject != "sub-1":
            return None
        return PrincipalView(
            principal_id=self.principal_id,
            active=self.principal_active and not self.awaiting_first_sign_in,
            awaiting_first_sign_in=self.awaiting_first_sign_in,
            platform_operator=self.platform_operator,
            administered_tenant_ids=self.administered_tenant_ids,
        )

    def get_principal_view(self, principal_id: UUID) -> PrincipalView | None:
        if principal_id != self.principal_id:
            return None
        return PrincipalView(
            principal_id=self.principal_id,
            active=self.principal_active and not self.awaiting_first_sign_in,
            awaiting_first_sign_in=self.awaiting_first_sign_in,
            platform_operator=self.platform_operator,
            administered_tenant_ids=self.administered_tenant_ids,
        )

    def activate_first_sign_in(self, *, tenant_id: UUID, principal_id: UUID) -> None:
        self.activations.append((tenant_id, principal_id))
        self.awaiting_first_sign_in = False
        self.policy = replace(self.policy, membership_active=True)

    def load_policy(
        self, *, tenant_id: UUID, principal_id: UUID, app: RegisteredAppView
    ) -> EffectiveZonePolicy:
        return self.policy

    def record_audit(  # noqa: PLR0913 - test double mirroring the port signature
        self,
        *,
        tenant_id: UUID,
        principal_id: UUID | None,
        action: str,
        target_type: str,
        target_id: str,
        zone: NetworkZone | None,
    ) -> None:
        self.audit.append({"action": action, "target_id": target_id, "zone": zone, "tenant_id": tenant_id})


@dataclass
class Harness:
    """Wired use cases plus the doubles behind them."""

    repo: FakeRepository
    upstream: FakeUpstream
    transactions: FakeTransactions
    codes: FakeCodes
    sessions: FakeSessions
    break_glass_tickets: FakeBreakGlassTickets
    tokens: TokenService
    context: SsoContext
    start: StartSsoAuthorize
    start_operator: StartOperatorSignIn
    complete: CompleteCognitoCallback
    redeem_break_glass: RedeemBreakGlassTicket
    exchange: ExchangeSsoCode
    renew: RenewChannelTicket
    logout: LogoutSso


def default_policy(**overrides: Any) -> EffectiveZonePolicy:
    """Policy that allows public and vpn for the app and member; vpn requires MFA."""
    values: dict[str, Any] = {
        "principal_active": True,
        "membership_active": True,
        "app_active": True,
        "tenant_subscription_enabled": True,
        "app_allowed_zones": frozenset({"public", "vpn"}),
        "tenant_zone_ceiling": frozenset({"public", "vpn", "lan"}),
        "member_allowed_zones": frozenset({"public", "vpn"}),
        "app_mfa_zones": frozenset({"vpn"}),
        "member_require_mfa": False,
    }
    values.update(overrides)
    return EffectiveZonePolicy(**values)


def make_harness(
    *,
    mfa_verified: bool = True,
    principal_active: bool = True,
    policy: EffectiveZonePolicy | None = None,
) -> Harness:
    """Build the SSO use cases over in-memory doubles."""
    tenant_id = uuid4()
    principal_id = uuid4()
    app = RegisteredAppView(
        app_id=uuid4(),
        slug=APP_SLUG,
        active=True,
        allowed_zones=frozenset({"public", "vpn"}),
        require_mfa_zones=frozenset({"vpn"}),
        callback_uris=frozenset({REDIRECT_URI}),
    )
    repo = FakeRepository(
        tenant_id=tenant_id,
        principal_id=principal_id,
        app=app,
        policy=policy or default_policy(),
        principal_active=principal_active,
    )
    upstream = FakeUpstream(
        UpstreamIdentity(
            issuer="https://cognito.example.com/pool", subject="sub-1", mfa_verified=mfa_verified
        )
    )
    transactions = FakeTransactions()
    codes = FakeCodes()
    sessions = FakeSessions()
    break_glass_tickets = FakeBreakGlassTickets()
    tokens = build_token_service(
        issuer=ISSUER,
        channel_private_key=ec_private_pem(),
        app_identity_private_key=ec_private_pem(),
    )
    context = SsoContext(repository=repo, clock=FixedClock(), tokens=PapitaTokenMint(tokens))
    return Harness(
        repo=repo,
        upstream=upstream,
        transactions=transactions,
        codes=codes,
        sessions=sessions,
        break_glass_tickets=break_glass_tickets,
        tokens=tokens,
        context=context,
        start=StartSsoAuthorize(context=context, transactions=transactions, upstream=upstream),
        start_operator=StartOperatorSignIn(transactions=transactions, upstream=upstream),
        complete=CompleteCognitoCallback(
            context=context,
            transactions=transactions,
            upstream=upstream,
            codes=codes,
            sessions=sessions,
            refusal_audit=FakeRefusalAuditBudget(limit=5),
        ),
        redeem_break_glass=RedeemBreakGlassTicket(
            context=context,
            tickets=break_glass_tickets,
            sessions=sessions,
        ),
        exchange=ExchangeSsoCode(context=context, codes=codes, sessions=sessions),
        renew=RenewChannelTicket(context=context, sessions=sessions),
        logout=LogoutSso(sessions=sessions),
    )


class FakeRedis:
    """Minimal in-memory stand-in for the Redis commands the SSO stores use.

    TTLs are accepted and ignored; expiry is covered by the framework's own tests.
    """

    def __init__(self) -> None:
        self.data: dict[str, Any] = {}

    def set(self, name: str, value: Any, ex: int | None = None, nx: bool = False) -> bool | None:
        if nx and name in self.data:
            return None
        self.data[name] = value
        return True

    def getdel(self, name: str) -> Any:
        return self.data.pop(name, None)


class AllowAllLimiter:
    """Rate limiter double that always admits the request."""

    def hit(self, key: str) -> RateLimitDecision:
        return RateLimitDecision(allowed=True, remaining=1000, retry_after_seconds=0)


def make_services(h: Harness) -> SsoServices:
    """The ``SsoServices`` bundle the routes read from ``app.state``, backed by the harness."""
    return SsoServices(
        repository=h.repo,
        sessions=h.sessions,
        tokens=h.tokens,
        start=h.start,
        start_operator=h.start_operator,
        complete=h.complete,
        exchange=h.exchange,
        renew=h.renew,
        logout=h.logout,
        authorize_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
        operator_login_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
        callback_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
        logout_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
        token_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
        session_cookie_max_age=3600,
        admin_session_cookie_max_age=900,
    )
