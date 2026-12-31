"""Single sign-on use cases: authorize, upstream callback, code exchange, renewal and logout.

Every use case fails closed. Denials that come from the zone or MFA policy are written to
the tenant audit trail before the error propagates.
"""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from urllib.parse import urlencode, urlsplit, urlunsplit
from uuid import UUID

from papita_unified_auth.application.ports import (
    OPERATOR_PURPOSE,
    AuthzCodeStorePort,
    BreakGlassTicketStorePort,
    BrokerRepositoryPort,
    BrokerSessionPort,
    Clock,
    IssuedAuthzCode,
    LoginTransaction,
    LoginTransactionStorePort,
    PrincipalView,
    RefusalAuditBudgetPort,
    RegisteredAppView,
    SignedToken,
    TokenMintPort,
    UpstreamOidcPort,
)
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.domain.errors import (
    AppMismatchError,
    AuthorizationCodeInvalidError,
    BreakGlassTicketInvalidError,
    ChannelZoneDeniedError,
    DomainError,
    IdentityNotProvisionedError,
    MembershipExpiredError,
    MfaRequiredForZoneError,
    OperatorRequiredError,
    PrincipalInactiveError,
    SsoRequestInvalidError,
    SsoSessionInvalidError,
    UpstreamAuthenticationFailedError,
)
from papita_unified_auth.domain.sso import (
    is_valid_s256_challenge,
    pkce_s256_challenge,
    pkce_s256_matches,
    session_digest,
    validate_return_path,
)
from papita_unified_auth.domain.zones import NetworkZone

_DENIAL_ERRORS: tuple[type[DomainError], ...] = (
    ChannelZoneDeniedError,
    MfaRequiredForZoneError,
    PrincipalInactiveError,
    MembershipExpiredError,
)
OPERATOR_ZONES: frozenset[NetworkZone] = frozenset({"vpn", "lan"})
_OPERATOR_TARGET = ("operator_console", "workbench")
_MIN_CLIENT_STATE_LENGTH = 16
_MAX_CLIENT_STATE_LENGTH = 512


@dataclass(frozen=True, slots=True)
class CallbackOutcome:
    """Result of a successful upstream callback."""

    redirect_url: str
    session_id: str
    admin_session: bool = False


@dataclass(frozen=True, slots=True)
class TokenBundle:
    """Identity and channel tokens returned to the application BFF."""

    id_token: SignedToken
    channel_ticket: SignedToken


class SsoContext:
    """Shared collaborators and helpers for the SSO use cases."""

    def __init__(
        self,
        *,
        repository: BrokerRepositoryPort,
        clock: Clock,
        tokens: TokenMintPort,
    ) -> None:
        self.repository = repository
        self.clock = clock
        self.tokens = tokens

    def active_app(self, slug: str) -> RegisteredAppView:
        app = self.repository.get_app_by_slug(slug)
        if app is None or not app.active:
            raise SsoRequestInvalidError("the application is unknown or inactive")
        return app

    def ticket_ttl(
        self,
        *,
        app: RegisteredAppView,
        tenant_id: UUID,
        principal_id: UUID,
        zone: NetworkZone,
        mfa_verified: bool,
    ) -> int:
        """Evaluate the zone and MFA policy; audit and re-raise any denial."""
        policy = self.repository.load_policy(tenant_id=tenant_id, principal_id=principal_id, app=app)
        try:
            return policy.evaluate_channel_access(zone=zone, mfa_satisfied=mfa_verified, now=self.clock.now())
        except _DENIAL_ERRORS:
            self.repository.record_audit(
                tenant_id=tenant_id,
                principal_id=principal_id,
                action="channel.denied",
                target_type="app",
                target_id=app.slug,
                zone=zone,
            )
            raise

    def mint_channel(  # noqa: PLR0913 - keyword-only use-case input mirroring the HTTP contract
        self,
        *,
        app: RegisteredAppView,
        tenant_id: UUID,
        principal_id: UUID,
        zone: NetworkZone,
        mfa_verified: bool,
        session_id: str,
    ) -> SignedToken:
        ttl = self.ticket_ttl(
            app=app,
            tenant_id=tenant_id,
            principal_id=principal_id,
            zone=zone,
            mfa_verified=mfa_verified,
        )
        return self.tokens.channel_ticket(
            principal_id=principal_id,
            app_slug=app.slug,
            tenant_id=tenant_id,
            zone=zone,
            ttl_seconds=ttl,
            mfa_verified=mfa_verified,
            session_digest=session_digest(session_id),
        )


class StartSsoAuthorize:
    """Validate an application's authorize request and return the upstream login URL."""

    def __init__(
        self,
        *,
        context: SsoContext,
        transactions: LoginTransactionStorePort,
        upstream: UpstreamOidcPort,
    ) -> None:
        self._context = context
        self._transactions = transactions
        self._upstream = upstream

    def execute(  # noqa: PLR0913 - keyword-only use-case input mirroring the HTTP contract
        self,
        *,
        app_slug: str,
        tenant_slug: str,
        redirect_uri: str,
        client_state: str,
        client_code_challenge: str,
        zone: NetworkZone,
    ) -> str:
        """Return the upstream authorize URL, or raise a domain error describing the rejection."""
        app = self._context.active_app(app_slug)
        if redirect_uri not in app.callback_uris:
            raise SsoRequestInvalidError("the redirect URI is not registered for this application")
        if not is_valid_s256_challenge(client_code_challenge):
            raise SsoRequestInvalidError("code_challenge must be an S256 challenge")
        if not _MIN_CLIENT_STATE_LENGTH <= len(client_state) <= _MAX_CLIENT_STATE_LENGTH:
            raise SsoRequestInvalidError("state has an invalid length")
        if zone not in app.allowed_zones:
            raise ChannelZoneDeniedError("the application is not permitted from this network zone")
        tenant = self._context.repository.get_tenant_by_slug(tenant_slug)
        if tenant is None or not tenant.active:
            raise SsoRequestInvalidError("the tenant is unknown or inactive")

        upstream_verifier = secrets.token_urlsafe(64)
        upstream_nonce = secrets.token_urlsafe(32)
        server_state = self._transactions.issue(
            LoginTransaction(
                app_slug=app.slug,
                tenant_id=tenant.tenant_id,
                client_redirect_uri=redirect_uri,
                client_state=client_state,
                client_code_challenge=client_code_challenge,
                zone=zone,
                upstream_nonce=upstream_nonce,
                upstream_code_verifier=upstream_verifier,
            )
        )
        return self._upstream.authorization_url(
            state=server_state,
            nonce=upstream_nonce,
            code_challenge=pkce_s256_challenge(upstream_verifier),
        )


class StartOperatorSignIn:
    """Start a sign-in to the operator console: no application, no tenant, vpn or lan only."""

    def __init__(self, *, transactions: LoginTransactionStorePort, upstream: UpstreamOidcPort) -> None:
        self._transactions = transactions
        self._upstream = upstream

    def execute(self, *, return_path: str, zone: NetworkZone) -> str:
        """Return the upstream authorize URL; the browser lands on ``return_path`` afterwards.

        Raises:
            ChannelZoneDeniedError: from any zone but vpn or lan.
            SsoRequestInvalidError: when ``return_path`` is not a plain same-site path.
        """
        if zone not in OPERATOR_ZONES:
            raise ChannelZoneDeniedError("the operator console is only available from vpn or lan")
        path = validate_return_path(return_path)
        upstream_verifier = secrets.token_urlsafe(64)
        upstream_nonce = secrets.token_urlsafe(32)
        server_state = self._transactions.issue(
            LoginTransaction(
                app_slug="",
                tenant_id=SYSTEM_AUDIT_TENANT_ID,
                client_redirect_uri=path,
                client_state="",
                client_code_challenge="",
                zone=zone,
                upstream_nonce=upstream_nonce,
                upstream_code_verifier=upstream_verifier,
                purpose=OPERATOR_PURPOSE,
            )
        )
        return self._upstream.authorization_url(
            state=server_state,
            nonce=upstream_nonce,
            code_challenge=pkce_s256_challenge(upstream_verifier),
        )


class CompleteCognitoCallback:
    """Verify the upstream login, open a broker session and issue a single-use authorization code."""

    def __init__(  # noqa: PLR0913 - keyword-only wiring of the callback's ports, one per collaborator
        self,
        *,
        context: SsoContext,
        transactions: LoginTransactionStorePort,
        upstream: UpstreamOidcPort,
        codes: AuthzCodeStorePort,
        sessions: BrokerSessionPort,
        refusal_audit: RefusalAuditBudgetPort,
    ) -> None:
        self._context = context
        self._transactions = transactions
        self._upstream = upstream
        self._codes = codes
        self._sessions = sessions
        self._refusal_audit = refusal_audit

    def execute(self, *, server_state: str, upstream_code: str, zone: NetworkZone) -> CallbackOutcome:
        """Complete the login transaction identified by ``server_state``."""
        transaction = self._transactions.consume(server_state)
        if transaction is None:
            raise UpstreamAuthenticationFailedError(
                "the login transaction is unknown, expired or already used"
            )
        if zone != transaction.zone:
            raise ChannelZoneDeniedError("the network zone changed during sign-in")

        id_token = self._upstream.exchange_code(
            code=upstream_code, code_verifier=transaction.upstream_code_verifier
        )
        identity = self._upstream.verify_id_token(id_token, nonce=transaction.upstream_nonce)
        principal = self._context.repository.find_principal_by_identity(identity.issuer, identity.subject)
        if principal is None:
            if transaction.purpose == OPERATOR_PURPOSE:
                self._audit_unlinked_operator_refusal(transaction, identity.issuer, identity.subject)
            raise IdentityNotProvisionedError("the identity is not linked to a principal")
        if transaction.purpose == OPERATOR_PURPOSE:
            return self._complete_operator(transaction, principal, identity.mfa_verified)
        app = self._context.active_app(transaction.app_slug)

        if principal.awaiting_first_sign_in:
            self._context.repository.activate_first_sign_in(
                tenant_id=transaction.tenant_id, principal_id=principal.principal_id
            )
        elif not principal.active:
            raise PrincipalInactiveError("the principal is not active")
        # The gate runs before a session exists, so a denied login never leaves session state behind.
        self._context.ticket_ttl(
            app=app,
            tenant_id=transaction.tenant_id,
            principal_id=principal.principal_id,
            zone=zone,
            mfa_verified=identity.mfa_verified,
        )
        session_id = self._sessions.create(
            principal_id=principal.principal_id,
            tenant_id=transaction.tenant_id,
            mfa_verified=identity.mfa_verified,
        )
        code = self._codes.issue(
            IssuedAuthzCode(
                principal_id=principal.principal_id,
                broker_session_id=session_id,
                app_slug=app.slug,
                tenant_id=transaction.tenant_id,
                code_challenge_s256=transaction.client_code_challenge,
                verified_zone=zone,
                mfa_verified=identity.mfa_verified,
            )
        )
        return CallbackOutcome(
            redirect_url=_with_query(
                transaction.client_redirect_uri, {"code": code, "state": transaction.client_state}
            ),
            session_id=session_id,
        )

    def _audit_unlinked_operator_refusal(
        self, transaction: LoginTransaction, issuer: str, subject: str
    ) -> None:
        """Audit the first few refusals per upstream identity; the refusal itself always happens.

        No principal exists for these identities, so the row carries none. The budget key is the
        issuer and subject, hashed by the limiter, and the subject is never written to the audit row.
        """
        if not self._refusal_audit.allow(f"{issuer}|{subject}"):
            return
        self._context.repository.record_audit(
            tenant_id=SYSTEM_AUDIT_TENANT_ID,
            principal_id=None,
            action="operator.denied",
            target_type=_OPERATOR_TARGET[0],
            target_id=_OPERATOR_TARGET[1],
            zone=transaction.zone,
        )

    def _complete_operator(
        self, transaction: LoginTransaction, principal: PrincipalView, mfa_verified: bool
    ) -> CallbackOutcome:
        """Open a console session for an active platform operator or delegated tenant admin with MFA.

        Every refusal is audited before the error propagates, and no session exists until all
        checks pass. The per-request admin gate checks the same facts again.
        """
        is_operator = principal.platform_operator
        admin_tenants = principal.administered_tenant_ids

        def audit(action: str) -> None:
            self._context.repository.record_audit(
                tenant_id=SYSTEM_AUDIT_TENANT_ID,
                principal_id=principal.principal_id,
                action=action,
                target_type=_OPERATOR_TARGET[0],
                target_id=_OPERATOR_TARGET[1],
                zone=transaction.zone,
            )
            if not is_operator:
                for tenant_id in sorted(admin_tenants):
                    self._context.repository.record_audit(
                        tenant_id=tenant_id,
                        principal_id=principal.principal_id,
                        action=action,
                        target_type=_OPERATOR_TARGET[0],
                        target_id=_OPERATOR_TARGET[1],
                        zone=transaction.zone,
                    )

        if not principal.active:
            audit("operator.denied")
            raise PrincipalInactiveError("the principal is not active")
        if not is_operator and not admin_tenants:
            audit("operator.denied")
            raise OperatorRequiredError("the console is limited to platform operators and tenant admins")
        if not mfa_verified:
            audit("operator.denied")
            raise MfaRequiredForZoneError("the console requires a multi-factor sign-in")
        session_tenant = SYSTEM_AUDIT_TENANT_ID if is_operator else min(admin_tenants, key=str)
        session_id = self._sessions.create(
            principal_id=principal.principal_id,
            tenant_id=session_tenant,
            mfa_verified=True,
            admin_session=True,
        )
        try:
            audit("operator.signed_in")
        except Exception:
            # Fail closed: a console session without its sign-in record must not survive.
            self._sessions.revoke(session_id)
            raise
        return CallbackOutcome(
            redirect_url=transaction.client_redirect_uri,
            session_id=session_id,
            admin_session=True,
        )


class RedeemBreakGlassTicket:
    """Redeem a CLI-issued single-use break-glass ticket on the management LAN during WAN outages."""

    def __init__(
        self,
        *,
        context: SsoContext,
        tickets: BreakGlassTicketStorePort,
        sessions: BrokerSessionPort,
    ) -> None:
        self._context = context
        self._tickets = tickets
        self._sessions = sessions

    def execute(self, *, ticket: str, zone: NetworkZone) -> str:
        """Consume ``ticket`` on ``lan`` only and return a console session id.

        Raises:
            ChannelZoneDeniedError: when called outside ``lan``.
            BreakGlassTicketInvalidError: when the ticket is unknown, expired, replayed or its
                principal is no longer an active platform operator.
        """
        if zone != "lan":
            raise ChannelZoneDeniedError("break-glass recovery is restricted strictly to the lan zone")
        consumed = self._tickets.consume_once(ticket)
        if consumed is None:
            self._context.repository.record_audit(
                tenant_id=SYSTEM_AUDIT_TENANT_ID,
                principal_id=None,
                action="operator.break_glass_denied",
                target_type=_OPERATOR_TARGET[0],
                target_id=_OPERATOR_TARGET[1],
                zone=zone,
            )
            raise BreakGlassTicketInvalidError("the break-glass ticket is unknown, expired or already used")
        principal = self._context.repository.get_principal_view(consumed.principal_id)
        if principal is None or not principal.active or not principal.platform_operator:
            self._context.repository.record_audit(
                tenant_id=SYSTEM_AUDIT_TENANT_ID,
                principal_id=None if principal is None else principal.principal_id,
                action="operator.break_glass_denied",
                target_type=_OPERATOR_TARGET[0],
                target_id=_OPERATOR_TARGET[1],
                zone=zone,
            )
            raise BreakGlassTicketInvalidError("the break-glass principal is not an active platform operator")
        session_id = self._sessions.create(
            principal_id=principal.principal_id,
            tenant_id=SYSTEM_AUDIT_TENANT_ID,
            mfa_verified=True,
            admin_session=True,
        )
        try:
            self._context.repository.record_audit(
                tenant_id=SYSTEM_AUDIT_TENANT_ID,
                principal_id=principal.principal_id,
                action="operator.break_glass_signed_in",
                target_type=_OPERATOR_TARGET[0],
                target_id=_OPERATOR_TARGET[1],
                zone=zone,
            )
        except Exception:
            self._sessions.revoke(session_id)
            raise
        return session_id


class ExchangeSsoCode:
    """Redeem a single-use authorization code and mint the application's tokens."""

    def __init__(
        self,
        *,
        context: SsoContext,
        codes: AuthzCodeStorePort,
        sessions: BrokerSessionPort,
    ) -> None:
        self._context = context
        self._codes = codes
        self._sessions = sessions

    def execute(self, *, app_slug: str, code: str, code_verifier: str, zone: NetworkZone) -> TokenBundle:
        """Redeem ``code`` for ``app_slug``; the code is consumed even when a later check fails."""
        record = self._codes.consume_once(code)
        if record is None:
            raise AuthorizationCodeInvalidError("the authorization code is unknown, expired or already used")
        if record.app_slug != app_slug:
            raise AppMismatchError("the authorization code was issued to another application")
        if not pkce_s256_matches(code_verifier, record.code_challenge_s256):
            raise AuthorizationCodeInvalidError("the PKCE verifier does not match the challenge")
        if zone != record.verified_zone:
            raise ChannelZoneDeniedError("the network zone differs from the one verified at sign-in")

        session = self._sessions.get_active(record.broker_session_id)
        if session is None or session.principal_id != record.principal_id:
            raise SsoSessionInvalidError("the broker session has ended")
        app = self._context.active_app(app_slug)
        ticket = self._context.mint_channel(
            app=app,
            tenant_id=record.tenant_id,
            principal_id=record.principal_id,
            zone=zone,
            mfa_verified=record.mfa_verified,
            session_id=session.session_id,
        )
        identity = self._context.tokens.app_identity(
            principal_id=record.principal_id,
            app_slug=app.slug,
            tenant_id=record.tenant_id,
        )
        return TokenBundle(id_token=identity, channel_ticket=ticket)


class RenewChannelTicket:
    """Issue a fresh channel ticket for a live broker session, re-evaluating policy each time."""

    def __init__(self, *, context: SsoContext, sessions: BrokerSessionPort) -> None:
        self._context = context
        self._sessions = sessions

    def execute(
        self,
        *,
        app_slug: str,
        broker_session_id: str,
        tenant_id: UUID,
        zone: NetworkZone,
    ) -> SignedToken:
        """Return a renewed ticket, or raise when the session, tenant, zone or MFA no longer qualifies."""
        session = self._sessions.get_active(broker_session_id)
        if session is None or session.tenant_id != tenant_id:
            raise SsoSessionInvalidError("the broker session has ended")
        app = self._context.active_app(app_slug)
        return self._context.mint_channel(
            app=app,
            tenant_id=tenant_id,
            principal_id=session.principal_id,
            zone=zone,
            mfa_verified=session.mfa_verified,
            session_id=session.session_id,
        )


class LogoutSso:
    """End one broker session. Application sessions are evicted by their own logout flow."""

    def __init__(self, *, sessions: BrokerSessionPort) -> None:
        self._sessions = sessions

    def execute(self, *, broker_session_id: str) -> bool:
        """Revoke the session; ``True`` when it existed."""
        return self._sessions.revoke(broker_session_id)


def _with_query(base: str, params: dict[str, str]) -> str:
    parts = urlsplit(base)
    query = urlencode(params)
    joined = f"{parts.query}&{query}" if parts.query else query
    return urlunsplit((parts.scheme, parts.netloc, parts.path, joined, parts.fragment))
