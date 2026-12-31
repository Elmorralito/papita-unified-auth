"""Composition of the single sign-on services from settings and live connections.

Returns ``None`` when the broker is not configured, so the SSO routes answer 503 instead of
starting a flow that cannot finish.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from typing import Any

from papita.auth.tokens import TokenService
from papita.data import TenantSessionFactory
from papita.redis import FailurePolicy, KeyBuilder, SlidingWindowRateLimiter
from papita.redis.sessions import RedisSessionStore

from papita_unified_auth.application.access_views import (
    ReadAccessState,
    ReadMembers,
    ReadPrincipalDetail,
)
from papita_unified_auth.application.admin import (
    AdminContext,
    InviteMember,
    QueryAuditEvents,
    ReadChannelPolicies,
    SetChannelPolicy,
    SetMembershipStatus,
    SetPrincipalStatus,
    SetTenantAdmin,
    SignOutPrincipal,
)
from papita_unified_auth.application.app_admin import (
    AppAdminContext,
    ReadApps,
    ReadManifests,
    RegisterApp,
    RotateCredential,
    SetAppStatus,
    UpdateApp,
)
from papita_unified_auth.application.operator import (
    ListPlatformOperators,
    ReadOperator,
    SetPlatformOperator,
)
from papita_unified_auth.application.ports import BrokerRepositoryPort, BrokerSessionPort
from papita_unified_auth.application.registry import (
    DeactivateCustomRole,
    DefineCustomRole,
    GetGrantsSnapshot,
    GrantRole,
    PublishAppManifest,
    RegistryContext,
    RevokeGrant,
    SyncScopeInstances,
)
from papita_unified_auth.application.registry_ports import AdminDirectoryPort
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
from papita_unified_auth.application.tenancy import (
    CreateTenant,
    ReadSubscriptions,
    ReadTenants,
    SetSubscription,
    UpdateTenant,
)
from papita_unified_auth.domain.apps import parse_webhook_allowlist
from papita_unified_auth.infrastructure.clock import SystemClock
from papita_unified_auth.infrastructure.cognito import build_cognito_upstream
from papita_unified_auth.infrastructure.cognito_admin import build_cognito_directory
from papita_unified_auth.infrastructure.credentials import ApiTokenMinter
from papita_unified_auth.infrastructure.redis_sso import (
    RedisAuthzCodeStore,
    RedisBreakGlassTicketStore,
    RedisBrokerSessionStore,
    RedisLoginTransactionStore,
)
from papita_unified_auth.infrastructure.sql_admin import SqlAdminStore
from papita_unified_auth.infrastructure.sql_app_admin import SqlAppAdminStore
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from papita_unified_auth.infrastructure.sql_registry import (
    SqlAdminDirectory,
    SqlManifestStore,
    SqlRegistryStore,
)
from papita_unified_auth.infrastructure.tokens import PapitaTokenMint, build_token_service
from papita_unified_auth.settings import AppSettings

APP_NAME = "papita-unified-auth"
ADMIN_KEY_APP_NAME = "papita-unified-auth-admin"
_AUTHORIZE_LIMIT = (30, 60)
_OPERATOR_LOGIN_LIMIT = (10, 60)
_BREAK_GLASS_LIMIT = (5, 300)
_CALLBACK_LIMIT = (60, 60)
_LOGOUT_LIMIT = (60, 60)
# Audited refusals per upstream identity: the first five in a rolling day are written, the rest are
# refused without a row. The refusal itself is never skipped.
_UNLINKED_REFUSAL_AUDIT = (5, 86_400)
_TOKEN_LIMIT = (120, 60)
_REGISTRY_LIMIT = (120, 60)


@dataclass(frozen=True, slots=True)
class SsoServices:
    """Everything the SSO routes need, built once at start-up."""

    repository: BrokerRepositoryPort
    sessions: BrokerSessionPort
    tokens: TokenService
    start: StartSsoAuthorize
    start_operator: StartOperatorSignIn
    complete: CompleteCognitoCallback
    exchange: ExchangeSsoCode
    renew: RenewChannelTicket
    logout: LogoutSso
    authorize_limiter: SlidingWindowRateLimiter
    operator_login_limiter: SlidingWindowRateLimiter
    callback_limiter: SlidingWindowRateLimiter
    logout_limiter: SlidingWindowRateLimiter
    token_limiter: SlidingWindowRateLimiter
    session_cookie_max_age: int
    admin_session_cookie_max_age: int


def build_broker_sessions(
    settings: AppSettings,
    redis_client: Any,
) -> RedisBrokerSessionStore:
    """Build the dual-keyspace session store (SSO application sessions + shorter admin console sessions)."""
    sso_keys = KeyBuilder(APP_NAME, settings.environment.value)
    admin_keys = KeyBuilder(ADMIN_KEY_APP_NAME, settings.environment.value)
    sso_store = RedisSessionStore(
        redis_client,
        sso_keys,
        idle_timeout=settings.sso_session_idle_seconds,
        absolute_timeout=settings.sso_session_absolute_seconds,
    )
    admin_store = RedisSessionStore(
        redis_client,
        admin_keys,
        idle_timeout=settings.admin_session_idle_seconds,
        absolute_timeout=settings.admin_session_absolute_seconds,
    )
    return RedisBrokerSessionStore(sso_store, admin_store=admin_store)


def build_sso_services(
    settings: AppSettings,
    *,
    sessions: TenantSessionFactory,
    redis_client: Any,
) -> SsoServices | None:
    """Assemble the SSO services, or ``None`` when the broker is not configured."""
    if not settings.sso_configured:
        return None
    issuer = _require(settings.broker_issuer, "broker_issuer")
    callback_url = _require(settings.broker_callback_url, "broker_callback_url")
    region = _require(settings.cognito_region, "cognito_region")
    user_pool_id = _require(settings.cognito_user_pool_id, "cognito_user_pool_id")
    client_id = _require(settings.cognito_client_id, "cognito_client_id")
    domain = _require(settings.cognito_domain, "cognito_domain")
    channel_key = _require(settings.channel_private_key, "channel_private_key")
    identity_key = _require(settings.app_identity_private_key, "app_identity_private_key")

    keys = KeyBuilder(APP_NAME, settings.environment.value)
    token_service = build_token_service(
        issuer=issuer,
        channel_private_key=channel_key.get_secret_value(),
        app_identity_private_key=identity_key.get_secret_value(),
    )
    mint = PapitaTokenMint(token_service)
    repository = SqlBrokerRepository(sessions)
    upstream = build_cognito_upstream(
        region=region,
        user_pool_id=user_pool_id,
        client_id=client_id,
        domain=domain,
        redirect_uri=callback_url,
    )
    transactions = RedisLoginTransactionStore(redis_client, keys)
    codes = RedisAuthzCodeStore(redis_client, keys)
    broker_sessions = build_broker_sessions(settings, redis_client)
    context = SsoContext(repository=repository, clock=SystemClock(), tokens=mint)

    return SsoServices(
        repository=repository,
        sessions=broker_sessions,
        tokens=token_service,
        start=StartSsoAuthorize(context=context, transactions=transactions, upstream=upstream),
        start_operator=StartOperatorSignIn(transactions=transactions, upstream=upstream),
        complete=CompleteCognitoCallback(
            context=context,
            transactions=transactions,
            upstream=upstream,
            codes=codes,
            sessions=broker_sessions,
            refusal_audit=RateLimitedRefusalAuditBudget(
                SlidingWindowRateLimiter(
                    redis_client,
                    keys,
                    limit=_UNLINKED_REFUSAL_AUDIT[0],
                    window_seconds=_UNLINKED_REFUSAL_AUDIT[1],
                    failure_policy=FailurePolicy.OPEN,
                    name="sso-unlinked-refusal",
                )
            ),
        ),
        exchange=ExchangeSsoCode(context=context, codes=codes, sessions=broker_sessions),
        renew=RenewChannelTicket(context=context, sessions=broker_sessions),
        logout=LogoutSso(sessions=broker_sessions),
        authorize_limiter=_limiter(redis_client, keys, "sso-authorize", _AUTHORIZE_LIMIT),
        operator_login_limiter=_limiter(redis_client, keys, "admin-session-login", _OPERATOR_LOGIN_LIMIT),
        callback_limiter=_limiter(redis_client, keys, "sso-callback", _CALLBACK_LIMIT),
        logout_limiter=_limiter(redis_client, keys, "sso-logout", _LOGOUT_LIMIT),
        token_limiter=_limiter(redis_client, keys, "sso-token", _TOKEN_LIMIT),
        session_cookie_max_age=settings.sso_session_idle_seconds,
        admin_session_cookie_max_age=settings.admin_session_idle_seconds,
    )


def _require[T](value: T | None, name: str) -> T:
    """Return ``value`` or fail loudly; only reachable if ``sso_configured`` and this module disagree."""
    if value is None:
        raise ValueError(f"{name} is required when single sign-on is configured")
    return value


class RateLimitedRefusalAuditBudget:
    """The refusal-audit budget on the papita sliding-window limiter.

    It opens when Redis is unreachable, so a Redis outage can only add audit rows, never hide one
    or change the refusal. The key is hashed by the limiter.
    """

    def __init__(self, limiter: SlidingWindowRateLimiter) -> None:
        self._limiter = limiter

    def allow(self, key: str) -> bool:
        """Spend one unit of ``key``'s budget; ``True`` while it still has room."""
        return self._limiter.hit(key).allowed


def _limiter(
    redis_client: Any,
    keys: KeyBuilder,
    name: str,
    limit: tuple[int, int],
) -> SlidingWindowRateLimiter:
    """Authentication endpoints fail closed when the limiter store is unreachable."""
    return SlidingWindowRateLimiter(
        redis_client,
        keys,
        limit=limit[0],
        window_seconds=limit[1],
        failure_policy=FailurePolicy.CLOSED,
        name=name,
    )


@dataclass(frozen=True, slots=True)
class RegistryServices:
    """Manifest registry, scope sync and grant governance; needs only the database and Redis."""

    repository: BrokerRepositoryPort
    admins: AdminDirectoryPort
    publish: PublishAppManifest
    sync_scopes: SyncScopeInstances
    snapshot: GetGrantsSnapshot
    grant: GrantRole
    revoke: RevokeGrant
    define_role: DefineCustomRole
    deactivate_role: DeactivateCustomRole
    machine_limiter: SlidingWindowRateLimiter


def build_registry_services(
    settings: AppSettings, *, sessions: TenantSessionFactory, redis_client: Any
) -> RegistryServices:
    """Assemble the registry services; independent of the single sign-on configuration."""
    keys = KeyBuilder(APP_NAME, settings.environment.value)
    context = RegistryContext(
        manifests=SqlManifestStore(sessions),
        registry=SqlRegistryStore(sessions),
        clock=SystemClock(),
    )
    return RegistryServices(
        repository=SqlBrokerRepository(sessions),
        admins=SqlAdminDirectory(sessions),
        publish=PublishAppManifest(context=context),
        sync_scopes=SyncScopeInstances(context=context),
        snapshot=GetGrantsSnapshot(context=context),
        grant=GrantRole(context=context),
        revoke=RevokeGrant(context=context),
        define_role=DefineCustomRole(context=context),
        deactivate_role=DeactivateCustomRole(context=context),
        machine_limiter=_limiter(redis_client, keys, "registry-machine", _REGISTRY_LIMIT),
    )


_AUDIT_CURSOR_PURPOSE = b"papita-unified-auth/audit-cursor/v1"


@dataclass(frozen=True, slots=True)
class AdminServices:
    """Channel policies, audit explorer, invitations and lifecycle for platform operators."""

    set_channel_policy: SetChannelPolicy
    read_channel_policies: ReadChannelPolicies
    audit: QueryAuditEvents
    invite: InviteMember
    membership_status: SetMembershipStatus
    tenant_admin: SetTenantAdmin
    principal_status: SetPrincipalStatus
    sign_out: SignOutPrincipal
    read_tenants: ReadTenants
    create_tenant: CreateTenant
    update_tenant: UpdateTenant
    read_subscriptions: ReadSubscriptions
    set_subscription: SetSubscription
    read_operator: ReadOperator
    list_operators: ListPlatformOperators
    set_operator: SetPlatformOperator
    read_principal: ReadPrincipalDetail
    read_members: ReadMembers
    read_access: ReadAccessState
    read_apps: ReadApps
    register_app: RegisterApp
    update_app: UpdateApp
    set_app_status: SetAppStatus
    rotate_credential: RotateCredential
    read_manifests: ReadManifests
    sessions: BrokerSessionPort
    operator_login_limiter: SlidingWindowRateLimiter
    break_glass_limiter: SlidingWindowRateLimiter
    redeem_break_glass: RedeemBreakGlassTicket
    admin_session_cookie_max_age: int


def build_admin_services(
    settings: AppSettings, *, sessions: TenantSessionFactory, redis_client: Any
) -> AdminServices:
    """Assemble the administration services.

    The identity directory is enabled only when the Cognito user pool is configured; without it
    invitations answer 503 while everything that needs no upstream call keeps working. Broker
    sessions share the SSO and admin key spaces, so revoking here ends a person's sessions.
    """
    keys = KeyBuilder(APP_NAME, settings.environment.value)
    broker_sessions = build_broker_sessions(settings, redis_client)
    directory = (
        build_cognito_directory(region=settings.cognito_region, user_pool_id=settings.cognito_user_pool_id)
        if settings.cognito_region and settings.cognito_user_pool_id
        else None
    )
    cursor_key = hmac.new(
        settings.session_secret.get_secret_value().encode(), _AUDIT_CURSOR_PURPOSE, hashlib.sha256
    ).digest()
    clock = SystemClock()
    context = AdminContext(
        store=SqlAdminStore(sessions),
        sessions=broker_sessions,
        clock=clock,
        cursor_key=cursor_key,
        directory=directory,
    )
    webhook_allowlist = parse_webhook_allowlist(
        cidrs=settings.webhook_allowed_cidrs,
        suffixes=settings.webhook_allowed_suffixes,
    )
    apps = AppAdminContext(
        store=SqlAppAdminStore(sessions),
        minter=ApiTokenMinter(),
        webhook_allowlist=webhook_allowlist,
    )
    break_glass_sso_context = SsoContext(
        repository=SqlBrokerRepository(sessions),
        clock=clock,
        tokens=None,  # type: ignore[arg-type]  # break-glass opens a server-side admin session only
    )
    break_glass_tickets = RedisBreakGlassTicketStore(redis_client, keys)
    return AdminServices(
        set_channel_policy=SetChannelPolicy(context=context),
        read_channel_policies=ReadChannelPolicies(context=context),
        audit=QueryAuditEvents(context=context),
        invite=InviteMember(context=context),
        membership_status=SetMembershipStatus(context=context),
        tenant_admin=SetTenantAdmin(context=context),
        principal_status=SetPrincipalStatus(context=context),
        sign_out=SignOutPrincipal(context=context),
        read_tenants=ReadTenants(context=context),
        create_tenant=CreateTenant(context=context),
        update_tenant=UpdateTenant(context=context),
        read_subscriptions=ReadSubscriptions(context=context),
        set_subscription=SetSubscription(context=context),
        read_operator=ReadOperator(context=context),
        list_operators=ListPlatformOperators(context=context),
        set_operator=SetPlatformOperator(context=context),
        read_principal=ReadPrincipalDetail(context=context),
        read_members=ReadMembers(context=context),
        read_access=ReadAccessState(context=context),
        read_apps=ReadApps(context=apps),
        register_app=RegisterApp(context=apps),
        update_app=UpdateApp(context=apps),
        set_app_status=SetAppStatus(context=apps),
        rotate_credential=RotateCredential(context=apps),
        read_manifests=ReadManifests(context=apps),
        sessions=broker_sessions,
        operator_login_limiter=_limiter(redis_client, keys, "admin-session-login", _OPERATOR_LOGIN_LIMIT),
        break_glass_limiter=_limiter(redis_client, keys, "admin-break-glass", _BREAK_GLASS_LIMIT),
        redeem_break_glass=RedeemBreakGlassTicket(
            context=break_glass_sso_context,
            tickets=break_glass_tickets,
            sessions=broker_sessions,
        ),
        admin_session_cookie_max_age=settings.admin_session_idle_seconds,
    )
