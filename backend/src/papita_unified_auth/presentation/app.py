"""App factory: wires settings, error mapping, readiness checks and routers."""

from __future__ import annotations

import redis
from fastapi import FastAPI
from papita.core import ErrorRegistry
from papita.core.logging import configure_logging
from papita.data import TenantSessionFactory, build_engine
from papita.web import HealthRegistry, create_app
from sqlalchemy.orm import sessionmaker

from papita_unified_auth import __version__
from papita_unified_auth.domain.errors import (
    AlreadyExistsError,
    AppMismatchError,
    AuthorizationCodeInvalidError,
    BreakGlassTicketInvalidError,
    ChannelPolicyInvalidError,
    ChannelZoneDeniedError,
    CustomRolesDisabledError,
    DelegatedAdminForbiddenError,
    DirectoryNotConfiguredError,
    DirectoryUnavailableError,
    DomainError,
    IdentityNotProvisionedError,
    InvalidAppError,
    InvalidGrantExpiryError,
    InvalidGrantScopeError,
    InvalidInvitationError,
    InvalidMembershipTransitionError,
    InvalidSubscriptionError,
    InvalidTenantError,
    LastOperatorProtectedError,
    M2MAuthenticationError,
    ManifestBreakingChangeError,
    ManifestUnavailableError,
    ManifestValidationError,
    MembershipExpiredError,
    MfaRequiredForZoneError,
    NotSubscribedError,
    OperatorRequiredError,
    PrincipalInactiveError,
    RegistryEntityNotFoundError,
    ScopeParentMissingError,
    SsoRequestInvalidError,
    SsoSessionInvalidError,
    StaleSyncRevisionError,
    UnknownRoleError,
    UpstreamAuthenticationFailedError,
)
from papita_unified_auth.infrastructure import health as checks
from papita_unified_auth.infrastructure.database import TENANCY
from papita_unified_auth.infrastructure.wiring import (
    build_admin_services,
    build_registry_services,
    build_sso_services,
)
from papita_unified_auth.presentation.admin_router import governance_router
from papita_unified_auth.presentation.apps_router import apps_router
from papita_unified_auth.presentation.operator_router import operator_router
from papita_unified_auth.presentation.registry_router import admin_router
from papita_unified_auth.presentation.registry_router import internal_router as registry_internal_router
from papita_unified_auth.presentation.routers import router
from papita_unified_auth.presentation.sso_router import internal_router, public_router, wellknown_router
from papita_unified_auth.presentation.tenancy_router import tenancy_router
from papita_unified_auth.settings import AppSettings, get_settings


def register_domain_errors(errors: ErrorRegistry) -> ErrorRegistry:
    """Register domain exception classes with HTTP status codes and safe public messages."""
    errors.register(DomainError, http_status=422, code="DOMAIN_RULE_VIOLATED")
    errors.register(
        PrincipalInactiveError,
        http_status=403,
        code="PRINCIPAL_INACTIVE",
        message="The account or membership is not active.",
    )
    errors.register(
        MembershipExpiredError,
        http_status=403,
        code="MEMBERSHIP_EXPIRED",
        message="The tenant membership has expired.",
    )
    errors.register(
        ChannelZoneDeniedError,
        http_status=403,
        code="CHANNEL_ZONE_DENIED",
        message="Access to this application is not permitted from the current network zone.",
    )
    errors.register(
        OperatorRequiredError,
        http_status=403,
        code="ADMIN_FORBIDDEN",
        message="This console is limited to platform operators.",
    )
    errors.register(
        MfaRequiredForZoneError,
        http_status=403,
        code="MFA_REQUIRED_FOR_ZONE",
        message="Multi-factor authentication is required for this network zone.",
    )
    errors.register(
        ManifestValidationError,
        http_status=422,
        code="MANIFEST_VALIDATION_FAILED",
        message="The access manifest or role definition failed validation.",
    )
    errors.register(
        ManifestBreakingChangeError,
        http_status=409,
        code="MANIFEST_BREAKING_CHANGE",
        message="The manifest removes roles or scope types referenced by active grants.",
    )
    errors.register(
        CustomRolesDisabledError,
        http_status=422,
        code="CUSTOM_ROLES_DISABLED",
        message="Custom roles are not enabled for this application.",
    )
    errors.register(
        InvalidGrantScopeError,
        http_status=422,
        code="INVALID_GRANT_SCOPE",
        message="The role grant target scope is invalid for this role.",
    )
    errors.register(
        StaleSyncRevisionError,
        http_status=409,
        code="STALE_SYNC_REVISION",
        message="The sync payload revision is older than the currently applied state.",
    )
    errors.register(
        SsoRequestInvalidError,
        http_status=422,
        code="SSO_REQUEST_INVALID",
        message="The sign-in request is invalid.",
    )
    errors.register(
        SsoSessionInvalidError,
        http_status=401,
        code="SSO_SESSION_INVALID",
        message="Your session has ended. Sign in again.",
    )
    errors.register(
        AuthorizationCodeInvalidError,
        http_status=401,
        code="AUTHORIZATION_CODE_INVALID",
        message="The authorization code is invalid, expired or already used.",
    )
    errors.register(
        UpstreamAuthenticationFailedError,
        http_status=401,
        code="UPSTREAM_AUTHENTICATION_FAILED",
        message="The sign-in could not be completed.",
    )
    errors.register(
        IdentityNotProvisionedError,
        http_status=403,
        code="IDENTITY_NOT_PROVISIONED",
        message="This account is not enabled for any application.",
    )
    errors.register(
        AppMismatchError,
        http_status=403,
        code="APP_MISMATCH",
        message="The authorization code was not issued to this application.",
    )
    errors.register(
        M2MAuthenticationError,
        http_status=401,
        code="M2M_AUTHENTICATION_FAILED",
        message="The application credential is missing or invalid.",
    )
    errors.register(
        NotSubscribedError,
        http_status=409,
        code="APP_NOT_SUBSCRIBED",
        message="The tenant is not subscribed to this application.",
    )
    errors.register(
        ManifestUnavailableError,
        http_status=409,
        code="MANIFEST_UNAVAILABLE",
        message="The application has not published an access manifest.",
    )
    errors.register(
        ScopeParentMissingError,
        http_status=409,
        code="SCOPE_PARENT_MISSING",
        message="The parent scope has not been synchronised yet; retry after it.",
    )
    errors.register(
        UnknownRoleError,
        http_status=422,
        code="UNKNOWN_ROLE",
        message="The role is not defined for this application.",
    )
    errors.register(
        InvalidGrantExpiryError,
        http_status=422,
        code="INVALID_GRANT_EXPIRY",
        message="The grant expiry is missing, in the past or outlasts the membership.",
    )
    errors.register(
        RegistryEntityNotFoundError,
        http_status=404,
        code="NOT_FOUND",
        message="The requested resource does not exist.",
    )
    errors.register(
        ChannelPolicyInvalidError,
        http_status=422,
        code="CHANNEL_POLICY_INVALID",
        message="The channel policy exceeds the allowed zones or ticket lifetime.",
    )
    errors.register(
        InvalidMembershipTransitionError,
        http_status=409,
        code="INVALID_STATUS_TRANSITION",
        message="The status change is not an allowed step from the current status.",
    )
    errors.register(
        InvalidInvitationError,
        http_status=422,
        code="INVALID_INVITATION",
        message="The invitation is invalid.",
    )
    errors.register(
        InvalidTenantError,
        http_status=422,
        code="INVALID_TENANT",
        message="The tenant slug, name or update is invalid.",
    )
    errors.register(
        InvalidSubscriptionError,
        http_status=422,
        code="INVALID_SUBSCRIPTION",
        message="The subscription is invalid for this application.",
    )
    errors.register(
        InvalidAppError,
        http_status=422,
        code="INVALID_APP",
        message="The application settings are invalid.",
    )
    errors.register(
        AlreadyExistsError,
        http_status=409,
        code="ALREADY_EXISTS",
        message="A resource with this slug already exists.",
    )
    errors.register(
        DirectoryUnavailableError,
        http_status=502,
        code="DIRECTORY_UNAVAILABLE",
        message="The identity directory could not complete the request. Retry the same call.",
    )
    errors.register(
        DirectoryNotConfiguredError,
        http_status=503,
        code="DIRECTORY_NOT_CONFIGURED",
        message="No identity directory is configured.",
    )
    errors.register(
        LastOperatorProtectedError,
        http_status=409,
        code="LAST_OPERATOR_PROTECTED",
        message="The last active platform operator cannot be demoted or disabled.",
    )
    errors.register(
        BreakGlassTicketInvalidError,
        http_status=401,
        code="BREAK_GLASS_TICKET_INVALID",
        message="The break-glass recovery ticket is invalid, expired or already used.",
    )
    errors.register(
        DelegatedAdminForbiddenError,
        http_status=403,
        code="ADMIN_FORBIDDEN",
        message="This administrative action exceeds your delegated tenant authority.",
    )
    return errors


def build_app(settings: AppSettings | None = None) -> FastAPI:
    """Build the ASGI app; tests pass their own settings."""
    settings = settings or get_settings()
    configure_logging(
        service=settings.service_name,
        environment=settings.environment.value,
        level=settings.log_level,
        json_output=settings.log_json,
    )

    errors = register_domain_errors(ErrorRegistry())

    health = HealthRegistry()
    engine = build_engine(settings.database_url, application_name=settings.service_name)
    health.add("database", checks.database_check(engine))
    client = redis.Redis.from_url(
        settings.redis_url.get_secret_value(), socket_timeout=2, socket_connect_timeout=2
    )
    health.add("redis", checks.redis_check(client))

    sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
    sso = build_sso_services(settings, sessions=sessions, redis_client=client)
    registry = build_registry_services(settings, sessions=sessions, redis_client=client)
    admin = build_admin_services(settings, sessions=sessions, redis_client=client)

    app = create_app(
        settings,
        routers=[
            router,
            public_router,
            wellknown_router,
            admin_router,
            governance_router,
            tenancy_router,
            apps_router,
            operator_router,
        ],
        health=health,
        error_registry=errors,
        version=__version__,
    )
    # Machine-only routes sit outside the public ``/api`` prefix so the edge never forwards them.
    app.include_router(internal_router)
    app.include_router(registry_internal_router)
    # None when the broker is not configured; the SSO routes then answer 503.
    app.state.sso = sso
    app.state.registry = registry
    app.state.admin = admin
    return app
