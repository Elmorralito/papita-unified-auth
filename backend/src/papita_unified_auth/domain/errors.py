"""Domain errors mapped to canonical platform error envelopes in presentation."""

from __future__ import annotations


class DomainError(Exception):
    """Base class for all domain-rule violations in Papita Unified Auth."""


class PrincipalInactiveError(DomainError):
    """Raised when a principal or tenant membership is not in an active state."""


class MembershipExpiredError(DomainError):
    """Raised when a time-boxed external membership has passed its expiry timestamp."""


class ChannelZoneDeniedError(DomainError):
    """Raised when a principal attempts to enter an application from an unpermitted zone."""


class OperatorRequiredError(DomainError):
    """Raised when someone who is not an active platform operator tries to sign in to the console."""


class MfaRequiredForZoneError(DomainError):
    """Raised when the requested network zone requires MFA proof absent from the session."""


class ManifestValidationError(DomainError):
    """Raised when an application access manifest or role permission set violates invariants."""


class ManifestBreakingChangeError(DomainError):
    """Raised when activating a manifest would orphan active grants or scope instances."""


class CustomRolesDisabledError(DomainError):
    """Raised when creating a custom role on an application that disables custom roles."""


class InvalidGrantScopeError(DomainError):
    """Raised when a role grant omits, mis-types or mismatches its target scope instance."""


class StaleSyncRevisionError(DomainError):
    """Raised when an incoming sync revision is older than or equal to the applied revision."""


class SsoRequestInvalidError(DomainError):
    """Raised when a single sign-on request names an unknown, inactive or unregistered party or parameter."""


class SsoSessionInvalidError(DomainError):
    """Raised when a broker SSO session is absent, expired, revoked or belongs to another tenant."""


class AuthorizationCodeInvalidError(DomainError):
    """Raised when an authorization code is unknown, already used, expired or fails PKCE."""


class UpstreamAuthenticationFailedError(DomainError):
    """Raised when the upstream identity provider's response fails verification."""


class IdentityNotProvisionedError(DomainError):
    """Raised when a verified upstream identity has no linked principal in the registry."""


class AppMismatchError(DomainError):
    """Raised when a caller acts on an application other than the one it authenticated as."""


class M2MAuthenticationError(DomainError):
    """Raised when a machine-to-machine application credential is missing, unknown or disabled."""


class ScopeParentMissingError(DomainError):
    """Raised when a scope event names a parent the hub has not received (or that is inactive) yet."""


class NotSubscribedError(DomainError):
    """Raised when a tenant has not enabled the application the request targets."""


class ManifestUnavailableError(DomainError):
    """Raised when an application has no published manifest, so no scope, role or grant can be validated."""


class UnknownRoleError(DomainError):
    """Raised when a grant names a role the active manifest or the tenant's custom roles do not define."""


class InvalidGrantExpiryError(DomainError):
    """Raised when a grant expiry is past, missing for an external member, or beyond the membership."""


class RegistryEntityNotFoundError(DomainError):
    """Raised when an addressed membership, grant, scope or role does not exist in the tenant."""


class ChannelPolicyInvalidError(DomainError):
    """Raised when a member's channel policy exceeds the zone ceilings or the ticket TTL bounds."""


class InvalidMembershipTransitionError(DomainError):
    """Raised when a membership or principal status change is not an allowed lifecycle step."""


class InvalidInvitationError(DomainError):
    """Raised when an invitation is malformed or lacks the bounded expiry an external member needs."""


class DirectoryUnavailableError(DomainError):
    """Raised when the upstream identity directory rejects or cannot serve an administrative call."""


class DirectoryNotConfiguredError(DomainError):
    """Raised when an identity-directory operation is requested but no directory is configured."""


class InvalidTenantError(DomainError):
    """Raised when a tenant slug, display name or update is malformed."""


class InvalidSubscriptionError(DomainError):
    """Raised when a subscription zone ceiling is missing, unknown or outside what the app allows."""


class AlreadyExistsError(DomainError):
    """Raised when a tenant or application is registered under a slug that is already taken."""


class InvalidAppError(DomainError):
    """Raised when an application registration or update breaks a rule (zones, origins, callbacks)."""


class LastOperatorProtectedError(DomainError):
    """Raised when an action would demote or disable the last active platform operator."""


class BreakGlassTicketInvalidError(DomainError):
    """Raised when a LAN break-glass recovery ticket is unknown, expired, replayed or ineligible."""


class DelegatedAdminForbiddenError(DomainError):
    """Raised when a delegated tenant admin attempts a platform-only or cross-tenant action."""
