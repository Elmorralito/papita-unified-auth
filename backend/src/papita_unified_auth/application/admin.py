"""Use cases of access administration: channel policies, audit explorer, invitations and lifecycle."""

from __future__ import annotations

import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from papita.core.pagination import (
    InvalidCursorError,
    PageRequest,
    PageResult,
    decode_cursor,
    encode_cursor,
)

from papita_unified_auth.application.admin_ports import (
    AdminStorePort,
    AdminTx,
    AuditFilter,
    AuditPosition,
    AuditRecord,
    ChannelPolicyView,
    PrincipalRecord,
)
from papita_unified_auth.application.ports import (
    BrokerSessionPort,
    Clock,
    IdentityDirectoryPort,
    RegisteredAppView,
)
from papita_unified_auth.application.registry import Actor, enqueue_batch
from papita_unified_auth.application.registry_ports import AuditEntry
from papita_unified_auth.domain.admin import (
    check_membership_transition,
    check_principal_transition,
    membership_gives_access,
    normalize_email,
    validate_channel_policy,
    validate_invitation_expiry,
)
from papita_unified_auth.domain.entities import MembershipKind, MembershipStatus, PrincipalStatus
from papita_unified_auth.domain.errors import (
    DelegatedAdminForbiddenError,
    DirectoryNotConfiguredError,
    InvalidInvitationError,
    LastOperatorProtectedError,
    NotSubscribedError,
    PrincipalInactiveError,
    RegistryEntityNotFoundError,
)

logger = logging.getLogger(__name__)

_CURSOR_VERSION = 1
_MAX_DISPLAY_NAME = 255


@dataclass(frozen=True, slots=True)
class AdminContext:
    """Shared dependencies of the administration use cases."""

    store: AdminStorePort
    sessions: BrokerSessionPort
    clock: Clock
    cursor_key: bytes
    directory: IdentityDirectoryPort | None = None

    def require_directory(self) -> IdentityDirectoryPort:
        """The identity directory, or a clear failure when none is configured."""
        if self.directory is None:
            raise DirectoryNotConfiguredError("no identity directory is configured")
        return self.directory


def _audit(
    tx: AdminTx, actor: Actor, *, action: str, target_type: str, target_id: str, **metadata: Any
) -> None:
    tx.record_audit(
        AuditEntry(
            actor_principal_id=actor.principal_id,
            actor_type=actor.actor_type,
            action=action,
            target_type=target_type,
            target_id=target_id,
            metadata=metadata,
        )
    )


def _notify_apps(tx: AdminTx, *, tenant_id: UUID, membership_id: UUID, now: datetime) -> int:
    """Queue a sync for every subscribed application so each learns the member's new state."""
    apps = tx.subscribed_apps()
    for app in apps:
        revision = tx.bump_revision(app.app_id)
        enqueue_batch(
            tx, app=app, tenant_id=tenant_id, revision=revision, membership_ids=[membership_id], now=now
        )
    return len(apps)


# --- channel policies -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SetChannelPolicy:
    """Set where, how long and with which MFA a member may reach one application."""

    context: AdminContext

    def execute(  # noqa: PLR0913 - keyword-only use-case input
        self,
        *,
        app: RegisteredAppView,
        tenant_id: UUID,
        membership_id: UUID,
        allowed_zones: list[str],
        require_mfa: bool,
        max_ticket_ttl_seconds: int,
        actor: Actor,
    ) -> ChannelPolicyView:
        """Validate against the app and subscription ceilings, then store and audit the policy."""
        with self.context.store.transaction(tenant_id) as tx:
            subscription = tx.subscription(app.app_id)
            if subscription is None or not subscription.enabled:
                raise NotSubscribedError(f"tenant is not subscribed to application {app.slug!r}")
            if tx.membership(membership_id) is None:
                raise RegistryEntityNotFoundError("the membership does not exist in this tenant")
            zones = validate_channel_policy(
                requested_zones=allowed_zones,
                ceiling=app.allowed_zones & subscription.zone_ceiling,
                max_ticket_ttl_seconds=max_ticket_ttl_seconds,
            )
            policy = ChannelPolicyView(
                membership_id=membership_id,
                app_id=app.app_id,
                allowed_zones=zones,
                require_mfa=require_mfa,
                max_ticket_ttl_seconds=max_ticket_ttl_seconds,
            )
            tx.save_channel_policy(policy)
            _audit(
                tx,
                actor,
                action="channel_policy.set",
                target_type="channel_access_policy",
                target_id=str(membership_id),
                app=app.slug,
                zones=sorted(zones),
                require_mfa=require_mfa,
                max_ticket_ttl_seconds=max_ticket_ttl_seconds,
            )
            return policy


@dataclass(frozen=True, slots=True)
class ReadChannelPolicies:
    """Read member channel policies of one application."""

    context: AdminContext

    def one(self, *, app: RegisteredAppView, tenant_id: UUID, membership_id: UUID) -> ChannelPolicyView:
        """The member's policy; a member without one has no access, which is reported as not found."""
        with self.context.store.transaction(tenant_id) as tx:
            policy = tx.channel_policy(membership_id, app.app_id)
        if policy is None:
            raise RegistryEntityNotFoundError("the member has no channel policy for this application")
        return policy

    def all(self, *, app: RegisteredAppView, tenant_id: UUID) -> tuple[ChannelPolicyView, ...]:
        """Every member policy of the tenant for the application."""
        with self.context.store.transaction(tenant_id) as tx:
            return tx.channel_policies(app.app_id)


# --- audit explorer ---------------------------------------------------------------------------


def _encode_position(context: AdminContext, tenant_id: UUID, record: AuditRecord) -> str:
    return encode_cursor(
        {
            "v": _CURSOR_VERSION,
            "t": str(tenant_id),
            "o": record.occurred_at.astimezone(UTC).isoformat(),
            "i": str(record.event_id),
        },
        key=context.cursor_key,
    )


def _decode_position(context: AdminContext, tenant_id: UUID, cursor: str) -> AuditPosition:
    payload = decode_cursor(cursor, key=context.cursor_key)
    try:
        if payload["v"] != _CURSOR_VERSION or payload["t"] != str(tenant_id):
            raise InvalidCursorError()
        occurred_at = datetime.fromisoformat(payload["o"])
        position = AuditPosition(occurred_at=occurred_at, event_id=UUID(payload["i"]))
    except (KeyError, TypeError, ValueError) as exc:
        raise InvalidCursorError() from exc
    if occurred_at.tzinfo is None:
        raise InvalidCursorError()
    return position


@dataclass(frozen=True, slots=True)
class QueryAuditEvents:
    """Page through a tenant's audit log, newest first, with signed opaque cursors."""

    context: AdminContext

    def execute(
        self, *, tenant_id: UUID, audit_filter: AuditFilter, page: PageRequest
    ) -> PageResult[AuditRecord]:
        """One page of matching events; the cursor is bound to the tenant and tamper-evident."""
        after = _decode_position(self.context, tenant_id, page.cursor) if page.cursor else None
        with self.context.store.transaction(tenant_id) as tx:
            rows = tx.list_audit(audit_filter, after=after, limit=page.limit + 1)
        items = rows[: page.limit]
        has_more = len(rows) > page.limit
        next_cursor = _encode_position(self.context, tenant_id, items[-1]) if has_more and items else None
        return PageResult(items=items, next_cursor=next_cursor)


# --- invitations ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class InvitationOutcome:
    """What an invitation did; repeating it changes nothing further."""

    principal_id: UUID
    membership_id: UUID
    membership_status: str
    created_principal: bool
    created_membership: bool


@dataclass(frozen=True, slots=True)
class InviteMember:
    """Invite a person into a tenant: upstream user first, then principal, identity and membership."""

    context: AdminContext

    def execute(  # noqa: PLR0913 - keyword-only use-case input
        self,
        *,
        tenant_id: UUID,
        email: str,
        display_name: str,
        kind: MembershipKind,
        expires_at: datetime | None,
        actor: Actor,
    ) -> InvitationOutcome:
        """Create what is missing and leave existing people and memberships untouched.

        The upstream user is created before any local row so a directory failure leaves nothing
        behind, and a retry finds the upstream user again instead of duplicating it. The invited
        principal and membership become active at the first verified sign-in.
        """
        now = self.context.clock.now()
        address = normalize_email(email)
        name = display_name.strip()
        if not name or len(name) > _MAX_DISPLAY_NAME:
            raise InvalidInvitationError("the invitation needs a display name of up to 255 characters")
        expiry = validate_invitation_expiry(kind=kind, expires_at=expires_at, now=now)
        tenant = self.context.store.get_tenant(tenant_id)
        if tenant is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        if not tenant.active:
            raise InvalidInvitationError("the tenant is not active")

        principal, created_principal = self._ensure_principal(address, name)
        with self.context.store.transaction(tenant_id) as tx:
            existing = tx.find_membership_of(principal.principal_id)
            if existing is not None:
                return InvitationOutcome(
                    principal.principal_id, existing.membership_id, existing.status, created_principal, False
                )
            membership_id = tx.add_membership(
                principal_id=principal.principal_id,
                kind=kind,
                invited_by=actor.principal_id,
                expires_at=expiry,
            )
            _audit(
                tx,
                actor,
                action="member.invited",
                target_type="tenant_membership",
                target_id=str(membership_id),
                kind=kind.value,
                new_principal=created_principal,
            )
        return InvitationOutcome(
            principal.principal_id, membership_id, MembershipStatus.INVITED.value, created_principal, True
        )

    def _ensure_principal(self, address: str, name: str) -> tuple[PrincipalRecord, bool]:
        store = self.context.store
        principal = store.find_principal_by_email(address)
        if principal is not None and principal.status == PrincipalStatus.DISABLED.value:
            raise PrincipalInactiveError("the person's account is disabled")
        if principal is not None and store.identities(principal.principal_id):
            return principal, False
        provisioned = self.context.require_directory().invite_user(email=address, display_name=name)
        created = principal is None
        if principal is None:
            principal = store.create_principal(email=address, display_name=name)
        store.link_identity(
            principal_id=principal.principal_id, issuer=provisioned.issuer, subject=provisioned.subject
        )
        return principal, created


# --- membership lifecycle ---------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class MembershipStatusOutcome:
    """Result of a membership status change."""

    membership_id: UUID
    status: str
    changed: bool
    apps_notified: int


@dataclass(frozen=True, slots=True)
class SetMembershipStatus:
    """Suspend, reinstate or revoke a member of one tenant and tell every subscribed application."""

    context: AdminContext

    def execute(
        self, *, tenant_id: UUID, membership_id: UUID, status: str, actor: Actor
    ) -> MembershipStatusOutcome:
        """Apply the transition; leaving ``active`` also ends the person's broker sessions.

        Sessions are revoked even when the status was already not active, so a retry after a
        failure between commit and revocation still converges to a locked-out member.
        """
        now = self.context.clock.now()
        notified = 0
        with self.context.store.transaction(tenant_id) as tx:
            membership = tx.membership(membership_id)
            if membership is None:
                raise RegistryEntityNotFoundError("the membership does not exist in this tenant")
            if (
                not actor.is_platform_operator
                and membership.principal_id == actor.principal_id
                and not membership_gives_access(status)
            ):
                raise DelegatedAdminForbiddenError(
                    "a tenant administrator cannot suspend or revoke their own membership"
                )
            changed = check_membership_transition(membership.status, status)
            if changed:
                tx.set_membership_status(membership_id, status)
                _audit(
                    tx,
                    actor,
                    action="membership.status_changed",
                    target_type="tenant_membership",
                    target_id=str(membership_id),
                    previous=membership.status,
                    current=status,
                )
                if membership_gives_access(membership.status) != membership_gives_access(status):
                    notified = _notify_apps(tx, tenant_id=tenant_id, membership_id=membership_id, now=now)
        if not membership_gives_access(status):
            self.context.sessions.revoke_all(membership.principal_id)
        return MembershipStatusOutcome(membership_id, status, changed, notified)


@dataclass(frozen=True, slots=True)
class TenantAdminOutcome:
    """Result of changing a member's delegated ``tenant_admin`` flag."""

    membership_id: UUID
    tenant_admin: bool
    changed: bool
    sessions_revoked: int


@dataclass(frozen=True, slots=True)
class SetTenantAdmin:
    """Grant or revoke delegated ``tenant_admin`` privileges on a tenant membership."""

    context: AdminContext

    def execute(
        self,
        *,
        tenant_id: UUID,
        membership_id: UUID,
        tenant_admin: bool,
        actor: Actor,
    ) -> TenantAdminOutcome:
        """Update ``tenant_admin`` inside ``tenant_id`` and revoke sessions when demoting.

        Raises:
            RegistryEntityNotFoundError: when the tenant or membership does not exist.
            PrincipalInactiveError: when promoting a non-active membership or non-active principal.
            DelegatedAdminForbiddenError: when a non-operator ``tenant_admin`` attempts self-demotion.
        """
        if self.context.store.get_tenant(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        with self.context.store.transaction(tenant_id) as tx:
            membership = tx.membership(membership_id)
            if membership is None:
                raise RegistryEntityNotFoundError("the membership does not exist in this tenant")
            if (
                not tenant_admin
                and not actor.is_platform_operator
                and membership.principal_id == actor.principal_id
            ):
                raise DelegatedAdminForbiddenError(
                    "a tenant administrator cannot remove their own tenant-admin role"
                )
            if tenant_admin:
                if not membership_gives_access(membership.status):
                    raise PrincipalInactiveError(
                        "only an active tenant membership can hold tenant-admin authority"
                    )
                if membership.expires_at is not None and membership.expires_at <= self.context.clock.now():
                    raise PrincipalInactiveError("an expired membership cannot hold tenant-admin authority")
                principal = self.context.store.get_principal(membership.principal_id)
                if principal is None or principal.status != PrincipalStatus.ACTIVE.value:
                    raise PrincipalInactiveError("only an active principal can hold tenant-admin authority")
            changed = membership.tenant_admin != tenant_admin
            if changed:
                tx.set_membership_tenant_admin(membership_id, tenant_admin=tenant_admin)
                _audit(
                    tx,
                    actor,
                    action="tenant_admin.granted" if tenant_admin else "tenant_admin.revoked",
                    target_type="tenant_membership",
                    target_id=str(membership_id),
                    previous=membership.tenant_admin,
                    tenant_admin=tenant_admin,
                )
        revoked = 0
        if not tenant_admin:
            revoked = self.context.sessions.revoke_all(membership.principal_id)
        return TenantAdminOutcome(
            membership_id=membership_id,
            tenant_admin=tenant_admin,
            changed=changed,
            sessions_revoked=revoked,
        )


# --- principal lifecycle ----------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PrincipalStatusOutcome:
    """Result of a principal-wide lifecycle action."""

    principal_id: UUID
    status: str
    changed: bool
    tenants_notified: int


@dataclass(frozen=True, slots=True)
class SetPrincipalStatus:
    """Disable or re-enable a person across every tenant and application."""

    context: AdminContext

    def execute(self, *, principal_id: UUID, status: str, actor: Actor) -> PrincipalStatusOutcome:
        """Apply the change locally first, then in the upstream directory.

        Disabling secures the local state before calling the upstream directory, so a directory
        outage can never leave access open; the call is safe to repeat until it succeeds.
        """
        principal = self._principal(principal_id)
        changed = check_principal_transition(principal.status, status)
        if (
            status != PrincipalStatus.ACTIVE.value
            and principal.platform_operator
            and principal.status == PrincipalStatus.ACTIVE.value
            and self.context.store.count_active_platform_operators(excluding=principal_id) == 0
        ):
            raise LastOperatorProtectedError("cannot disable the last active platform operator")
        identities = self.context.store.identities(principal_id)
        if status == PrincipalStatus.ACTIVE.value:
            if identities:
                directory = self.context.require_directory()
                for identity in identities:
                    directory.enable_user(subject=identity.subject)
            self.context.store.set_principal_status(principal_id, status)
            notified = self._fan_out(principal_id, actor, action="principal.enabled", notify=True)
            return PrincipalStatusOutcome(principal_id, status, changed, notified)

        self.context.store.set_principal_status(principal_id, status)
        self.context.sessions.revoke_all(principal_id)
        notified = self._fan_out(principal_id, actor, action="principal.disabled", notify=True)
        if identities:
            directory = self.context.require_directory()
            for identity in identities:
                directory.disable_user(subject=identity.subject)
        return PrincipalStatusOutcome(principal_id, status, changed, notified)

    def _principal(self, principal_id: UUID) -> PrincipalRecord:
        principal = self.context.store.get_principal(principal_id)
        if principal is None:
            raise RegistryEntityNotFoundError("the principal does not exist")
        return principal

    def _fan_out(self, principal_id: UUID, actor: Actor, *, action: str, notify: bool) -> int:
        return fan_out_principal(self.context, principal_id, actor, action=action, notify=notify)


@dataclass(frozen=True, slots=True)
class SignOutPrincipal:
    """End every session of a person at the broker and the upstream directory."""

    context: AdminContext

    def execute(self, *, principal_id: UUID, actor: Actor) -> int:
        """Revoke broker sessions, audit in each tenant, then invalidate upstream tokens.

        Returns:
            How many broker sessions were removed.
        """
        if self.context.store.get_principal(principal_id) is None:
            raise RegistryEntityNotFoundError("the principal does not exist")
        identities = self.context.store.identities(principal_id)
        removed = self.context.sessions.revoke_all(principal_id)
        fan_out_principal(self.context, principal_id, actor, action="principal.signed_out", notify=False)
        if identities:
            directory = self.context.require_directory()
            for identity in identities:
                directory.sign_out(subject=identity.subject)
        return removed


def fan_out_principal(
    context: AdminContext, principal_id: UUID, actor: Actor, *, action: str, notify: bool
) -> int:
    """Audit an action in every tenant the person belongs to, optionally syncing each application.

    Tenant data is only reachable through a tenant session, so each tenant is visited in turn.

    Returns:
        How many tenants the person belongs to.
    """
    now = context.clock.now()
    visited = 0
    for tenant_id in context.store.tenant_ids():
        with context.store.transaction(tenant_id) as tx:
            membership = tx.find_membership_of(principal_id)
            if membership is None:
                continue
            visited += 1
            _audit(
                tx,
                actor,
                action=action,
                target_type="principal",
                target_id=str(principal_id),
                membership_status=membership.status,
            )
            if notify:
                _notify_apps(tx, tenant_id=tenant_id, membership_id=membership.membership_id, now=now)
    return visited
