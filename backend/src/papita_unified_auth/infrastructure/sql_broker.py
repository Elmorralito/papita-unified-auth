"""PostgreSQL adapter for the broker's reads and audit writes.

Pre-tenant lookups (applications, tenants, upstream identities) run in an audited unscoped
session. Anything that belongs to a tenant (membership, subscription, channel policy, audit)
runs in a tenant-pinned session so row-level security applies.
"""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from papita.data import TenantSessionFactory
from sqlalchemy import select, update

from papita_unified_auth.application.ports import (
    BrokerRepositoryPort,
    PrincipalView,
    RegisteredAppView,
    TenantView,
)
from papita_unified_auth.domain.zones import (
    MAX_CHANNEL_TICKET_TTL_SECONDS,
    MIN_CHANNEL_TICKET_TTL_SECONDS,
    EffectiveZonePolicy,
    NetworkZone,
    parse_zone_set,
)
from papita_unified_auth.infrastructure.models import (
    AppRegistrationModel,
    AuditEventModel,
    ChannelAccessPolicyModel,
    ExternalIdentityModel,
    PrincipalModel,
    TenantAppSubscriptionModel,
    TenantMembershipModel,
    TenantModel,
)

_DEFAULT_TICKET_TTL = MAX_CHANNEL_TICKET_TTL_SECONDS


def _app_view(row: AppRegistrationModel) -> RegisteredAppView:
    return RegisteredAppView(
        app_id=row.id,
        slug=row.slug,
        active=row.status == "active",
        allowed_zones=parse_zone_set(row.allowed_zones),
        require_mfa_zones=parse_zone_set(row.require_mfa_zones),
        callback_uris=frozenset(row.callback_uris),
    )


class SqlBrokerRepository(BrokerRepositoryPort):
    """SQLAlchemy implementation of :class:`BrokerRepositoryPort`."""

    def __init__(self, sessions: TenantSessionFactory) -> None:
        self._sessions = sessions

    def get_app_by_slug(self, slug: str) -> RegisteredAppView | None:
        """Registered application with ``slug``."""
        with self._sessions.unscoped_session(reason="broker application lookup") as session:
            row = session.scalars(
                select(AppRegistrationModel).where(AppRegistrationModel.slug == slug)
            ).one_or_none()
            return None if row is None else _app_view(row)

    def get_app_by_m2m_hash(self, token_hash: str) -> RegisteredAppView | None:
        """Application whose machine credential digest equals ``token_hash``."""
        with self._sessions.unscoped_session(reason="machine credential lookup") as session:
            row = session.scalars(
                select(AppRegistrationModel).where(AppRegistrationModel.m2m_token_hash == token_hash)
            ).one_or_none()
            return None if row is None else _app_view(row)

    def get_tenant_by_slug(self, slug: str) -> TenantView | None:
        """Tenant with ``slug``."""
        with self._sessions.unscoped_session(reason="broker tenant lookup") as session:
            row = session.scalars(select(TenantModel).where(TenantModel.slug == slug)).one_or_none()
            if row is None:
                return None
            return TenantView(tenant_id=row.id, active=row.status == "active")

    def _administered_tenants(self, principal_id: UUID) -> frozenset[UUID]:
        now = datetime.now(UTC)
        with self._sessions.unscoped_session(reason="broker tenant admin lookup") as session:
            tenant_ids = list(
                session.scalars(
                    select(TenantModel.id).where(TenantModel.status == "active").order_by(TenantModel.id)
                )
            )
        administered: set[UUID] = set()
        for tenant_id in tenant_ids:
            with self._sessions.tenant_session(tenant_id) as session:
                row = session.execute(
                    select(TenantMembershipModel.expires_at).where(
                        TenantMembershipModel.tenant_id == tenant_id,
                        TenantMembershipModel.principal_id == principal_id,
                        TenantMembershipModel.status == "active",
                        TenantMembershipModel.tenant_admin.is_(True),
                    )
                ).one_or_none()
                if row is None:
                    continue
                expires_at = row.expires_at
                if expires_at is not None:
                    aware = expires_at if expires_at.tzinfo is not None else expires_at.replace(tzinfo=UTC)
                    if aware <= now:
                        continue
                administered.add(tenant_id)
        return frozenset(administered)

    def find_principal_by_identity(self, issuer: str, subject: str) -> PrincipalView | None:
        """Principal linked to the verified upstream ``(issuer, subject)``."""
        with self._sessions.unscoped_session(reason="upstream identity lookup") as session:
            row = session.scalars(
                select(PrincipalModel)
                .join(ExternalIdentityModel, ExternalIdentityModel.principal_id == PrincipalModel.id)
                .where(ExternalIdentityModel.issuer == issuer, ExternalIdentityModel.subject == subject)
            ).one_or_none()
            if row is None:
                return None
            principal_id = row.id
            status = row.status
            operator = bool(row.platform_operator)
        administered = self._administered_tenants(principal_id) if status == "active" else frozenset()
        return PrincipalView(
            principal_id=principal_id,
            active=status == "active",
            awaiting_first_sign_in=status == "invited",
            platform_operator=operator,
            administered_tenant_ids=administered,
        )

    def get_principal_view(self, principal_id: UUID) -> PrincipalView | None:
        """Principal lookup by id for console and LAN break-glass checks."""
        with self._sessions.unscoped_session(reason="broker principal lookup") as session:
            row = session.get(PrincipalModel, principal_id)
            if row is None:
                return None
            status = row.status
            operator = bool(row.platform_operator)
        administered = self._administered_tenants(principal_id) if status == "active" else frozenset()
        return PrincipalView(
            principal_id=principal_id,
            active=status == "active",
            awaiting_first_sign_in=status == "invited",
            platform_operator=operator,
            administered_tenant_ids=administered,
        )

    def activate_first_sign_in(self, *, tenant_id: UUID, principal_id: UUID) -> None:
        """Activate an invited principal and its invited membership; every other state is left alone."""
        with self._sessions.tenant_session(tenant_id) as session, session.begin():
            principal_activated = (
                session.execute(
                    update(PrincipalModel)
                    .where(PrincipalModel.id == principal_id, PrincipalModel.status == "invited")
                    .values(status="active", email_verified=True)
                    .returning(PrincipalModel.id)
                ).first()
                is not None
            )
            membership_activated = (
                session.execute(
                    update(TenantMembershipModel)
                    .where(
                        TenantMembershipModel.tenant_id == tenant_id,
                        TenantMembershipModel.principal_id == principal_id,
                        TenantMembershipModel.status == "invited",
                    )
                    .values(status="active")
                    .returning(TenantMembershipModel.id)
                ).first()
                is not None
            )
            if principal_activated or membership_activated:
                session.add(
                    AuditEventModel(
                        tenant_id=tenant_id,
                        actor_principal_id=principal_id,
                        actor_type="principal",
                        action="principal.first_sign_in",
                        target_type="principal",
                        target_id=str(principal_id),
                        network_zone=None,
                        metadata_json={
                            "principal_activated": principal_activated,
                            "membership_activated": membership_activated,
                        },
                    )
                )

    def load_policy(
        self, *, tenant_id: UUID, principal_id: UUID, app: RegisteredAppView
    ) -> EffectiveZonePolicy:
        """Assemble the three-layer zone policy; missing rows yield denial, never access."""
        with self._sessions.tenant_session(tenant_id) as session:
            principal = session.get(PrincipalModel, principal_id)
            tenant = session.get(TenantModel, tenant_id)
            membership = session.scalars(
                select(TenantMembershipModel).where(
                    TenantMembershipModel.tenant_id == tenant_id,
                    TenantMembershipModel.principal_id == principal_id,
                )
            ).one_or_none()
            subscription = session.scalars(
                select(TenantAppSubscriptionModel).where(
                    TenantAppSubscriptionModel.tenant_id == tenant_id,
                    TenantAppSubscriptionModel.app_id == app.app_id,
                )
            ).one_or_none()
            channel = None
            if membership is not None:
                channel = session.scalars(
                    select(ChannelAccessPolicyModel).where(
                        ChannelAccessPolicyModel.tenant_id == tenant_id,
                        ChannelAccessPolicyModel.membership_id == membership.id,
                        ChannelAccessPolicyModel.app_id == app.app_id,
                    )
                ).one_or_none()

            ticket_ttl = _DEFAULT_TICKET_TTL
            if channel is not None:
                ticket_ttl = min(
                    max(channel.max_ticket_ttl_seconds, MIN_CHANNEL_TICKET_TTL_SECONDS),
                    MAX_CHANNEL_TICKET_TTL_SECONDS,
                )
            return EffectiveZonePolicy(
                principal_active=principal is not None and principal.status == "active",
                membership_active=membership is not None and membership.status == "active",
                app_active=app.active,
                # A suspended or missing tenant collapses the policy like a disabled subscription, so
                # ticket renewals stop too and not only new sign-ins.
                tenant_subscription_enabled=(
                    tenant is not None
                    and tenant.status == "active"
                    and subscription is not None
                    and subscription.enabled
                ),
                app_allowed_zones=app.allowed_zones,
                tenant_zone_ceiling=(
                    parse_zone_set(subscription.zone_ceiling) if subscription is not None else frozenset()
                ),
                member_allowed_zones=parse_zone_set(channel.allowed_zones)
                if channel is not None
                else frozenset(),
                app_mfa_zones=app.require_mfa_zones,
                member_require_mfa=bool(channel.require_mfa) if channel is not None else False,
                max_ticket_ttl_seconds=ticket_ttl,
                membership_expires_at=membership.expires_at if membership is not None else None,
            )

    def record_audit(  # noqa: PLR0913 - keyword-only repository method mirroring the audit row fields
        self,
        *,
        tenant_id: UUID,
        principal_id: UUID | None,
        action: str,
        target_type: str,
        target_id: str,
        zone: NetworkZone | None,
    ) -> None:
        """Append one audit event in the tenant's scope (the table is append-only)."""
        with self._sessions.tenant_session(tenant_id) as session, session.begin():
            session.add(
                AuditEventModel(
                    tenant_id=tenant_id,
                    actor_principal_id=principal_id,
                    actor_type="principal" if principal_id is not None else "system",
                    action=action,
                    target_type=target_type,
                    target_id=target_id,
                    network_zone=zone,
                    metadata_json={},
                )
            )
