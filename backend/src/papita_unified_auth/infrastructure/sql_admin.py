"""PostgreSQL adapters for access administration.

Tenant data (memberships, channel policies, audit events) is only reachable through a tenant-pinned
session. People and their upstream identities are global (Ring 1) and use audited unscoped sessions.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from uuid import UUID

from papita.data import TenantSessionFactory
from papita.data.outbox import DEAD, PENDING
from sqlalchemy import and_, func, or_, select, update
from sqlalchemy.exc import IntegrityError

from papita_unified_auth.application.admin_ports import (
    AdminTx,
    AuditFilter,
    AuditPosition,
    AuditRecord,
    ChannelPolicyView,
    LinkedIdentity,
    MemberRecord,
    PrincipalRecord,
    SubscriptionRecord,
    TenantRecord,
)
from papita_unified_auth.application.ports import TenantView
from papita_unified_auth.application.registry_ports import (
    AuditEntry,
    GrantView,
    MembershipView,
    SubscribedApp,
)
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.domain.entities import MembershipKind
from papita_unified_auth.domain.errors import (
    AlreadyExistsError,
    LastOperatorProtectedError,
    RegistryEntityNotFoundError,
)
from papita_unified_auth.domain.registry import ScopeRecord
from papita_unified_auth.domain.zones import NetworkZone, parse_zone_set
from papita_unified_auth.infrastructure.models import (
    OUTBOX_TABLE,
    AppRegistrationModel,
    AuditEventModel,
    ChannelAccessPolicyModel,
    ExternalIdentityModel,
    PrincipalModel,
    PrincipalRoleGrantModel,
    ScopeInstanceModel,
    TenantAppSubscriptionModel,
    TenantMembershipModel,
    TenantModel,
)
from papita_unified_auth.infrastructure.sql_registry import (
    GRANT_SYNC_TOPIC,
    SqlRegistryTx,
    _aware,
    _grant_view,
    _scope_record,
)

_COGNITO_PROVIDER = "cognito"
_ERROR_CLASS_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,63}$")
_HTTP_ANSWER_RE = re.compile(r"the application answered (\d{3})\b")
_DELIVERY_FAILED_RE = re.compile(r"delivery failed: ([A-Za-z_][A-Za-z0-9_]{0,63})\b")


def _sanitize_outbox_error_class(last_error: str | None) -> str | None:
    """Extract only a closed error class label from ``outbox_events.last_error`` (never URLs or payloads)."""
    if not last_error:
        return None
    head, sep, detail = last_error.partition(":")
    prefix = head.strip()
    rest = detail.strip() if sep else ""
    http_match = _HTTP_ANSWER_RE.search(rest)
    delivery_match = _DELIVERY_FAILED_RE.search(rest)
    result = "DeliveryFailed"
    if http_match is not None:
        result = f"HttpStatus{http_match.group(1)}"
    elif delivery_match is not None:
        result = delivery_match.group(1)
    elif rest == "the application has no sync webhook registered":
        result = "WebhookNotConfigured"
    elif rest in {
        "the sync webhook must use https",
        "the sync webhook target is not permitted",
        "the sync webhook host could not be resolved",
    }:
        result = "WebhookTargetBlocked"
    elif _ERROR_CLASS_RE.fullmatch(prefix):
        result = prefix
    return result


def _policy_view(row: ChannelAccessPolicyModel) -> ChannelPolicyView:
    return ChannelPolicyView(
        membership_id=row.membership_id,
        app_id=row.app_id,
        allowed_zones=parse_zone_set(row.allowed_zones),
        require_mfa=row.require_mfa,
        max_ticket_ttl_seconds=row.max_ticket_ttl_seconds,
    )


def _audit_record(row: AuditEventModel) -> AuditRecord:
    occurred_at = _aware(row.occurred_at)
    if occurred_at is None:  # pragma: no cover - the column is NOT NULL
        raise ValueError("audit event has no timestamp")
    return AuditRecord(
        event_id=row.id,
        occurred_at=occurred_at,
        actor_principal_id=row.actor_principal_id,
        actor_type=row.actor_type,
        action=row.action,
        target_type=row.target_type,
        target_id=row.target_id,
        network_zone=row.network_zone,
        correlation_id=row.correlation_id,
        metadata=dict(row.metadata_json),
    )


def _tenant_record(row: TenantModel) -> TenantRecord:
    return TenantRecord(tenant_id=row.id, slug=row.slug, display_name=row.display_name, status=row.status)


def _principal_record(row: PrincipalModel) -> PrincipalRecord:
    return PrincipalRecord(
        principal_id=row.id,
        email=row.primary_email,
        display_name=row.display_name,
        status=row.status,
        platform_operator=bool(row.platform_operator),
    )


class SqlAdminTx(SqlRegistryTx):
    """:class:`AdminTx` over one tenant-pinned SQLAlchemy session."""

    def subscribed_apps(self) -> tuple[SubscribedApp, ...]:
        """Every application the tenant has a subscription row for, ordered by slug."""
        rows = self._s.execute(
            select(AppRegistrationModel.id, AppRegistrationModel.slug)
            .join(TenantAppSubscriptionModel, TenantAppSubscriptionModel.app_id == AppRegistrationModel.id)
            .where(TenantAppSubscriptionModel.tenant_id == self._tenant_id)
            .order_by(AppRegistrationModel.slug)
        ).all()
        return tuple(SubscribedApp(app_id=row.id, slug=row.slug) for row in rows)

    def subscriptions(self) -> tuple[SubscriptionRecord, ...]:
        """Every subscription of the tenant, disabled ones included, ordered by application slug."""
        rows = self._s.execute(
            select(TenantAppSubscriptionModel, AppRegistrationModel.slug)
            .join(AppRegistrationModel, AppRegistrationModel.id == TenantAppSubscriptionModel.app_id)
            .where(TenantAppSubscriptionModel.tenant_id == self._tenant_id)
            .order_by(AppRegistrationModel.slug)
        ).all()
        return tuple(
            SubscriptionRecord(
                app_id=subscription.app_id,
                app_slug=slug,
                enabled=subscription.enabled,
                zone_ceiling=parse_zone_set(subscription.zone_ceiling),
                last_sync_revision=subscription.last_sync_revision,
            )
            for subscription, slug in rows
        )

    def save_subscription(self, app_id: UUID, *, enabled: bool, zone_ceiling: frozenset[NetworkZone]) -> None:
        """Create the subscription at revision 0 or change its enablement and ceiling."""
        zones: list[str] = sorted(zone_ceiling)
        row = self._s.scalars(
            select(TenantAppSubscriptionModel)
            .where(
                TenantAppSubscriptionModel.tenant_id == self._tenant_id,
                TenantAppSubscriptionModel.app_id == app_id,
            )
            .with_for_update()
        ).one_or_none()
        if row is None:
            self._s.add(
                TenantAppSubscriptionModel(
                    tenant_id=self._tenant_id,
                    app_id=app_id,
                    enabled=enabled,
                    zone_ceiling=zones,
                    last_sync_revision=0,
                )
            )
            return
        row.enabled = enabled
        row.zone_ceiling = zones

    def tenant_record(self) -> TenantRecord | None:
        """The tenant this transaction is bound to."""
        row = self._s.get(TenantModel, self._tenant_id)
        return None if row is None else _tenant_record(row)

    def update_tenant(self, *, display_name: str | None, status: str | None) -> None:
        """Change the name and/or status; ``None`` leaves a field alone."""
        values: dict[str, str] = {}
        if display_name is not None:
            values["display_name"] = display_name
        if status is not None:
            values["status"] = status
        if values:
            self._s.execute(update(TenantModel).where(TenantModel.id == self._tenant_id).values(**values))

    def members(self) -> tuple[MemberRecord, ...]:
        """Every member of the tenant with their person, ordered by email."""
        rows = self._s.execute(
            select(TenantMembershipModel, PrincipalModel)
            .join(PrincipalModel, PrincipalModel.id == TenantMembershipModel.principal_id)
            .where(TenantMembershipModel.tenant_id == self._tenant_id)
            .order_by(PrincipalModel.primary_email)
        ).all()
        return tuple(
            MemberRecord(
                membership_id=membership.id,
                principal_id=principal.id,
                email=principal.primary_email,
                display_name=principal.display_name,
                principal_status=principal.status,
                kind=MembershipKind(membership.membership_kind),
                status=membership.status,
                expires_at=_aware(membership.expires_at),
                tenant_admin=bool(membership.tenant_admin),
            )
            for membership, principal in rows
        )

    def grants(self, app_id: UUID) -> tuple[GrantView, ...]:
        """Non-revoked grants of the tenant for ``app_id``, oldest first."""
        rows = self._s.scalars(
            select(PrincipalRoleGrantModel)
            .where(
                PrincipalRoleGrantModel.tenant_id == self._tenant_id,
                PrincipalRoleGrantModel.app_id == app_id,
                PrincipalRoleGrantModel.revoked_at.is_(None),
            )
            .order_by(PrincipalRoleGrantModel.created_at, PrincipalRoleGrantModel.id)
        )
        return tuple(_grant_view(row) for row in rows)

    def scopes(self, app_id: UUID) -> tuple[ScopeRecord, ...]:
        """Every scope node of the tenant for ``app_id``, ordered by type then name."""
        rows = self._s.scalars(
            select(ScopeInstanceModel)
            .where(ScopeInstanceModel.tenant_id == self._tenant_id, ScopeInstanceModel.app_id == app_id)
            .order_by(ScopeInstanceModel.scope_type, ScopeInstanceModel.display_name, ScopeInstanceModel.id)
        )
        return tuple(_scope_record(row) for row in rows)

    def channel_policy(self, membership_id: UUID, app_id: UUID) -> ChannelPolicyView | None:
        """The member's policy for ``app_id``."""
        row = self._s.scalars(
            select(ChannelAccessPolicyModel).where(
                ChannelAccessPolicyModel.tenant_id == self._tenant_id,
                ChannelAccessPolicyModel.membership_id == membership_id,
                ChannelAccessPolicyModel.app_id == app_id,
            )
        ).one_or_none()
        return None if row is None else _policy_view(row)

    def channel_policies(self, app_id: UUID) -> tuple[ChannelPolicyView, ...]:
        """Every member policy of the tenant for ``app_id``."""
        rows = self._s.scalars(
            select(ChannelAccessPolicyModel)
            .where(
                ChannelAccessPolicyModel.tenant_id == self._tenant_id,
                ChannelAccessPolicyModel.app_id == app_id,
            )
            .order_by(ChannelAccessPolicyModel.membership_id)
        )
        return tuple(_policy_view(row) for row in rows)

    def save_channel_policy(self, policy: ChannelPolicyView) -> None:
        """Insert or replace the policy of ``(membership, app)``."""
        row = self._s.scalars(
            select(ChannelAccessPolicyModel).where(
                ChannelAccessPolicyModel.tenant_id == self._tenant_id,
                ChannelAccessPolicyModel.membership_id == policy.membership_id,
                ChannelAccessPolicyModel.app_id == policy.app_id,
            )
        ).one_or_none()
        zones: list[str] = sorted(policy.allowed_zones)
        if row is None:
            self._s.add(
                ChannelAccessPolicyModel(
                    tenant_id=self._tenant_id,
                    membership_id=policy.membership_id,
                    app_id=policy.app_id,
                    allowed_zones=zones,
                    require_mfa=policy.require_mfa,
                    max_ticket_ttl_seconds=policy.max_ticket_ttl_seconds,
                )
            )
            return
        row.allowed_zones = zones
        row.require_mfa = policy.require_mfa
        row.max_ticket_ttl_seconds = policy.max_ticket_ttl_seconds

    def find_membership_of(self, principal_id: UUID) -> MembershipView | None:
        """The principal's membership of this tenant."""
        row = self._s.scalars(
            select(TenantMembershipModel).where(
                TenantMembershipModel.tenant_id == self._tenant_id,
                TenantMembershipModel.principal_id == principal_id,
            )
        ).one_or_none()
        if row is None:
            return None
        return MembershipView(
            membership_id=row.id,
            principal_id=row.principal_id,
            kind=MembershipKind(row.membership_kind),
            status=row.status,
            expires_at=_aware(row.expires_at),
            tenant_admin=bool(row.tenant_admin),
        )

    def add_membership(
        self,
        *,
        principal_id: UUID,
        kind: MembershipKind,
        invited_by: UUID | None,
        expires_at: datetime | None,
    ) -> UUID:
        """Create an ``invited`` membership."""
        row = TenantMembershipModel(
            tenant_id=self._tenant_id,
            principal_id=principal_id,
            membership_kind=kind.value,
            status="invited",
            invited_by=invited_by,
            expires_at=expires_at,
        )
        self._s.add(row)
        self._s.flush()
        return row.id

    def set_membership_status(self, membership_id: UUID, status: str) -> None:
        """Move a membership to ``status``."""
        self._s.execute(
            update(TenantMembershipModel)
            .where(
                TenantMembershipModel.tenant_id == self._tenant_id,
                TenantMembershipModel.id == membership_id,
            )
            .values(status=status)
        )

    def set_membership_tenant_admin(self, membership_id: UUID, *, tenant_admin: bool) -> None:
        """Set a membership's delegated ``tenant_admin`` flag."""
        self._s.execute(
            update(TenantMembershipModel)
            .where(
                TenantMembershipModel.tenant_id == self._tenant_id,
                TenantMembershipModel.id == membership_id,
            )
            .values(tenant_admin=tenant_admin)
        )

    def outbox_sync_metrics(self, app_id: UUID, *, now: datetime) -> tuple[int, int | None, str | None]:
        """Count pending outbox events and extract oldest age + sanitized error class for ``app_id``."""
        t = OUTBOX_TABLE.c
        rows = (
            self._s.execute(
                select(t.tenant_id, t.status, t.payload, t.created_at, t.last_error).where(
                    t.topic == GRANT_SYNC_TOPIC,
                    t.status.in_((PENDING, DEAD)),
                    or_(t.tenant_id == str(self._tenant_id), t.tenant_id.is_(None)),
                )
            )
            .mappings()
            .all()
        )
        target_app = str(app_id)
        target_tenant = str(self._tenant_id)
        pending_created: list[datetime] = []
        errored: list[tuple[datetime, str]] = []
        for row in rows:
            payload = row["payload"]
            if not isinstance(payload, dict) or str(payload.get("app_id")) != target_app:
                continue
            batch = payload.get("batch")
            batch_tenant = batch.get("tenant_id") if isinstance(batch, dict) else None
            row_tenant = row["tenant_id"] or batch_tenant
            if str(row_tenant) != target_tenant:
                continue
            created = _aware(row["created_at"]) or now
            if row["status"] == PENDING:
                pending_created.append(created)
            if row["last_error"]:
                errored.append((created, str(row["last_error"])))
        pending_count = len(pending_created)
        oldest_age: int | None = None
        if pending_created:
            oldest = min(pending_created)
            oldest_age = max(0, int((now - oldest).total_seconds()))
        last_error_class: str | None = None
        if errored:
            _, latest_raw = max(errored, key=lambda item: item[0])
            last_error_class = _sanitize_outbox_error_class(latest_raw)
        return pending_count, oldest_age, last_error_class

    def list_audit(
        self, audit_filter: AuditFilter, *, after: AuditPosition | None, limit: int
    ) -> tuple[AuditRecord, ...]:
        """Newest-first events; the tenant predicate is explicit on top of row-level security."""
        query = select(AuditEventModel).where(AuditEventModel.tenant_id == self._tenant_id)
        if audit_filter.action is not None:
            query = query.where(AuditEventModel.action == audit_filter.action)
        if audit_filter.actor_principal_id is not None:
            query = query.where(AuditEventModel.actor_principal_id == audit_filter.actor_principal_id)
        if audit_filter.target_type is not None:
            query = query.where(AuditEventModel.target_type == audit_filter.target_type)
        if audit_filter.target_id is not None:
            query = query.where(AuditEventModel.target_id == audit_filter.target_id)
        if audit_filter.network_zone is not None:
            query = query.where(AuditEventModel.network_zone == audit_filter.network_zone)
        if audit_filter.correlation_id is not None:
            query = query.where(AuditEventModel.correlation_id == audit_filter.correlation_id)
        if audit_filter.since is not None:
            query = query.where(AuditEventModel.occurred_at >= audit_filter.since)
        if audit_filter.until is not None:
            query = query.where(AuditEventModel.occurred_at < audit_filter.until)
        if after is not None:
            query = query.where(
                or_(
                    AuditEventModel.occurred_at < after.occurred_at,
                    and_(
                        AuditEventModel.occurred_at == after.occurred_at,
                        AuditEventModel.id < after.event_id,
                    ),
                )
            )
        query = query.order_by(AuditEventModel.occurred_at.desc(), AuditEventModel.id.desc()).limit(limit)
        return tuple(_audit_record(row) for row in self._s.scalars(query))


class SqlAdminStore:
    """Tenant transactions plus global lookups (:class:`AdminStorePort`)."""

    def __init__(self, sessions: TenantSessionFactory) -> None:
        self._sessions = sessions

    @contextmanager
    def transaction(self, tenant_id: UUID) -> Iterator[AdminTx]:
        """Commit on success, roll back on any error."""
        with self._sessions.tenant_session(tenant_id) as session, session.begin():
            yield SqlAdminTx(session, tenant_id)

    def get_tenant(self, tenant_id: UUID) -> TenantView | None:
        """The tenant, if it exists."""
        with self._sessions.unscoped_session(reason="administration tenant lookup") as session:
            row = session.get(TenantModel, tenant_id)
            return None if row is None else TenantView(tenant_id=row.id, active=row.status == "active")

    def tenant_ids(self) -> tuple[UUID, ...]:
        """Every tenant id."""
        with self._sessions.unscoped_session(reason="administration tenant enumeration") as session:
            return tuple(session.scalars(select(TenantModel.id).order_by(TenantModel.id)))

    def list_tenants(self) -> tuple[TenantRecord, ...]:
        """Every tenant ordered by slug."""
        with self._sessions.unscoped_session(reason="administration tenant listing") as session:
            return tuple(
                _tenant_record(row) for row in session.scalars(select(TenantModel).order_by(TenantModel.slug))
            )

    def get_tenant_record(self, tenant_id: UUID) -> TenantRecord | None:
        """The tenant with its name and status."""
        with self._sessions.unscoped_session(reason="administration tenant lookup") as session:
            row = session.get(TenantModel, tenant_id)
            return None if row is None else _tenant_record(row)

    def create_tenant(
        self, *, tenant_id: UUID, slug: str, display_name: str, audit: AuditEntry
    ) -> TenantRecord:
        """Insert the tenant and its audit event in one transaction scoped to the new tenant."""
        try:
            with self._sessions.tenant_session(tenant_id) as session, session.begin():
                taken = session.scalars(
                    select(TenantModel.id).where(func.lower(TenantModel.slug) == slug.lower())
                ).first()
                if taken is not None:
                    raise AlreadyExistsError("a tenant with this slug already exists")
                row = TenantModel(id=tenant_id, slug=slug, display_name=display_name, status="active")
                session.add(row)
                session.flush()
                SqlAdminTx(session, tenant_id).record_audit(audit)
                return _tenant_record(row)
        except IntegrityError as exc:
            raise AlreadyExistsError("a tenant with this slug already exists") from exc

    def find_principal_by_email(self, email: str) -> PrincipalRecord | None:
        """Principal by case-insensitive email."""
        with self._sessions.unscoped_session(reason="administration principal lookup") as session:
            row = session.scalars(
                select(PrincipalModel).where(func.lower(PrincipalModel.primary_email) == email.lower())
            ).one_or_none()
            return None if row is None else _principal_record(row)

    def get_principal(self, principal_id: UUID) -> PrincipalRecord | None:
        """Principal by id."""
        with self._sessions.unscoped_session(reason="administration principal lookup") as session:
            row = session.get(PrincipalModel, principal_id)
            return None if row is None else _principal_record(row)

    def create_principal(self, *, email: str, display_name: str) -> PrincipalRecord:
        """Create an ``invited`` principal; the email is stored lower-case."""
        with (
            self._sessions.unscoped_session(reason="administration principal creation") as session,
            session.begin(),
        ):
            row = PrincipalModel(primary_email=email.lower(), display_name=display_name, status="invited")
            session.add(row)
            session.flush()
            return _principal_record(row)

    def link_identity(self, *, principal_id: UUID, issuer: str, subject: str) -> None:
        """Link an upstream identity; an existing identical link is left alone."""
        with (
            self._sessions.unscoped_session(reason="administration identity link") as session,
            session.begin(),
        ):
            existing = session.scalars(
                select(ExternalIdentityModel).where(
                    ExternalIdentityModel.issuer == issuer, ExternalIdentityModel.subject == subject
                )
            ).one_or_none()
            if existing is not None:
                if existing.principal_id != principal_id:
                    raise ValueError("the upstream identity is already linked to another principal")
                return
            session.add(
                ExternalIdentityModel(
                    principal_id=principal_id,
                    provider=_COGNITO_PROVIDER,
                    issuer=issuer,
                    subject=subject,
                )
            )

    def identities(self, principal_id: UUID) -> tuple[LinkedIdentity, ...]:
        """Upstream identities linked to the principal."""
        with self._sessions.unscoped_session(reason="administration identity lookup") as session:
            rows = session.scalars(
                select(ExternalIdentityModel)
                .where(ExternalIdentityModel.principal_id == principal_id)
                .order_by(ExternalIdentityModel.linked_at, ExternalIdentityModel.id)
            )
            return tuple(
                LinkedIdentity(
                    issuer=row.issuer,
                    subject=row.subject,
                    provider=row.provider,
                    linked_at=_aware(row.linked_at),
                )
                for row in rows
            )

    def set_principal_status(self, principal_id: UUID, status: str) -> None:
        """Move a principal to ``status``."""
        with (
            self._sessions.unscoped_session(reason="administration principal status") as session,
            session.begin(),
        ):
            session.execute(
                update(PrincipalModel).where(PrincipalModel.id == principal_id).values(status=status)
            )

    def list_platform_operators(self) -> tuple[PrincipalRecord, ...]:
        """Every principal flagged ``platform_operator``, ordered by email."""
        with self._sessions.unscoped_session(reason="administration operator listing") as session:
            rows = session.scalars(
                select(PrincipalModel)
                .where(PrincipalModel.platform_operator.is_(True))
                .order_by(PrincipalModel.primary_email)
            )
            return tuple(_principal_record(row) for row in rows)

    def count_active_platform_operators(self, *, excluding: UUID | None = None) -> int:
        """Count active ``platform_operator`` rows, optionally excluding ``excluding``."""
        with self._sessions.unscoped_session(reason="administration active operator count") as session:
            query = (
                select(func.count())
                .select_from(PrincipalModel)
                .where(
                    PrincipalModel.platform_operator.is_(True),
                    PrincipalModel.status == "active",
                )
            )
            if excluding is not None:
                query = query.where(PrincipalModel.id != excluding)
            return int(session.scalar(query) or 0)

    def set_platform_operator(
        self,
        principal_id: UUID,
        *,
        platform_operator: bool,
        audit: AuditEntry,
        require_remaining_active: bool = True,
    ) -> tuple[PrincipalRecord, bool]:
        """Atomically update ``platform_operator`` with row lock and platform audit."""
        with self._sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session, session.begin():
            active_ops = list(
                session.scalars(
                    select(PrincipalModel).where(PrincipalModel.platform_operator.is_(True)).with_for_update()
                )
            )
            target = next((row for row in active_ops if row.id == principal_id), None)
            if target is None:
                target = session.scalars(
                    select(PrincipalModel).where(PrincipalModel.id == principal_id).with_for_update()
                ).one_or_none()
            if target is None:
                raise RegistryEntityNotFoundError("the principal does not exist")
            if (
                not platform_operator
                and require_remaining_active
                and target.platform_operator
                and target.status == "active"
            ):
                remaining = sum(
                    1
                    for row in active_ops
                    if row.id != principal_id and row.platform_operator and row.status == "active"
                )
                if remaining == 0:
                    raise LastOperatorProtectedError("cannot demote the last active platform operator")
            changed = bool(target.platform_operator) != platform_operator
            if changed:
                target.platform_operator = platform_operator
                SqlAdminTx(session, SYSTEM_AUDIT_TENANT_ID).record_audit(audit)
            return _principal_record(target), changed
