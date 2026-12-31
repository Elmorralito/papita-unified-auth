"""Read-only views the operator console needs: who is in a tenant and what they may do where."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from uuid import UUID

from papita_unified_auth.application.admin import AdminContext
from papita_unified_auth.application.admin_ports import (
    LinkedIdentity,
    LinkedIdentityView,
    MemberRecord,
    PrincipalRecord,
    SyncStatusView,
)
from papita_unified_auth.application.ports import IdentityDirectoryPort, RegisteredAppView
from papita_unified_auth.application.registry_ports import GrantView
from papita_unified_auth.domain.entities import MfaEnrollmentStatus
from papita_unified_auth.domain.errors import (
    DirectoryUnavailableError,
    NotSubscribedError,
    RegistryEntityNotFoundError,
)
from papita_unified_auth.domain.registry import ScopeRecord

MAX_MFA_DIRECTORY_WORKERS = 4
MAX_MFA_DIRECTORY_LOOKUPS = 64


@dataclass(frozen=True, slots=True)
class PrincipalDetailView:
    """Principal directory view enriched with live MFA enrollment and linked identity metadata."""

    principal_id: UUID
    email: str
    display_name: str
    status: str
    platform_operator: bool
    mfa_status: MfaEnrollmentStatus
    linked_identities: tuple[LinkedIdentityView, ...]


def _safe_identity_views(identities: tuple[LinkedIdentity, ...]) -> tuple[LinkedIdentityView, ...]:
    return tuple(
        LinkedIdentityView(
            provider=identity.provider,
            issuer=identity.issuer,
            linked_at=identity.linked_at,
        )
        for identity in identities
    )


def _probe_mfa(directory: IdentityDirectoryPort, subject: str) -> MfaEnrollmentStatus:
    try:
        enrolled = directory.mfa_enrolled(subject=subject)
    except DirectoryUnavailableError:
        return MfaEnrollmentStatus.UNKNOWN
    if enrolled is None:
        return MfaEnrollmentStatus.UNKNOWN
    return MfaEnrollmentStatus.ENROLLED if enrolled else MfaEnrollmentStatus.NOT_ENROLLED


def _resolve_mfa_by_principal(
    directory: IdentityDirectoryPort | None,
    identities_by_principal: dict[UUID, tuple[LinkedIdentity, ...]],
) -> dict[UUID, MfaEnrollmentStatus]:
    """Resolve MFA enrollment per principal with bounded fan-out and outage resilience."""
    results: dict[UUID, MfaEnrollmentStatus] = {}
    if directory is None:
        for principal_id, links in identities_by_principal.items():
            results[principal_id] = MfaEnrollmentStatus.UNKNOWN if links else MfaEnrollmentStatus.NOT_ENROLLED
        return results

    subjects_to_probe: list[str] = []
    seen_subjects: set[str] = set()
    for links in identities_by_principal.values():
        for link in links:
            if link.subject not in seen_subjects and len(subjects_to_probe) < MAX_MFA_DIRECTORY_LOOKUPS:
                seen_subjects.add(link.subject)
                subjects_to_probe.append(link.subject)

    subject_status: dict[str, MfaEnrollmentStatus] = {}
    if len(subjects_to_probe) == 1:
        only = subjects_to_probe[0]
        subject_status[only] = _probe_mfa(directory, only)
    elif subjects_to_probe:
        workers = min(MAX_MFA_DIRECTORY_WORKERS, len(subjects_to_probe))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            probed = list(pool.map(lambda sub: _probe_mfa(directory, sub), subjects_to_probe))
        subject_status = dict(zip(subjects_to_probe, probed, strict=True))

    for principal_id, links in identities_by_principal.items():
        if not links:
            results[principal_id] = MfaEnrollmentStatus.NOT_ENROLLED
            continue
        statuses = [subject_status.get(link.subject, MfaEnrollmentStatus.UNKNOWN) for link in links]
        if MfaEnrollmentStatus.ENROLLED in statuses:
            results[principal_id] = MfaEnrollmentStatus.ENROLLED
        elif MfaEnrollmentStatus.UNKNOWN in statuses:
            results[principal_id] = MfaEnrollmentStatus.UNKNOWN
        else:
            results[principal_id] = MfaEnrollmentStatus.NOT_ENROLLED
    return results


@dataclass(frozen=True, slots=True)
class ReadMembers:
    """The member directory of one tenant, enriched with linked identities and MFA status."""

    context: AdminContext

    def execute(self, tenant_id: UUID) -> tuple[MemberRecord, ...]:
        """Every member of the tenant ordered by email; an unknown tenant is reported as not found."""
        if self.context.store.get_tenant(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
        with self.context.store.transaction(tenant_id) as tx:
            members = tx.members()
        if not members:
            return ()
        identities_map = {
            member.principal_id: self.context.store.identities(member.principal_id) for member in members
        }
        mfa_map = _resolve_mfa_by_principal(self.context.directory, identities_map)
        return tuple(
            replace(
                member,
                mfa_status=mfa_map.get(member.principal_id, MfaEnrollmentStatus.UNKNOWN),
                linked_identities=_safe_identity_views(identities_map.get(member.principal_id, ())),
            )
            for member in members
        )


@dataclass(frozen=True, slots=True)
class ReadPrincipalDetail:
    """Read one principal with MFA enrollment and linked upstream identity metadata."""

    context: AdminContext

    def execute(self, principal_id: UUID) -> PrincipalDetailView:
        """Read ``principal_id``; directory outages degrade ``mfa_status`` to ``unknown``."""
        record: PrincipalRecord | None = self.context.store.get_principal(principal_id)
        if record is None:
            raise RegistryEntityNotFoundError("the principal does not exist")
        links = self.context.store.identities(principal_id)
        mfa_map = _resolve_mfa_by_principal(self.context.directory, {principal_id: links})
        return PrincipalDetailView(
            principal_id=record.principal_id,
            email=record.email,
            display_name=record.display_name,
            status=record.status,
            platform_operator=record.platform_operator,
            mfa_status=mfa_map[principal_id],
            linked_identities=_safe_identity_views(links),
        )


@dataclass(frozen=True, slots=True)
class ReadAccessState:
    """The grants, scope tree and sync health of one tenant and application."""

    context: AdminContext

    def grants(self, *, app: RegisteredAppView, tenant_id: UUID) -> tuple[GrantView, ...]:
        """Non-revoked grants; the caller decides how to show the expired ones."""
        self._require_tenant(tenant_id)
        with self.context.store.transaction(tenant_id) as tx:
            return tx.grants(app.app_id)

    def scopes(self, *, app: RegisteredAppView, tenant_id: UUID) -> tuple[ScopeRecord, ...]:
        """Every synced scope node, so the console can build the cascading pickers."""
        self._require_tenant(tenant_id)
        with self.context.store.transaction(tenant_id) as tx:
            return tx.scopes(app.app_id)

    def sync_status(self, *, app: RegisteredAppView, tenant_id: UUID) -> SyncStatusView:
        """Revision and outbox queue health for ``(tenant_id, app)`` without leaking secrets or URLs."""
        self._require_tenant(tenant_id)
        now = self.context.clock.now()
        with self.context.store.transaction(tenant_id) as tx:
            subscription = next(
                (item for item in tx.subscriptions() if item.app_id == app.app_id),
                None,
            )
            if subscription is None:
                raise NotSubscribedError(f"tenant has no subscription for application {app.slug!r}")
            pending, oldest_age, error_class = tx.outbox_sync_metrics(app.app_id, now=now)
        return SyncStatusView(
            app_slug=app.slug,
            last_sync_revision=subscription.last_sync_revision,
            pending_outbox_count=pending,
            oldest_pending_age_seconds=oldest_age,
            last_delivery_error_class=error_class,
        )

    def _require_tenant(self, tenant_id: UUID) -> None:
        if self.context.store.get_tenant(tenant_id) is None:
            raise RegistryEntityNotFoundError("the tenant does not exist")
