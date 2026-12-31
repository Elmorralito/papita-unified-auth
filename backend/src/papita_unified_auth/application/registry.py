"""Contract registry use cases: manifests, scope sync, custom roles, grants and the grants snapshot.

Every change that alters what an application should enforce runs in one tenant transaction that
(1) advances the per-(tenant, application) sync revision, (2) writes the change, (3) appends the
audit event and (4) queues a ``GrantSyncBatch`` in the outbox. Either all four happen or none.
"""

from __future__ import annotations

import logging
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4

from papita.auth.contract import (
    AppAccessManifest,
    CustomRoleSyncItem,
    GrantSyncBatch,
    PrincipalGrantSnapshot,
    ScopeInstanceEvent,
    SyncedGrantItem,
    check_manifest_compatibility,
)
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from papita_unified_auth.application.ports import Clock, RegisteredAppView
from papita_unified_auth.application.registry_ports import (
    AppRef,
    AuditEntry,
    CustomRoleUse,
    CustomRoleView,
    ManifestStorePort,
    PrincipalState,
    RegistryStorePort,
    RegistryTx,
    SubscriptionView,
)
from papita_unified_auth.domain.entities import RoleSource
from papita_unified_auth.domain.errors import (
    AppMismatchError,
    ManifestBreakingChangeError,
    ManifestUnavailableError,
    ManifestValidationError,
    NotSubscribedError,
    PrincipalInactiveError,
    RegistryEntityNotFoundError,
    UnknownRoleError,
)
from papita_unified_auth.domain.governance import (
    ManifestRolePolicy,
    RoleRuleSpec,
    validate_custom_role_definition,
    validate_role_grant_target,
)
from papita_unified_auth.domain.registry import (
    ScopeChange,
    ScopeOutcome,
    ScopeRecord,
    changes_effective_grants,
    decide_scope_outcome,
    grant_is_effective,
    resolve_grant_expiry,
    validate_scope_change,
)

logger = logging.getLogger(__name__)

_MEMBERSHIP_STATUSES_THAT_MAY_BE_GRANTED = frozenset({"invited", "active"})


@dataclass(frozen=True, slots=True)
class Actor:
    """Who performed a governance change, recorded in the audit log."""

    principal_id: UUID | None
    actor_type: str
    administered_tenant_ids: frozenset[UUID] = frozenset()

    @property
    def is_platform_operator(self) -> bool:
        """True when the actor holds global platform-operator authority."""
        return self.actor_type == "platform_operator"

    def can_administer_tenant(self, tenant_id: UUID) -> bool:
        """True when the actor may govern resources inside ``tenant_id``."""
        return self.is_platform_operator or tenant_id in self.administered_tenant_ids


@dataclass(frozen=True, slots=True)
class RegistryContext:
    """Shared dependencies of the registry use cases."""

    manifests: ManifestStorePort
    registry: RegistryStorePort
    clock: Clock


# --- shared helpers ---------------------------------------------------------------------------


def parse_manifest(payload: Mapping[str, Any]) -> AppAccessManifest:
    """Validate a manifest payload; diagnostics go to the log, never back to the caller."""
    try:
        return AppAccessManifest.model_validate(payload)
    except ValidationError as exc:
        locations = sorted({".".join(str(part) for part in err["loc"]) for err in exc.errors()})
        logger.warning("manifest rejected", extra={"fields": locations})
        raise ManifestValidationError(f"manifest is invalid at: {', '.join(locations) or 'root'}") from exc


def _active_manifest(context: RegistryContext, app: RegisteredAppView) -> AppAccessManifest:
    version = context.manifests.active_version(app.app_id)
    if version is None:
        raise ManifestUnavailableError(f"application {app.slug!r} has not published a manifest")
    return parse_manifest(version.manifest_json)


def _require_subscription(tx: RegistryTx, app: RegisteredAppView) -> SubscriptionView:
    subscription = tx.subscription(app.app_id)
    if subscription is None or not subscription.enabled:
        raise NotSubscribedError(f"tenant is not subscribed to application {app.slug!r}")
    return subscription


def _principal_item(state: PrincipalState) -> PrincipalGrantSnapshot:
    return PrincipalGrantSnapshot(
        principal_id=state.principal_id,
        email=state.email,
        display_name=state.display_name,
        active=state.active,
        grants=tuple(
            SyncedGrantItem(
                role_code=grant.role_code,
                scope_type=grant.scope_type,
                external_scope_id=grant.external_scope_id,
                expires_at=grant.expires_at,
            )
            for grant in state.grants
        ),
    )


def _role_item(role: CustomRoleView) -> CustomRoleSyncItem:
    return CustomRoleSyncItem(
        role_code=role.role_code,
        display_name=role.display_name,
        permissions=role.permissions,
        assignable_scope_types=role.assignable_scope_types,
        tenant_wide=role.tenant_wide,
        version=role.version,
        active=role.active,
    )


def enqueue_batch(  # noqa: PLR0913 - keyword-only; every value is needed to build one batch
    tx: RegistryTx,
    *,
    app: AppRef,
    tenant_id: UUID,
    revision: int,
    membership_ids: Collection[UUID],
    now: datetime,
) -> None:
    """Queue the delta for ``revision``: every custom role plus the affected principals."""
    states = tx.principal_states(app.app_id, membership_ids, now=now) if membership_ids else ()
    batch = GrantSyncBatch(
        app_slug=app.slug,
        tenant_id=tenant_id,
        sync_revision=revision,
        custom_roles=tuple(_role_item(role) for role in tx.custom_roles(app.app_id)),
        principal_states=tuple(_principal_item(state) for state in states),
    )
    tx.enqueue_grant_sync(app_id=app.app_id, payload=batch.model_dump(mode="json"))


# --- manifests --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class PublishedManifest:
    """Outcome of publishing a manifest."""

    version_number: int
    manifest_sha256: str
    created: bool


def _custom_role_issues(candidate: AppAccessManifest, uses: Sequence[CustomRoleUse]) -> list[str]:
    """Problems for tenant custom roles that rely on something the candidate removes."""
    if not uses:
        return []
    if not candidate.capabilities.allows_custom_roles:
        return [f"active custom roles exist but the candidate disables custom roles ({len(uses)})"]
    declared_permissions = {perm for module in candidate.modules for perm in module.all_permissions()}
    declared_scope_types = {scope.code for scope in candidate.scope_types}
    issues: list[str] = []
    for use in uses:
        missing_permissions = sorted(use.permissions - declared_permissions)
        if missing_permissions:
            issues.append(f"custom role {use.role_code!r} uses removed permissions {missing_permissions}")
        missing_scopes = sorted(use.assignable_scope_types - declared_scope_types)
        if missing_scopes:
            issues.append(f"custom role {use.role_code!r} uses removed scope types {missing_scopes}")
    return issues


def _migration_issues(previous: AppAccessManifest, candidate: AppAccessManifest) -> list[str]:
    """A migration target must accept every grant shape of the role it replaces.

    Grants are rewritten in place, so a site-scoped grant moved onto a tenant-wide-only role
    would stay anchored at a scope its new role cannot use.
    """
    before = {role.code: role for role in previous.builtin_roles}
    after = {role.code: role for role in candidate.builtin_roles}
    issues: list[str] = []
    for old_code, new_code in candidate.role_migrations.items():
        old, new = before.get(old_code), after.get(new_code)
        if old is None or new is None:
            continue
        if old.tenant_wide and not new.tenant_wide:
            issues.append(f"role_migrations[{old_code!r}] targets {new_code!r}, which cannot be tenant-wide")
        missing = sorted(set(old.assignable_scope_types) - set(new.assignable_scope_types))
        if missing:
            issues.append(
                f"role_migrations[{old_code!r}] targets {new_code!r}, which cannot anchor at {missing}"
            )
    return issues


@dataclass(frozen=True, slots=True)
class PublishAppManifest:
    """Register a new manifest version, refusing changes that orphan active grants."""

    context: RegistryContext

    def execute(self, *, app: RegisteredAppView, payload: Mapping[str, Any]) -> PublishedManifest:
        """Publish ``payload`` for ``app``; republishing the active manifest changes nothing.

        Raises:
            ManifestValidationError: invalid payload, or it repeats a superseded version.
            AppMismatchError: the manifest names another application.
            ManifestBreakingChangeError: roles, scope types or custom-role dependencies would be
                orphaned and no ``role_migrations`` entry covers them.
        """
        manifest = parse_manifest(payload)
        if manifest.app_slug != app.slug:
            raise AppMismatchError("the manifest belongs to another application")
        sha = manifest.sha256_digest()
        store = self.context.manifests
        active = store.active_version(app.app_id)
        if active is not None and active.manifest_sha256 == sha:
            self._apply_role_migrations(app, manifest)
            return PublishedManifest(active.version_number, sha, created=False)
        if store.find_by_sha(app.app_id, sha) is not None:
            raise ManifestValidationError(
                "the manifest is identical to a superseded version; change it first"
            )
        if active is not None:
            self._ensure_compatible(app, parse_manifest(active.manifest_json), manifest)
        version = store.publish(
            app.app_id,
            manifest_sha256=sha,
            schema_version=manifest.schema_version,
            manifest_json=manifest.model_dump(mode="json"),
        )
        self._apply_role_migrations(app, manifest)
        return PublishedManifest(version, sha, created=True)

    def _ensure_compatible(
        self, app: RegisteredAppView, previous: AppAccessManifest, candidate: AppAccessManifest
    ) -> None:
        store = self.context.manifests
        issues = list(
            check_manifest_compatibility(
                previous,
                candidate,
                referenced_roles=store.referenced_builtin_roles(app.app_id),
                referenced_scope_types=store.referenced_scope_types(app.app_id),
            )
        )
        issues.extend(_migration_issues(previous, candidate))
        issues.extend(_custom_role_issues(candidate, store.custom_role_uses(app.app_id)))
        if issues:
            raise ManifestBreakingChangeError("; ".join(issues))

    def _apply_role_migrations(self, app: RegisteredAppView, manifest: AppAccessManifest) -> None:
        """Rewrite grants of removed roles in every tenant; safe to repeat after a partial failure."""
        mapping = dict(manifest.role_migrations)
        if not mapping:
            return
        for tenant_id in self.context.manifests.tenants_referencing_roles(app.app_id, mapping):
            self._migrate_tenant(app, tenant_id, mapping)

    def _migrate_tenant(self, app: RegisteredAppView, tenant_id: UUID, mapping: Mapping[str, str]) -> None:
        now = self.context.clock.now()
        with self.context.registry.transaction(tenant_id) as tx:
            memberships = tx.membership_ids_with_roles(app.app_id, mapping)
            if not memberships:
                return
            revision = tx.bump_revision(app.app_id)
            tx.migrate_role_grants(app.app_id, mapping, sync_revision=revision)
            tx.record_audit(
                AuditEntry(
                    actor_principal_id=None,
                    actor_type="application",
                    action="manifest.roles_migrated",
                    target_type="app",
                    target_id=app.slug,
                    metadata={"migrations": dict(mapping), "sync_revision": revision},
                )
            )
            enqueue_batch(
                tx, app=app, tenant_id=tenant_id, revision=revision, membership_ids=memberships, now=now
            )


# --- scope instances --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ScopeSyncResult:
    """What one scope event did."""

    external_scope_id: str
    outcome: ScopeOutcome


@dataclass(frozen=True, slots=True)
class SyncScopeInstances:
    """Apply scope create, rename and archive events reported by an application."""

    context: RegistryContext

    def execute(
        self, *, app: RegisteredAppView, events: Sequence[ScopeInstanceEvent]
    ) -> list[ScopeSyncResult]:
        """Apply ``events`` in order of ``occurred_at``; each event is its own transaction.

        Events are idempotent and last-writer-wins, so a retried or reordered batch converges.
        A child whose parent has not arrived yet raises ``ScopeParentMissingError``; the sender
        retries it after the parent. Earlier events of the batch stay applied.
        """
        manifest = _active_manifest(self.context, app)
        hierarchy = {scope.code: scope.parent_code for scope in manifest.scope_types}
        results: list[ScopeSyncResult] = []
        for event in sorted(events, key=lambda item: item.occurred_at):
            if event.app_slug != app.slug:
                raise AppMismatchError("a scope event names another application")
            results.append(self._apply(app, hierarchy, event))
        return results

    def _apply(
        self, app: RegisteredAppView, hierarchy: Mapping[str, str | None], event: ScopeInstanceEvent
    ) -> ScopeSyncResult:
        change = ScopeChange(
            operation=event.operation,
            scope_type=event.scope_type,
            external_scope_id=event.external_scope_id,
            parent_external_scope_id=event.parent_external_scope_id,
            display_name=event.display_name,
            occurred_at=event.occurred_at,
        )
        now = self.context.clock.now()
        with self.context.registry.transaction(event.tenant_id) as tx:
            _require_subscription(tx, app)
            parent = self._resolve_parent(tx, app, hierarchy, change)
            validate_scope_change(change=change, parent_type_by_scope_type=hierarchy, parent=parent)
            existing = tx.find_scope(app.app_id, change.scope_type, change.external_scope_id)
            outcome = decide_scope_outcome(existing=existing, change=change, parent=parent)
            affected = self._persist(tx, app, existing, change, parent, outcome)
            if changes_effective_grants(outcome) and affected:
                self._publish_effect(tx, app, event.tenant_id, outcome, affected, now)
        return ScopeSyncResult(change.external_scope_id, outcome)

    @staticmethod
    def _resolve_parent(
        tx: RegistryTx, app: RegisteredAppView, hierarchy: Mapping[str, str | None], change: ScopeChange
    ) -> ScopeRecord | None:
        parent_type = hierarchy.get(change.scope_type)
        if change.operation != "upsert" or parent_type is None or change.parent_external_scope_id is None:
            return None
        return tx.find_scope(app.app_id, parent_type, change.parent_external_scope_id)

    @staticmethod
    def _persist(  # noqa: PLR0913, PLR0917 - one value per collaborator of a single scope write
        tx: RegistryTx,
        app: RegisteredAppView,
        existing: ScopeRecord | None,
        change: ScopeChange,
        parent: ScopeRecord | None,
        outcome: ScopeOutcome,
    ) -> list[UUID]:
        """Write the outcome; returns the scope ids whose availability flipped."""
        if outcome in {ScopeOutcome.UNCHANGED, ScopeOutcome.IGNORED_STALE}:
            return []
        parent_id = parent.id if parent is not None else None
        if outcome is ScopeOutcome.DEACTIVATED and existing is not None:
            affected = [existing.id, *tx.descendant_ids(app.app_id, existing.id)]
            tx.set_scopes_active(affected, active=False, applied_at=change.occurred_at)
            return affected
        record = ScopeRecord(
            id=existing.id if existing is not None else uuid4(),
            scope_type=change.scope_type,
            external_scope_id=change.external_scope_id,
            parent_id=parent_id if outcome is not ScopeOutcome.TOMBSTONED else None,
            display_name=change.display_name,
            active=outcome not in {ScopeOutcome.TOMBSTONED, ScopeOutcome.DEACTIVATED},
            applied_at=change.occurred_at,
        )
        tx.save_scope(app.app_id, record)
        return [record.id] if outcome is ScopeOutcome.REACTIVATED else []

    @staticmethod
    def _publish_effect(  # noqa: PLR0913, PLR0917 - one value per collaborator of a single sync
        tx: RegistryTx,
        app: RegisteredAppView,
        tenant_id: UUID,
        outcome: ScopeOutcome,
        scope_ids: Sequence[UUID],
        now: datetime,
    ) -> None:
        memberships = tx.membership_ids_with_grants_at(app.app_id, scope_ids)
        if not memberships:
            return
        revision = tx.bump_revision(app.app_id)
        tx.record_audit(
            AuditEntry(
                actor_principal_id=None,
                actor_type="application",
                action=f"scope.{outcome.value}",
                target_type="scope_instance",
                target_id=str(scope_ids[0]),
                metadata={"scopes": len(scope_ids), "sync_revision": revision},
            )
        )
        enqueue_batch(
            tx, app=app, tenant_id=tenant_id, revision=revision, membership_ids=memberships, now=now
        )


# --- custom roles -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class DefineCustomRole:
    """Create or change a tenant custom role within the manifest's declared permissions."""

    context: RegistryContext

    def execute(  # noqa: PLR0913 - one keyword per role field
        self,
        *,
        app: RegisteredAppView,
        tenant_id: UUID,
        role_code: str,
        display_name: str,
        permissions: Collection[str],
        assignable_scope_types: Collection[str],
        tenant_wide: bool,
        actor: Actor,
    ) -> CustomRoleView:
        """Validate against the active manifest and store the next version; no-op if unchanged."""
        manifest = _active_manifest(self.context, app)
        policy = ManifestRolePolicy(
            allows_custom_roles=manifest.capabilities.allows_custom_roles,
            builtin_role_codes=frozenset(role.code for role in manifest.builtin_roles),
            declared_permissions=frozenset(
                perm for module in manifest.modules for perm in module.all_permissions()
            ),
            declared_scope_types=frozenset(scope.code for scope in manifest.scope_types),
        )
        valid_permissions, valid_scope_types = validate_custom_role_definition(
            policy=policy,
            role_code=role_code,
            permissions=permissions,
            assignable_scope_types=assignable_scope_types,
            tenant_wide=tenant_wide,
        )
        now = self.context.clock.now()
        with self.context.registry.transaction(tenant_id) as tx:
            _require_subscription(tx, app)
            existing = next((r for r in tx.custom_roles(app.app_id) if r.role_code == role_code), None)
            candidate = CustomRoleView(
                role_code=role_code,
                display_name=display_name,
                permissions=tuple(sorted(valid_permissions)),
                assignable_scope_types=tuple(sorted(valid_scope_types)),
                tenant_wide=tenant_wide,
                version=1 if existing is None else existing.version,
                active=True,
            )
            if existing is not None and _same_definition(existing, candidate):
                return existing
            if existing is not None:
                candidate = _with_version(candidate, existing.version + 1)
            revision = tx.bump_revision(app.app_id)
            tx.save_custom_role(app.app_id, candidate)
            _audit_role(tx, actor, "custom_role.defined", candidate, revision)
            enqueue_batch(tx, app=app, tenant_id=tenant_id, revision=revision, membership_ids=(), now=now)
            return candidate


@dataclass(frozen=True, slots=True)
class DeactivateCustomRole:
    """Retire a custom role; grants of it stop being effective immediately."""

    context: RegistryContext

    def execute(self, *, app: RegisteredAppView, tenant_id: UUID, role_code: str, actor: Actor) -> None:
        """Mark the role inactive and push the new effective state of its holders."""
        now = self.context.clock.now()
        with self.context.registry.transaction(tenant_id) as tx:
            _require_subscription(tx, app)
            existing = next((r for r in tx.custom_roles(app.app_id) if r.role_code == role_code), None)
            if existing is None:
                raise RegistryEntityNotFoundError(f"custom role {role_code!r} does not exist")
            if not existing.active:
                return
            retired = _with_version(existing, existing.version + 1, active=False)
            revision = tx.bump_revision(app.app_id)
            tx.save_custom_role(app.app_id, retired)
            _audit_role(tx, actor, "custom_role.deactivated", retired, revision)
            holders = tx.membership_ids_with_roles(app.app_id, [role_code])
            enqueue_batch(
                tx, app=app, tenant_id=tenant_id, revision=revision, membership_ids=holders, now=now
            )


def _same_definition(left: CustomRoleView, right: CustomRoleView) -> bool:
    return (
        left.display_name == right.display_name
        and left.permissions == right.permissions
        and left.assignable_scope_types == right.assignable_scope_types
        and left.tenant_wide == right.tenant_wide
        and left.active == right.active
    )


def _with_version(role: CustomRoleView, version: int, *, active: bool | None = None) -> CustomRoleView:
    return CustomRoleView(
        role_code=role.role_code,
        display_name=role.display_name,
        permissions=role.permissions,
        assignable_scope_types=role.assignable_scope_types,
        tenant_wide=role.tenant_wide,
        version=version,
        active=role.active if active is None else active,
    )


def _audit_role(tx: RegistryTx, actor: Actor, action: str, role: CustomRoleView, revision: int) -> None:
    tx.record_audit(
        AuditEntry(
            actor_principal_id=actor.principal_id,
            actor_type=actor.actor_type,
            action=action,
            target_type="custom_role",
            target_id=role.role_code,
            metadata={"version": role.version, "sync_revision": revision},
        )
    )


# --- grants -----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GrantOutcome:
    """Result of granting or revoking a role."""

    grant_id: UUID
    sync_revision: int
    changed: bool


@dataclass(frozen=True, slots=True)
class GrantRole:
    """Give a member a role, tenant-wide or anchored at one scope instance."""

    context: RegistryContext

    def execute(  # noqa: PLR0913 - one keyword per grant field
        self,
        *,
        app: RegisteredAppView,
        tenant_id: UUID,
        membership_id: UUID,
        role_code: str,
        scope_instance_id: UUID | None,
        expires_at: datetime | None,
        actor: Actor,
    ) -> GrantOutcome:
        """Validate and store the grant; granting the same role and scope again is a no-op."""
        manifest = _active_manifest(self.context, app)
        now = self.context.clock.now()
        with self.context.registry.transaction(tenant_id) as tx:
            subscription = _require_subscription(tx, app)
            membership = tx.membership(membership_id)
            if membership is None:
                raise RegistryEntityNotFoundError("the membership does not exist in this tenant")
            if membership.status not in _MEMBERSHIP_STATUSES_THAT_MAY_BE_GRANTED:
                raise PrincipalInactiveError("the membership is not active")
            source, rule = _resolve_role(manifest, tx, app, role_code)
            scope = None if scope_instance_id is None else tx.get_scope(app.app_id, scope_instance_id)
            if scope_instance_id is not None and scope is None:
                raise RegistryEntityNotFoundError("the scope instance does not exist in this tenant")
            validate_role_grant_target(tenant_id=tenant_id, app_id=app.app_id, role=rule, scope=scope)
            expiry = resolve_grant_expiry(
                membership_kind=membership.kind,
                membership_expires_at=membership.expires_at,
                requested_expires_at=expires_at,
                now=now,
            )
            existing = tx.find_active_grant(
                app_id=app.app_id,
                membership_id=membership_id,
                role_code=role_code,
                scope_instance_id=scope_instance_id,
            )
            if existing is not None and grant_is_effective(
                expires_at=existing.expires_at, revoked_at=existing.revoked_at, now=now
            ):
                return GrantOutcome(existing.grant_id, subscription.last_sync_revision, changed=False)
            revision = tx.bump_revision(app.app_id)
            grant_id = tx.add_grant(
                app_id=app.app_id,
                membership_id=membership_id,
                role_source=source,
                role_code=role_code,
                scope_instance_id=scope_instance_id,
                granted_by=actor.principal_id,
                expires_at=expiry,
                sync_revision=revision,
            )
            tx.record_audit(
                AuditEntry(
                    actor_principal_id=actor.principal_id,
                    actor_type=actor.actor_type,
                    action="grant.created",
                    target_type="principal_role_grant",
                    target_id=str(grant_id),
                    metadata={"role": role_code, "scoped": scope is not None, "sync_revision": revision},
                )
            )
            enqueue_batch(
                tx, app=app, tenant_id=tenant_id, revision=revision, membership_ids=[membership_id], now=now
            )
            return GrantOutcome(grant_id, revision, changed=True)


def _resolve_role(
    manifest: AppAccessManifest, tx: RegistryTx, app: RegisteredAppView, role_code: str
) -> tuple[RoleSource, RoleRuleSpec]:
    """Find ``role_code`` among the manifest's built-in roles, then the tenant's active custom roles."""
    for builtin in manifest.builtin_roles:
        if builtin.code == role_code:
            return RoleSource.MANIFEST_BUILTIN, RoleRuleSpec(
                role_code=role_code,
                assignable_scope_types=frozenset(builtin.assignable_scope_types),
                tenant_wide=builtin.tenant_wide,
            )
    for custom in tx.custom_roles(app.app_id):
        if custom.role_code == role_code:
            return RoleSource.TENANT_CUSTOM, RoleRuleSpec(
                role_code=role_code,
                assignable_scope_types=frozenset(custom.assignable_scope_types),
                tenant_wide=custom.tenant_wide,
                active=custom.active,
            )
    raise UnknownRoleError(f"role {role_code!r} is not defined for application {app.slug!r}")


@dataclass(frozen=True, slots=True)
class RevokeGrant:
    """Withdraw a grant."""

    context: RegistryContext

    def execute(
        self, *, app: RegisteredAppView, tenant_id: UUID, grant_id: UUID, actor: Actor
    ) -> GrantOutcome:
        """Revoke the grant; revoking an already revoked grant is a no-op."""
        now = self.context.clock.now()
        with self.context.registry.transaction(tenant_id) as tx:
            subscription = _require_subscription(tx, app)
            grant = tx.get_grant(app.app_id, grant_id)
            if grant is None:
                raise RegistryEntityNotFoundError("the grant does not exist in this tenant")
            if grant.revoked_at is not None:
                return GrantOutcome(grant_id, subscription.last_sync_revision, changed=False)
            revision = tx.bump_revision(app.app_id)
            tx.revoke_grant(grant_id, at=now, sync_revision=revision)
            tx.record_audit(
                AuditEntry(
                    actor_principal_id=actor.principal_id,
                    actor_type=actor.actor_type,
                    action="grant.revoked",
                    target_type="principal_role_grant",
                    target_id=str(grant_id),
                    metadata={"role": grant.role_code, "sync_revision": revision},
                )
            )
            enqueue_batch(
                tx,
                app=app,
                tenant_id=tenant_id,
                revision=revision,
                membership_ids=[grant.membership_id],
                now=now,
            )
            return GrantOutcome(grant_id, revision, changed=True)


# --- snapshot ---------------------------------------------------------------------------------


class GrantsSnapshot(BaseModel):
    """Full effective authorization of a tenant for one application, at one sync revision."""

    model_config = ConfigDict(extra="forbid", frozen=True)

    app_slug: str
    tenant_id: UUID
    sync_revision: int = Field(ge=0)
    custom_roles: tuple[CustomRoleSyncItem, ...] = ()
    principal_states: tuple[PrincipalGrantSnapshot, ...] = ()


@dataclass(frozen=True, slots=True)
class GetGrantsSnapshot:
    """Pull reconciliation for a cold start, a detected gap or disaster recovery."""

    context: RegistryContext

    def execute(self, *, app: RegisteredAppView, tenant_id: UUID) -> GrantsSnapshot:
        """Read revision and state together; the row lock on the subscription excludes writers.

        Grants past their ``expires_at`` and members whose membership expired are already
        excluded, so a snapshot never re-grants access that lapsed.
        """
        now = self.context.clock.now()
        with self.context.registry.transaction(tenant_id) as tx:
            subscription = _require_subscription(tx, app)
            states = tx.principal_states(app.app_id, None, now=now)
            roles = tx.custom_roles(app.app_id)
        return GrantsSnapshot(
            app_slug=app.slug,
            tenant_id=tenant_id,
            sync_revision=subscription.last_sync_revision,
            custom_roles=tuple(_role_item(role) for role in roles),
            principal_states=tuple(_principal_item(state) for state in states),
        )
