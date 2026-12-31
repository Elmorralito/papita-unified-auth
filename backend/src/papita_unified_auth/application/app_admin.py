"""Use cases of application registration: register, update, disable, rotate credentials, read manifests."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any
from uuid import UUID

from papita.auth.contract import AppAccessManifest

from papita_unified_auth.application.app_admin_ports import (
    AppAdminStorePort,
    AppAdminTx,
    AppRecord,
    CredentialMinterPort,
    ManifestHistoryItem,
)
from papita_unified_auth.application.registry import Actor, parse_manifest
from papita_unified_auth.application.registry_ports import AuditEntry
from papita_unified_auth.domain.apps import (
    AppConfig,
    WebhookAllowlist,
    normalize_app_slug,
    validate_app_config,
)
from papita_unified_auth.domain.entities import AppStatus
from papita_unified_auth.domain.errors import AlreadyExistsError, InvalidAppError, RegistryEntityNotFoundError

_UPDATABLE = frozenset(
    {
        "display_name",
        "allowed_zones",
        "require_mfa_zones",
        "public_origin",
        "vpn_origin",
        "lan_origin",
        "callback_uris",
        "sync_webhook_url",
    }
)
_NULLABLE = frozenset({"public_origin", "vpn_origin", "lan_origin", "sync_webhook_url"})


@dataclass(frozen=True, slots=True)
class AppAdminContext:
    """Shared dependencies of the application-registration use cases."""

    store: AppAdminStorePort
    minter: CredentialMinterPort
    webhook_allowlist: WebhookAllowlist | None = None


@dataclass(frozen=True, slots=True)
class IssuedCredential:
    """An application together with the credential minted for it. The plaintext is not stored."""

    app: AppRecord
    credential: str


def _audit(actor: Actor, *, action: str, app: AppRecord | str, **metadata: Any) -> AuditEntry:
    """Build a platform audit entry for an application; callers pass non-secret metadata only."""
    slug = app if isinstance(app, str) else app.slug
    return AuditEntry(
        actor_principal_id=actor.principal_id,
        actor_type=actor.actor_type,
        action=action,
        target_type="app_registration",
        target_id=slug,
        metadata=metadata,
    )


def _require_app(tx: AppAdminTx, slug: str) -> AppRecord:
    """The application, row-locked, or a not-found error."""
    app = tx.get_app(slug)
    if app is None:
        raise RegistryEntityNotFoundError("the application does not exist")
    return app


def _origins_of(config: AppConfig) -> dict[str, str | None]:
    """The current origins keyed by every zone, ``None`` where unset."""
    return {zone: config.origins.get(zone) for zone in ("public", "vpn", "lan")}


# --- reading ----------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ReadApps:
    """Read registered applications."""

    context: AppAdminContext

    def all(self) -> tuple[AppRecord, ...]:
        """Every application ordered by slug."""
        with self.context.store.transaction() as tx:
            return tx.list_apps()

    def one(self, slug: str) -> AppRecord:
        """One application; an unknown slug is reported as not found."""
        with self.context.store.transaction() as tx:
            return _require_app(tx, slug)


# --- registration -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RegisterApp:
    """Onboard an application and mint its machine credential."""

    context: AppAdminContext

    def execute(  # noqa: PLR0913 - keyword-only use-case input
        self,
        *,
        slug: str,
        display_name: str,
        allowed_zones: list[str],
        require_mfa_zones: list[str],
        origins: Mapping[str, str | None],
        callback_uris: list[str],
        sync_webhook_url: str | None,
        actor: Actor,
    ) -> IssuedCredential:
        """Validate, store and audit the registration; the credential is returned exactly once.

        Raises:
            InvalidAppError: for a malformed slug or settings.
            AlreadyExistsError: when the slug is taken.
        """
        normalized = normalize_app_slug(slug)
        config = validate_app_config(
            display_name=display_name,
            allowed_zones=allowed_zones,
            require_mfa_zones=require_mfa_zones,
            origins=origins,
            callback_uris=callback_uris,
            sync_webhook_url=sync_webhook_url,
            webhook_allowlist=self.context.webhook_allowlist,
        )
        credential = self.context.minter.mint()
        with self.context.store.transaction() as tx:
            if tx.get_app(normalized) is not None:
                raise AlreadyExistsError("an application with this slug already exists")
            app = tx.add_app(slug=normalized, config=config, credential=credential)
            tx.record_audit(
                _audit(
                    actor,
                    action="app.registered",
                    app=app,
                    allowed_zones=sorted(config.allowed_zones),
                    credential_prefix=credential.prefix,
                )
            )
        return IssuedCredential(app=app, credential=credential.plaintext)


# --- update, status, credential ---------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class UpdateApp:
    """Change an application's settings; the result is validated as a whole."""

    context: AppAdminContext

    def execute(self, *, slug: str, changes: Mapping[str, Any], actor: Actor) -> AppRecord:
        """Apply ``changes`` (only the keys present) to the current settings.

        A narrower ``allowed_zones`` needs the origins of the removed zones cleared in the same
        request, because origins are only valid for allowed zones. Subscriptions and member policies
        are not rewritten: effective zones are always the intersection, so they shrink on their own
        at the next ticket renewal.

        Raises:
            InvalidAppError: when nothing changes, a key is unknown, a required field is null or the
                resulting settings break a rule.
            RegistryEntityNotFoundError: when the application does not exist.
        """
        if not changes:
            raise InvalidAppError("nothing to change")
        unknown = set(changes) - _UPDATABLE
        if unknown:
            raise InvalidAppError(f"these settings cannot be changed here: {sorted(unknown)}")
        required_but_null = [key for key, value in changes.items() if value is None and key not in _NULLABLE]
        if required_but_null:
            raise InvalidAppError(f"these settings cannot be null: {sorted(required_but_null)}")
        with self.context.store.transaction() as tx:
            current = _require_app(tx, slug)
            before = current.config
            origins = _origins_of(before)
            for zone in ("public", "vpn", "lan"):
                if f"{zone}_origin" in changes:
                    origins[zone] = changes[f"{zone}_origin"]
            config = validate_app_config(
                display_name=changes.get("display_name", before.display_name),
                allowed_zones=changes.get("allowed_zones", before.allowed_zones),
                require_mfa_zones=changes.get("require_mfa_zones", before.require_mfa_zones),
                origins=origins,
                callback_uris=changes.get("callback_uris", before.callback_uris),
                sync_webhook_url=changes.get("sync_webhook_url", before.sync_webhook_url),
                webhook_allowlist=self.context.webhook_allowlist,
            )
            if config == before:
                return current
            tx.update_app(current.app_id, config)
            tx.record_audit(
                _audit(
                    actor,
                    action="app.updated",
                    app=current,
                    fields=sorted(changes),
                    allowed_zones=sorted(config.allowed_zones),
                    previous_allowed_zones=sorted(before.allowed_zones),
                )
            )
            return AppRecord(
                app_id=current.app_id,
                slug=current.slug,
                status=current.status,
                config=config,
                credential_prefix=current.credential_prefix,
                active_manifest_version=current.active_manifest_version,
            )


@dataclass(frozen=True, slots=True)
class SetAppStatus:
    """Disable an application or enable it again.

    A disabled application cannot authenticate to the hub, start a sign-in, renew tickets or be newly
    enabled for a tenant. Tickets already issued stay valid until they expire (at most 15 minutes).
    """

    context: AppAdminContext

    def execute(self, *, slug: str, status: str, actor: Actor) -> AppRecord:
        """Move the application to ``status``; repeating the current status writes nothing."""
        if status not in {item.value for item in AppStatus}:
            raise InvalidAppError("the status must be 'active' or 'disabled'")
        with self.context.store.transaction() as tx:
            current = _require_app(tx, slug)
            if current.status == status:
                return current
            tx.set_app_status(current.app_id, status)
            tx.record_audit(
                _audit(
                    actor,
                    action="app.disabled" if status == AppStatus.DISABLED else "app.enabled",
                    app=current,
                    previous=current.status,
                )
            )
            return AppRecord(
                app_id=current.app_id,
                slug=current.slug,
                status=status,
                config=current.config,
                credential_prefix=current.credential_prefix,
                active_manifest_version=current.active_manifest_version,
            )


@dataclass(frozen=True, slots=True)
class RotateCredential:
    """Replace an application's machine credential.

    The old credential stops working immediately: there is one credential slot, so the application
    must be redeployed with the new one right away. A lost response means rotating again.
    """

    context: AppAdminContext

    def execute(self, *, slug: str, actor: Actor) -> IssuedCredential:
        """Mint a new credential, store its digest and audit the rotation (prefix only)."""
        credential = self.context.minter.mint()
        with self.context.store.transaction() as tx:
            current = _require_app(tx, slug)
            tx.replace_credential(current.app_id, credential)
            tx.record_audit(
                _audit(
                    actor,
                    action="app.credential_rotated",
                    app=current,
                    previous_prefix=current.credential_prefix,
                    credential_prefix=credential.prefix,
                )
            )
            rotated = AppRecord(
                app_id=current.app_id,
                slug=current.slug,
                status=current.status,
                config=current.config,
                credential_prefix=credential.prefix,
                active_manifest_version=current.active_manifest_version,
            )
        return IssuedCredential(app=rotated, credential=credential.plaintext)


# --- manifests --------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class RoleChange:
    """How a built-in role's permissions differ between two manifest versions."""

    role_code: str
    added_permissions: tuple[str, ...]
    removed_permissions: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ManifestDiff:
    """What changed between two published manifest versions."""

    from_version: int
    to_version: int
    added_permissions: tuple[str, ...]
    removed_permissions: tuple[str, ...]
    added_roles: tuple[str, ...]
    removed_roles: tuple[str, ...]
    changed_roles: tuple[RoleChange, ...]
    added_scope_types: tuple[str, ...]
    removed_scope_types: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class ManifestDocument:
    """One stored manifest version with its payload, for the console's manifest explorer."""

    version_number: int
    manifest_sha256: str
    active: bool
    manifest: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class ReadManifests:
    """Inspect the manifest versions an application published."""

    context: AppAdminContext

    def document(self, slug: str, version_number: int | None = None) -> ManifestDocument:
        """A stored version with its payload; ``None`` selects the one currently in force.

        Raises:
            RegistryEntityNotFoundError: when the application has no such version (or none active).
        """
        with self.context.store.transaction() as tx:
            app = _require_app(tx, slug)
            wanted = app.active_manifest_version if version_number is None else version_number
            version = None if wanted is None else tx.manifest_version(app.app_id, wanted)
        if version is None:
            raise RegistryEntityNotFoundError("the manifest version does not exist")
        return ManifestDocument(
            version_number=version.version_number,
            manifest_sha256=version.manifest_sha256,
            active=version.version_number == app.active_manifest_version,
            manifest=version.manifest_json,
        )

    def history(self, slug: str) -> tuple[ManifestHistoryItem, ...]:
        """Every stored version, oldest first."""
        with self.context.store.transaction() as tx:
            return tx.manifest_history(_require_app(tx, slug).app_id)

    def diff(self, slug: str, *, from_version: int, to_version: int) -> ManifestDiff:
        """Permission, role and scope-type changes from one version to another.

        Raises:
            RegistryEntityNotFoundError: when the application or either version does not exist.
        """
        with self.context.store.transaction() as tx:
            app_id = _require_app(tx, slug).app_id
            older = self._load(tx, app_id, from_version)
            newer = self._load(tx, app_id, to_version)
        return _diff(from_version, to_version, older, newer)

    @staticmethod
    def _load(tx: AppAdminTx, app_id: UUID, version_number: int) -> AppAccessManifest:
        """Parse one stored manifest version."""
        version = tx.manifest_version(app_id, version_number)
        if version is None:
            raise RegistryEntityNotFoundError("the manifest version does not exist")
        return parse_manifest(version.manifest_json)


def _permissions(manifest: AppAccessManifest) -> set[str]:
    """Every permission code the manifest declares."""
    return {perm for module in manifest.modules for perm in module.all_permissions()}


def _diff(
    from_version: int, to_version: int, older: AppAccessManifest, newer: AppAccessManifest
) -> ManifestDiff:
    """Compare two parsed manifests."""
    old_roles = {role.code: set(role.permissions) for role in older.builtin_roles}
    new_roles = {role.code: set(role.permissions) for role in newer.builtin_roles}
    changed = []
    for code in sorted(old_roles.keys() & new_roles.keys()):
        added, removed = new_roles[code] - old_roles[code], old_roles[code] - new_roles[code]
        if added or removed:
            changed.append(RoleChange(code, tuple(sorted(added)), tuple(sorted(removed))))
    old_perms, new_perms = _permissions(older), _permissions(newer)
    old_scopes = {scope.code for scope in older.scope_types}
    new_scopes = {scope.code for scope in newer.scope_types}
    return ManifestDiff(
        from_version=from_version,
        to_version=to_version,
        added_permissions=tuple(sorted(new_perms - old_perms)),
        removed_permissions=tuple(sorted(old_perms - new_perms)),
        added_roles=tuple(sorted(new_roles.keys() - old_roles.keys())),
        removed_roles=tuple(sorted(old_roles.keys() - new_roles.keys())),
        changed_roles=tuple(changed),
        added_scope_types=tuple(sorted(new_scopes - old_scopes)),
        removed_scope_types=tuple(sorted(old_scopes - new_scopes)),
    )
