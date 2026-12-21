"""PostgreSQL adapter for application registration.

Applications and manifest versions are global (Ring 1) tables. The change and its platform audit
event share one transaction by running inside a session pinned to ``SYSTEM_AUDIT_TENANT_ID``: the
audit table is tenant scoped, the global tables are not, so both are reachable from it.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from uuid import UUID

from papita.data import TenantSessionFactory
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from papita_unified_auth.application.app_admin_ports import (
    AppAdminTx,
    AppRecord,
    ManifestHistoryItem,
    MintedCredential,
)
from papita_unified_auth.application.registry_ports import ManifestVersionView
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID, AppConfig
from papita_unified_auth.domain.errors import AlreadyExistsError
from papita_unified_auth.domain.zones import NetworkZone, parse_zone_set
from papita_unified_auth.infrastructure.models import AppManifestVersionModel, AppRegistrationModel
from papita_unified_auth.infrastructure.sql_registry import SqlRegistryTx, _aware


def _config(row: AppRegistrationModel) -> AppConfig:
    """The domain settings stored on a registration row."""
    origins: dict[NetworkZone, str] = {}
    if row.public_origin:
        origins["public"] = row.public_origin
    if row.vpn_origin:
        origins["vpn"] = row.vpn_origin
    if row.lan_origin:
        origins["lan"] = row.lan_origin
    return AppConfig(
        display_name=row.display_name,
        allowed_zones=parse_zone_set(row.allowed_zones),
        require_mfa_zones=parse_zone_set(row.require_mfa_zones),
        origins=origins,
        callback_uris=tuple(row.callback_uris),
        sync_webhook_url=row.sync_webhook_url,
    )


def _apply(row: AppRegistrationModel, config: AppConfig) -> None:
    """Copy validated settings onto a registration row."""
    row.display_name = config.display_name
    row.allowed_zones = sorted(config.allowed_zones)
    row.require_mfa_zones = sorted(config.require_mfa_zones)
    row.public_origin = config.origins.get("public")
    row.vpn_origin = config.origins.get("vpn")
    row.lan_origin = config.origins.get("lan")
    row.callback_uris = list(config.callback_uris)
    row.sync_webhook_url = config.sync_webhook_url


class SqlAppAdminTx(SqlRegistryTx):
    """:class:`AppAdminTx` over one session; ``record_audit`` is inherited from the registry."""

    def _version_number(self, row: AppRegistrationModel) -> int | None:
        """Version number of the active manifest, if one is published."""
        if row.active_manifest_version_id is None:
            return None
        return self._s.scalar(
            select(AppManifestVersionModel.version_number).where(
                AppManifestVersionModel.id == row.active_manifest_version_id
            )
        )

    def _record(self, row: AppRegistrationModel) -> AppRecord:
        """The administration read model of a registration row (never the credential)."""
        return AppRecord(
            app_id=row.id,
            slug=row.slug,
            status=row.status,
            config=_config(row),
            credential_prefix=row.m2m_token_prefix,
            active_manifest_version=self._version_number(row),
        )

    def _row(self, app_id: UUID) -> AppRegistrationModel:
        """The registration row, locked for the rest of the transaction."""
        return self._s.scalars(
            select(AppRegistrationModel).where(AppRegistrationModel.id == app_id).with_for_update()
        ).one()

    def list_apps(self) -> tuple[AppRecord, ...]:
        """Every application ordered by slug."""
        rows = self._s.scalars(select(AppRegistrationModel).order_by(AppRegistrationModel.slug))
        return tuple(self._record(row) for row in rows)

    def get_app(self, slug: str) -> AppRecord | None:
        """The application with ``slug``, row-locked until the transaction ends."""
        row = self._s.scalars(
            select(AppRegistrationModel).where(AppRegistrationModel.slug == slug).with_for_update()
        ).one_or_none()
        return None if row is None else self._record(row)

    def add_app(self, *, slug: str, config: AppConfig, credential: MintedCredential) -> AppRecord:
        """Insert an active application and flush so a duplicate slug fails here."""
        row = AppRegistrationModel(
            slug=slug,
            status="active",
            m2m_token_prefix=credential.prefix,
            m2m_token_hash=credential.token_hash,
        )
        _apply(row, config)
        self._s.add(row)
        self._s.flush()
        return self._record(row)

    def update_app(self, app_id: UUID, config: AppConfig) -> None:
        """Replace the settings."""
        _apply(self._row(app_id), config)

    def set_app_status(self, app_id: UUID, status: str) -> None:
        """Move the application to ``status``."""
        self._row(app_id).status = status

    def replace_credential(self, app_id: UUID, credential: MintedCredential) -> None:
        """Overwrite the digest: the old credential matches nothing from the next lookup on."""
        row = self._row(app_id)
        row.m2m_token_prefix = credential.prefix
        row.m2m_token_hash = credential.token_hash

    def manifest_history(self, app_id: UUID) -> tuple[ManifestHistoryItem, ...]:
        """Stored versions, oldest first."""
        active_id = self._s.scalar(
            select(AppRegistrationModel.active_manifest_version_id).where(AppRegistrationModel.id == app_id)
        )
        rows = self._s.scalars(
            select(AppManifestVersionModel)
            .where(AppManifestVersionModel.app_id == app_id)
            .order_by(AppManifestVersionModel.version_number)
        )
        return tuple(
            ManifestHistoryItem(
                version_number=row.version_number,
                manifest_sha256=row.manifest_sha256,
                schema_version=row.schema_version,
                created_at=_aware(row.created_at),
                active=row.id == active_id,
            )
            for row in rows
        )

    def manifest_version(self, app_id: UUID, version_number: int) -> ManifestVersionView | None:
        """One stored version with its payload."""
        row = self._s.scalars(
            select(AppManifestVersionModel).where(
                AppManifestVersionModel.app_id == app_id,
                AppManifestVersionModel.version_number == version_number,
            )
        ).one_or_none()
        if row is None:
            return None
        return ManifestVersionView(row.version_number, row.manifest_sha256, dict(row.manifest_json))


class SqlAppAdminStore:
    """Opens platform-audited transactions over the global registry (:class:`AppAdminStorePort`)."""

    def __init__(self, sessions: TenantSessionFactory) -> None:
        self._sessions = sessions

    @contextmanager
    def transaction(self) -> Iterator[AppAdminTx]:
        """Commit on success, roll back on any error; a duplicate slug becomes ``AlreadyExistsError``."""
        try:
            with self._sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session, session.begin():
                yield SqlAppAdminTx(session, SYSTEM_AUDIT_TENANT_ID)
        except IntegrityError as exc:
            raise AlreadyExistsError("an application with this slug already exists") from exc
