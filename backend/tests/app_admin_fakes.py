"""In-memory application-registration store: commit-on-success transactions and a counting minter."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from uuid import UUID, uuid4

from papita_unified_auth.application.app_admin import AppAdminContext
from papita_unified_auth.application.app_admin_ports import (
    AppRecord,
    ManifestHistoryItem,
    MintedCredential,
)
from papita_unified_auth.application.registry_ports import AuditEntry, ManifestVersionView
from papita_unified_auth.domain.apps import AppConfig
from papita_unified_auth.domain.errors import AlreadyExistsError


@dataclass
class AppRow:
    """A stored application."""

    app_id: UUID
    slug: str
    status: str
    config: AppConfig
    credential: MintedCredential
    active_version: int | None = None


@dataclass
class AppAdminWorld:
    """Everything the fake store persists."""

    apps: dict[str, AppRow] = field(default_factory=dict)
    versions: dict[UUID, list[ManifestVersionView]] = field(default_factory=dict)
    audit: list[AuditEntry] = field(default_factory=list)


def digest_of(number: int) -> str:
    """The stand-in digest the counting minter assigns to its ``number``-th credential."""
    return f"digest-{number:04d}"


class CountingMinter:
    """Mints distinct, recognisable credentials; the digest is a stand-in, never the plaintext."""

    def __init__(self) -> None:
        self.count = 0

    def mint(self) -> MintedCredential:
        self.count += 1
        return MintedCredential(
            plaintext=f"pua_secret-{self.count:04d}",
            prefix=f"pua_{self.count:04d}",
            token_hash=digest_of(self.count),
        )


class FakeAppAdminTx:
    """One transaction over a working copy of the world."""

    def __init__(self, world: AppAdminWorld) -> None:
        self.world = world

    def _record(self, row: AppRow) -> AppRecord:
        return AppRecord(
            app_id=row.app_id,
            slug=row.slug,
            status=row.status,
            config=row.config,
            credential_prefix=row.credential.prefix,
            active_manifest_version=row.active_version,
        )

    def _row(self, app_id: UUID) -> AppRow:
        return next(row for row in self.world.apps.values() if row.app_id == app_id)

    def list_apps(self) -> tuple[AppRecord, ...]:
        return tuple(self._record(row) for _, row in sorted(self.world.apps.items()))

    def get_app(self, slug: str) -> AppRecord | None:
        row = self.world.apps.get(slug)
        return None if row is None else self._record(row)

    def add_app(self, *, slug: str, config: AppConfig, credential: MintedCredential) -> AppRecord:
        if slug in self.world.apps:
            raise AlreadyExistsError("an application with this slug already exists")
        row = AppRow(uuid4(), slug, "active", config, credential)
        self.world.apps[slug] = row
        return self._record(row)

    def update_app(self, app_id: UUID, config: AppConfig) -> None:
        self._row(app_id).config = config

    def set_app_status(self, app_id: UUID, status: str) -> None:
        self._row(app_id).status = status

    def replace_credential(self, app_id: UUID, credential: MintedCredential) -> None:
        self._row(app_id).credential = credential

    def manifest_history(self, app_id: UUID) -> tuple[ManifestHistoryItem, ...]:
        row = self._row(app_id)
        return tuple(
            ManifestHistoryItem(
                version.version_number,
                version.manifest_sha256,
                "1.0",
                datetime(2026, 1, 1, tzinfo=UTC),
                version.version_number == row.active_version,
            )
            for version in self.world.versions.get(app_id, [])
        )

    def manifest_version(self, app_id: UUID, version_number: int) -> ManifestVersionView | None:
        return next(
            (v for v in self.world.versions.get(app_id, []) if v.version_number == version_number), None
        )

    def record_audit(self, entry: AuditEntry) -> None:
        self.world.audit.append(entry)


class FakeAppAdminStore:
    """Commits the working copy only when the block finishes without an error."""

    def __init__(self, world: AppAdminWorld | None = None) -> None:
        self.world = world or AppAdminWorld()

    @contextmanager
    def transaction(self) -> Iterator[FakeAppAdminTx]:
        working = copy.deepcopy(self.world)
        yield FakeAppAdminTx(working)
        self.world.apps = working.apps
        self.world.versions = working.versions
        self.world.audit = working.audit

    def publish(self, slug: str, payload: dict[str, object]) -> int:
        """Store ``payload`` as the next manifest version of ``slug`` and activate it."""
        row = self.world.apps[slug]
        versions = self.world.versions.setdefault(row.app_id, [])
        number = len(versions) + 1
        versions.append(ManifestVersionView(number, f"sha-{number}", payload))
        row.active_version = number
        return number


@dataclass
class AppAdminRig:
    """Use-case context plus the doubles behind it."""

    context: AppAdminContext
    store: FakeAppAdminStore
    minter: CountingMinter


def make_app_admin_rig() -> AppAdminRig:
    """An empty registry."""
    store = FakeAppAdminStore()
    minter = CountingMinter()
    return AppAdminRig(
        context=AppAdminContext(store=store, minter=minter),  # type: ignore[arg-type]
        store=store,
        minter=minter,
    )
