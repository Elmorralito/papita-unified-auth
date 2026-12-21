"""Ports of application registration: the registry of onboarded apps, credentials and manifest history."""

from __future__ import annotations

from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol
from uuid import UUID

from papita_unified_auth.application.registry_ports import AuditEntry, ManifestVersionView
from papita_unified_auth.domain.apps import AppConfig

# --- read models ------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class AppRecord:
    """A registered application as the administration sees it. The credential is never part of it."""

    app_id: UUID
    slug: str
    status: str
    config: AppConfig
    credential_prefix: str
    active_manifest_version: int | None


@dataclass(frozen=True, slots=True)
class ManifestHistoryItem:
    """One stored manifest version of an application."""

    version_number: int
    manifest_sha256: str
    schema_version: str
    created_at: datetime | None
    active: bool


@dataclass(frozen=True, slots=True)
class MintedCredential:
    """A freshly minted machine credential: the plaintext is shown once, only the digest is stored."""

    plaintext: str = field(repr=False)
    prefix: str
    token_hash: str


# --- ports ------------------------------------------------------------------------------------


class CredentialMinterPort(Protocol):
    """Mints machine credentials; the implementation owns the prefix and the randomness."""

    def mint(self) -> MintedCredential:
        """A new credential with 256 bits of randomness."""
        ...


class AppAdminTx(Protocol):
    """One transaction over the global registry, with the platform audit trail in the same commit."""

    def list_apps(self) -> tuple[AppRecord, ...]:
        """Every application ordered by slug."""
        ...

    def get_app(self, slug: str) -> AppRecord | None:
        """The application with ``slug``, row-locked for the rest of the transaction."""
        ...

    def add_app(self, *, slug: str, config: AppConfig, credential: MintedCredential) -> AppRecord:
        """Insert an ``active`` application with its credential digest."""
        ...

    def update_app(self, app_id: UUID, config: AppConfig) -> None:
        """Replace the settings of the application."""
        ...

    def set_app_status(self, app_id: UUID, status: str) -> None:
        """Move the application to ``status``."""
        ...

    def replace_credential(self, app_id: UUID, credential: MintedCredential) -> None:
        """Make ``credential`` the only credential that authenticates the application."""
        ...

    def manifest_history(self, app_id: UUID) -> tuple[ManifestHistoryItem, ...]:
        """Every stored version, oldest first."""
        ...

    def manifest_version(self, app_id: UUID, version_number: int) -> ManifestVersionView | None:
        """One stored version with its payload."""
        ...

    def record_audit(self, entry: AuditEntry) -> None:
        """Append a platform-level audit event in this transaction."""
        ...


class AppAdminStorePort(Protocol):
    """Opens transactions over the global registry."""

    def transaction(self) -> AbstractContextManager[AppAdminTx]:
        """Commit on success, roll back on any error.

        Raises:
            AlreadyExistsError: from the commit when an application slug is already registered.
        """
        ...
