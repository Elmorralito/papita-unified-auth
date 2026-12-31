"""SQLAlchemy 2.0 ORM models for Ring 1 global and Ring 2 tenant-RLS tables (docs/erd.md)."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any

from papita.data import Base, TenantOwnedMixin, TimestampMixin, composite_fk
from papita.data.idempotency import idempotency_table
from papita.data.outbox import outbox_table
from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Table,
    UniqueConstraint,
    Uuid,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

_JSON = JSON().with_variant(JSONB(), "postgresql")
_STR_ARRAY = JSON().with_variant(ARRAY(String(64)), "postgresql")
_URI_ARRAY = JSON().with_variant(ARRAY(String(512)), "postgresql")
_PERM_ARRAY = JSON().with_variant(ARRAY(String(128)), "postgresql")

IDEMPOTENCY_TABLE: Table = idempotency_table(Base.metadata, name="idempotency_keys")
OUTBOX_TABLE: Table = outbox_table(Base.metadata, name="outbox_events")


class TenantModel(TimestampMixin, Base):
    """Root tenant organization boundary (Ring 1 global table)."""

    __tablename__ = "tenant"
    __table_args__ = (
        CheckConstraint("status IN ('active', 'suspended')", name="status_valid"),
        Index("uq_tenant_lower_slug", func.lower(text("slug")), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String(63), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")


class PrincipalModel(TimestampMixin, Base):
    """Canonical cross-application human identity (Ring 1 global table)."""

    __tablename__ = "principal"
    __table_args__ = (
        CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'disabled')",
            name="status_valid",
        ),
        Index("uq_principal_lower_email", func.lower(text("primary_email")), unique=True),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    primary_email: Mapped[str] = mapped_column(String(320), nullable=False)
    email_verified: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="invited")
    platform_operator: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    mfa_enrolled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)


class ExternalIdentityModel(Base):
    """Verified upstream OIDC subject linked to a canonical principal (Ring 1 global table)."""

    __tablename__ = "external_identity"
    __table_args__ = (
        UniqueConstraint("issuer", "subject", name="uq_external_identity_issuer_subject"),
        Index("ix_external_identity_principal_id", "principal_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    principal_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("principal.id", ondelete="CASCADE"), nullable=False
    )
    provider: Mapped[str] = mapped_column(String(64), nullable=False, default="cognito")
    issuer: Mapped[str] = mapped_column(String(512), nullable=False)
    subject: Mapped[str] = mapped_column(String(255), nullable=False)
    linked_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AppRegistrationModel(TimestampMixin, Base):
    """Onboarded application registration and zone ceiling (Ring 1 global table)."""

    __tablename__ = "app_registration"
    __table_args__ = (CheckConstraint("status IN ('active', 'disabled')", name="status_valid"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    slug: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="active")
    allowed_zones: Mapped[list[str]] = mapped_column(_STR_ARRAY, nullable=False)
    require_mfa_zones: Mapped[list[str]] = mapped_column(_STR_ARRAY, nullable=False)
    public_origin: Mapped[str | None] = mapped_column(String(512), nullable=True)
    vpn_origin: Mapped[str | None] = mapped_column(String(512), nullable=True)
    lan_origin: Mapped[str | None] = mapped_column(String(512), nullable=True)
    callback_uris: Mapped[list[str]] = mapped_column(_URI_ARRAY, nullable=False)
    sync_webhook_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    m2m_token_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    m2m_token_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    active_manifest_version_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid,
        ForeignKey("app_manifest_version.id", use_alter=True, ondelete="RESTRICT"),
        nullable=True,
    )


class AppManifestVersionModel(Base):
    """Immutable versioned ``AppAccessManifest`` payload (Ring 1 append-only table)."""

    __tablename__ = "app_manifest_version"
    __table_args__ = (
        UniqueConstraint("app_id", "version_number", name="uq_app_manifest_version_num"),
        UniqueConstraint("app_id", "manifest_sha256", name="uq_app_manifest_version_sha256"),
        CheckConstraint("version_number >= 1", name="version_positive"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    app_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("app_registration.id", ondelete="RESTRICT"), nullable=False
    )
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)
    schema_version: Mapped[str] = mapped_column(String(16), nullable=False, default="1.0")
    manifest_sha256: Mapped[str] = mapped_column(String(64), nullable=False)
    manifest_json: Mapped[dict[str, Any]] = mapped_column(_JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class TenantMembershipModel(TenantOwnedMixin, TimestampMixin, Base):
    """Affiliation of a principal with one tenant (Ring 2 FORCE RLS table)."""

    __tablename__ = "tenant_membership"
    __table_args__ = (
        UniqueConstraint("tenant_id", "principal_id", name="uq_tenant_membership_principal"),
        CheckConstraint(
            "membership_kind IN ('internal', 'external_collaborator', 'external_client')",
            name="kind_valid",
        ),
        CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'revoked')",
            name="status_valid",
        ),
        Index("ix_tenant_membership_principal_id", "principal_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("tenant.id", ondelete="RESTRICT"), primary_key=True
    )
    principal_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("principal.id", ondelete="RESTRICT"), nullable=False
    )
    membership_kind: Mapped[str] = mapped_column(String(32), nullable=False, default="internal")
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="invited")
    tenant_admin: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    invited_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class TenantAppSubscriptionModel(TenantOwnedMixin, TimestampMixin, Base):
    """Per-tenant application enablement, zone ceiling and monotonic sync counter (Ring 2 FORCE RLS)."""

    __tablename__ = "tenant_app_subscription"
    __table_args__ = (
        UniqueConstraint("tenant_id", "app_id", name="uq_tenant_app_subscription_app"),
        CheckConstraint("last_sync_revision >= 0", name="sync_revision_nonneg"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("tenant.id", ondelete="RESTRICT"), primary_key=True
    )
    app_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("app_registration.id", ondelete="RESTRICT"), nullable=False
    )
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    zone_ceiling: Mapped[list[str]] = mapped_column(_STR_ARRAY, nullable=False)
    last_sync_revision: Mapped[int] = mapped_column(BigInteger, nullable=False, default=0)


class ChannelAccessPolicyModel(TenantOwnedMixin, TimestampMixin, Base):
    """Per-member, per-application network-zone and MFA rules (Ring 2 FORCE RLS)."""

    __tablename__ = "channel_access_policy"
    __table_args__ = (
        composite_fk(("tenant_id", "membership_id"), "tenant_membership", ondelete="CASCADE"),
        UniqueConstraint("tenant_id", "membership_id", "app_id", name="uq_channel_access_policy_member_app"),
        CheckConstraint(
            "max_ticket_ttl_seconds >= 60 AND max_ticket_ttl_seconds <= 900",
            name="ticket_ttl_bounds",
        ),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("tenant.id", ondelete="RESTRICT"), primary_key=True
    )
    membership_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    app_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("app_registration.id", ondelete="RESTRICT"), nullable=False
    )
    allowed_zones: Mapped[list[str]] = mapped_column(_STR_ARRAY, nullable=False)
    require_mfa: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    max_ticket_ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=900)


class ScopeInstanceModel(TenantOwnedMixin, Base):
    """Synced opaque resource scope node from an onboarded application (Ring 2 FORCE RLS)."""

    __tablename__ = "scope_instance"
    __table_args__ = (
        composite_fk(
            ("tenant_id", "parent_scope_instance_id"),
            "scope_instance",
            ondelete="RESTRICT",
            name="fk_scope_instance_parent",
        ),
        UniqueConstraint(
            "tenant_id",
            "app_id",
            "scope_type",
            "external_scope_id",
            name="uq_scope_instance_external",
        ),
        Index("ix_scope_instance_tree", "tenant_id", "app_id", "parent_scope_instance_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("tenant.id", ondelete="RESTRICT"), primary_key=True
    )
    app_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("app_registration.id", ondelete="RESTRICT"), nullable=False
    )
    scope_type: Mapped[str] = mapped_column(String(64), nullable=False)
    external_scope_id: Mapped[str] = mapped_column(String(255), nullable=False)
    parent_scope_instance_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    display_name: Mapped[str] = mapped_column(String(255), nullable=False)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    synced_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class CustomRoleDefinitionModel(TenantOwnedMixin, TimestampMixin, Base):
    """Tenant-defined custom role validated against an app manifest (Ring 2 FORCE RLS)."""

    __tablename__ = "custom_role_definition"
    __table_args__ = (
        UniqueConstraint("tenant_id", "app_id", "role_code", name="uq_custom_role_code"),
        CheckConstraint("version >= 1", name="version_positive"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("tenant.id", ondelete="RESTRICT"), primary_key=True
    )
    app_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("app_registration.id", ondelete="RESTRICT"), nullable=False
    )
    role_code: Mapped[str] = mapped_column(String(64), nullable=False)
    display_name: Mapped[str] = mapped_column(String(120), nullable=False)
    permissions: Mapped[list[str]] = mapped_column(_PERM_ARRAY, nullable=False)
    assignable_scope_types: Mapped[list[str]] = mapped_column(_STR_ARRAY, nullable=False)
    tenant_wide: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    version: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class PrincipalRoleGrantModel(TenantOwnedMixin, Base):
    """Scoped or tenant-wide role assignment stamped with sync_revision (Ring 2 FORCE RLS)."""

    __tablename__ = "principal_role_grant"
    __table_args__ = (
        composite_fk(("tenant_id", "membership_id"), "tenant_membership", ondelete="CASCADE"),
        composite_fk(("tenant_id", "scope_instance_id"), "scope_instance", ondelete="RESTRICT"),
        CheckConstraint(
            "role_source IN ('manifest_builtin', 'tenant_custom')",
            name="role_source_valid",
        ),
        CheckConstraint("sync_revision >= 1", name="sync_revision_positive"),
        Index("ix_principal_role_grant_lookup", "tenant_id", "app_id", "membership_id"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("tenant.id", ondelete="RESTRICT"), primary_key=True
    )
    membership_id: Mapped[uuid.UUID] = mapped_column(Uuid, nullable=False)
    app_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("app_registration.id", ondelete="RESTRICT"), nullable=False
    )
    role_source: Mapped[str] = mapped_column(String(32), nullable=False)
    role_code: Mapped[str] = mapped_column(String(64), nullable=False)
    scope_instance_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    granted_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    sync_revision: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )


class AuditEventModel(TenantOwnedMixin, Base):
    """Immutable governance and channel-access audit log (Ring 2 FORCE RLS + append-only)."""

    __tablename__ = "audit_event"
    __table_args__ = (
        Index("ix_audit_event_tenant_occurred", "tenant_id", "occurred_at"),
        Index("ix_audit_event_action", "tenant_id", "action"),
    )

    tenant_id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), nullable=False
    )
    actor_principal_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, nullable=True)
    actor_type: Mapped[str] = mapped_column(String(32), nullable=False)
    action: Mapped[str] = mapped_column(String(128), nullable=False)
    target_type: Mapped[str] = mapped_column(String(64), nullable=False)
    target_id: Mapped[str] = mapped_column(String(255), nullable=False)
    network_zone: Mapped[str | None] = mapped_column(String(16), nullable=True)
    correlation_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    metadata_json: Mapped[dict[str, Any]] = mapped_column(_JSON, nullable=False, default=dict)
