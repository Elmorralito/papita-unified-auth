"""Create Ring 1 global and Ring 2 tenant-RLS Track B governance schema.

Revision ID: 0002
Revises: 0001
Create Date: 2026-12-19
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from papita.data.migrations import (
    REJECT_MUTATION_FUNCTION,
    enable_tenant_rls,
    grant,
    make_append_only,
)
from sqlalchemy.dialects import postgresql

from papita_unified_auth.infrastructure.database import (
    APPEND_ONLY_TABLES,
    RING2_TENANT_RLS_TABLES,
    TENANCY,
)

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_MUTABLE_TABLES: tuple[str, ...] = (
    "idempotency_keys",
    "outbox_events",
    "tenant",
    "principal",
    "external_identity",
    "app_registration",
    "tenant_membership",
    "tenant_app_subscription",
    "channel_access_policy",
    "scope_instance",
    "custom_role_definition",
    "principal_role_grant",
)


def upgrade() -> None:
    """Create Track B tables, composite FKs, FORCE RLS policies and append-only triggers."""
    op.create_table(
        "idempotency_keys",
        sa.Column("tenant_id", sa.String(64), nullable=False),
        sa.Column("principal_id", sa.String(128), nullable=False),
        sa.Column("method", sa.String(8), nullable=False),
        sa.Column("route", sa.String(256), nullable=False),
        sa.Column("key", sa.String(128), nullable=False),
        sa.Column("request_hash", sa.String(64), nullable=False),
        sa.Column("status_code", sa.Integer(), nullable=False),
        sa.Column("response_body", postgresql.JSONB(), nullable=True),
        sa.Column("response_headers", postgresql.JSONB(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.PrimaryKeyConstraint(
            "tenant_id", "principal_id", "method", "route", "key", name="pk_idempotency_keys"
        ),
    )

    op.create_table(
        "outbox_events",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.String(64), nullable=True),
        sa.Column("topic", sa.String(128), nullable=False),
        sa.Column("payload", postgresql.JSONB(), nullable=False),
        sa.Column("correlation_id", sa.String(128), nullable=True),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("attempts", sa.Integer(), nullable=False),
        sa.Column("last_error", sa.Text(), nullable=True),
        sa.Column(
            "available_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("sent_at", sa.DateTime(timezone=True), nullable=True),
        sa.PrimaryKeyConstraint("id", name="pk_outbox_events"),
    )
    op.create_index("ix_outbox_events_pending", "outbox_events", ["status", "available_at"])

    op.create_table(
        "tenant",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("slug", sa.String(63), nullable=False),
        sa.Column("display_name", sa.String(255), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("status IN ('active', 'suspended')", name="ck_tenant_status_valid"),
        sa.PrimaryKeyConstraint("id", name="pk_tenant"),
        sa.UniqueConstraint("slug", name="uq_tenant_slug"),
    )
    op.execute("CREATE UNIQUE INDEX uq_tenant_lower_slug ON tenant (lower(slug))")

    op.create_table(
        "principal",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("primary_email", sa.String(320), nullable=False),
        sa.Column("email_verified", sa.Boolean(), nullable=False),
        sa.Column("display_name", sa.String(255), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("platform_operator", sa.Boolean(), nullable=False),
        sa.Column("mfa_enrolled", sa.Boolean(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'disabled')",
            name="ck_principal_status_valid",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_principal"),
    )
    op.execute("CREATE UNIQUE INDEX uq_principal_lower_email ON principal (lower(primary_email))")

    op.create_table(
        "external_identity",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("principal_id", sa.Uuid(), nullable=False),
        sa.Column("provider", sa.String(64), nullable=False),
        sa.Column("issuer", sa.String(512), nullable=False),
        sa.Column("subject", sa.String(255), nullable=False),
        sa.Column(
            "linked_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["principal.id"],
            ondelete="CASCADE",
            name="fk_external_identity_principal_id_principal",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_external_identity"),
        sa.UniqueConstraint("issuer", "subject", name="uq_external_identity_issuer_subject"),
    )
    op.create_index("ix_external_identity_principal_id", "external_identity", ["principal_id"])

    op.create_table(
        "app_registration",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("slug", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("allowed_zones", postgresql.ARRAY(sa.String(64)), nullable=False),
        sa.Column("require_mfa_zones", postgresql.ARRAY(sa.String(64)), nullable=False),
        sa.Column("public_origin", sa.String(512), nullable=True),
        sa.Column("vpn_origin", sa.String(512), nullable=True),
        sa.Column("lan_origin", sa.String(512), nullable=True),
        sa.Column("callback_uris", postgresql.ARRAY(sa.String(512)), nullable=False),
        sa.Column("sync_webhook_url", sa.String(512), nullable=True),
        sa.Column("m2m_token_prefix", sa.String(32), nullable=False),
        sa.Column("m2m_token_hash", sa.String(64), nullable=False),
        sa.Column("active_manifest_version_id", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("status IN ('active', 'disabled')", name="ck_app_registration_status_valid"),
        sa.CheckConstraint(
            "allowed_zones <@ ARRAY['public', 'vpn', 'lan']::varchar[]",
            name="ck_app_registration_zones_valid",
        ),
        sa.CheckConstraint(
            "require_mfa_zones <@ ARRAY['public', 'vpn', 'lan']::varchar[]",
            name="ck_app_registration_mfa_zones_valid",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_app_registration"),
        sa.UniqueConstraint("slug", name="uq_app_registration_slug"),
    )

    op.create_table(
        "app_manifest_version",
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("app_id", sa.Uuid(), nullable=False),
        sa.Column("version_number", sa.Integer(), nullable=False),
        sa.Column("schema_version", sa.String(16), nullable=False),
        sa.Column("manifest_sha256", sa.String(64), nullable=False),
        sa.Column("manifest_json", postgresql.JSONB(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("version_number >= 1", name="ck_app_manifest_version_positive"),
        sa.ForeignKeyConstraint(
            ["app_id"],
            ["app_registration.id"],
            ondelete="RESTRICT",
            name="fk_app_manifest_version_app_id_app_registration",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_app_manifest_version"),
        sa.UniqueConstraint("app_id", "version_number", name="uq_app_manifest_version_num"),
        sa.UniqueConstraint("app_id", "manifest_sha256", name="uq_app_manifest_version_sha256"),
    )
    op.create_foreign_key(
        "fk_app_registration_active_manifest_version",
        "app_registration",
        "app_manifest_version",
        ["active_manifest_version_id"],
        ["id"],
        ondelete="RESTRICT",
    )

    op.create_table(
        "tenant_membership",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("principal_id", sa.Uuid(), nullable=False),
        sa.Column("membership_kind", sa.String(32), nullable=False),
        sa.Column("status", sa.String(32), nullable=False),
        sa.Column("invited_by", sa.Uuid(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "membership_kind IN ('internal', 'external_collaborator', 'external_client')",
            name="ck_tenant_membership_kind_valid",
        ),
        sa.CheckConstraint(
            "status IN ('invited', 'active', 'suspended', 'revoked')",
            name="ck_tenant_membership_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], ondelete="RESTRICT", name="fk_tenant_membership_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["principal_id"],
            ["principal.id"],
            ondelete="RESTRICT",
            name="fk_tenant_membership_principal",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_membership"),
        sa.UniqueConstraint("tenant_id", "principal_id", name="uq_tenant_membership_principal"),
    )
    op.create_index("ix_tenant_membership_principal_id", "tenant_membership", ["principal_id"])

    op.create_table(
        "tenant_app_subscription",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("app_id", sa.Uuid(), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("zone_ceiling", postgresql.ARRAY(sa.String(64)), nullable=False),
        sa.Column("last_sync_revision", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "last_sync_revision >= 0", name="ck_tenant_app_subscription_sync_revision_nonneg"
        ),
        sa.CheckConstraint(
            "zone_ceiling <@ ARRAY['public', 'vpn', 'lan']::varchar[]",
            name="ck_tenant_app_subscription_zones_valid",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], ondelete="RESTRICT", name="fk_tenant_app_subscription_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["app_id"],
            ["app_registration.id"],
            ondelete="RESTRICT",
            name="fk_tenant_app_subscription_app",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_tenant_app_subscription"),
        sa.UniqueConstraint("tenant_id", "app_id", name="uq_tenant_app_subscription_app"),
    )

    op.create_table(
        "channel_access_policy",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("app_id", sa.Uuid(), nullable=False),
        sa.Column("allowed_zones", postgresql.ARRAY(sa.String(64)), nullable=False),
        sa.Column("require_mfa", sa.Boolean(), nullable=False),
        sa.Column("max_ticket_ttl_seconds", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "max_ticket_ttl_seconds >= 60 AND max_ticket_ttl_seconds <= 900",
            name="ck_channel_access_policy_ticket_ttl_bounds",
        ),
        sa.CheckConstraint(
            "allowed_zones <@ ARRAY['public', 'vpn', 'lan']::varchar[]",
            name="ck_channel_access_policy_zones_valid",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], ondelete="RESTRICT", name="fk_channel_access_policy_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "membership_id"],
            ["tenant_membership.tenant_id", "tenant_membership.id"],
            ondelete="CASCADE",
            name="fk_channel_access_policy_membership",
        ),
        sa.ForeignKeyConstraint(
            ["app_id"],
            ["app_registration.id"],
            ondelete="RESTRICT",
            name="fk_channel_access_policy_app",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_channel_access_policy"),
        sa.UniqueConstraint(
            "tenant_id", "membership_id", "app_id", name="uq_channel_access_policy_member_app"
        ),
    )

    op.create_table(
        "scope_instance",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("app_id", sa.Uuid(), nullable=False),
        sa.Column("scope_type", sa.String(64), nullable=False),
        sa.Column("external_scope_id", sa.String(255), nullable=False),
        sa.Column("parent_scope_instance_id", sa.Uuid(), nullable=True),
        sa.Column("display_name", sa.String(255), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column(
            "synced_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], ondelete="RESTRICT", name="fk_scope_instance_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["app_id"], ["app_registration.id"], ondelete="RESTRICT", name="fk_scope_instance_app"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "parent_scope_instance_id"],
            ["scope_instance.tenant_id", "scope_instance.id"],
            ondelete="RESTRICT",
            name="fk_scope_instance_parent",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_scope_instance"),
        sa.UniqueConstraint(
            "tenant_id", "app_id", "scope_type", "external_scope_id", name="uq_scope_instance_external"
        ),
    )
    op.create_index(
        "ix_scope_instance_tree", "scope_instance", ["tenant_id", "app_id", "parent_scope_instance_id"]
    )

    op.create_table(
        "custom_role_definition",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("app_id", sa.Uuid(), nullable=False),
        sa.Column("role_code", sa.String(64), nullable=False),
        sa.Column("display_name", sa.String(120), nullable=False),
        sa.Column("permissions", postgresql.ARRAY(sa.String(128)), nullable=False),
        sa.Column("assignable_scope_types", postgresql.ARRAY(sa.String(64)), nullable=False),
        sa.Column("tenant_wide", sa.Boolean(), nullable=False),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("active", sa.Boolean(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("version >= 1", name="ck_custom_role_definition_version_positive"),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], ondelete="RESTRICT", name="fk_custom_role_definition_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["app_id"],
            ["app_registration.id"],
            ondelete="RESTRICT",
            name="fk_custom_role_definition_app",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_custom_role_definition"),
        sa.UniqueConstraint("tenant_id", "app_id", "role_code", name="uq_custom_role_code"),
    )

    op.create_table(
        "principal_role_grant",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("app_id", sa.Uuid(), nullable=False),
        sa.Column("role_source", sa.String(32), nullable=False),
        sa.Column("role_code", sa.String(64), nullable=False),
        sa.Column("scope_instance_id", sa.Uuid(), nullable=True),
        sa.Column("granted_by", sa.Uuid(), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("sync_revision", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role_source IN ('manifest_builtin', 'tenant_custom')",
            name="ck_principal_role_grant_role_source_valid",
        ),
        sa.CheckConstraint(
            "sync_revision >= 1", name="ck_principal_role_grant_sync_revision_positive"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"], ["tenant.id"], ondelete="RESTRICT", name="fk_principal_role_grant_tenant"
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "membership_id"],
            ["tenant_membership.tenant_id", "tenant_membership.id"],
            ondelete="CASCADE",
            name="fk_principal_role_grant_membership",
        ),
        sa.ForeignKeyConstraint(
            ["app_id"],
            ["app_registration.id"],
            ondelete="RESTRICT",
            name="fk_principal_role_grant_app",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id", "scope_instance_id"],
            ["scope_instance.tenant_id", "scope_instance.id"],
            ondelete="RESTRICT",
            name="fk_principal_role_grant_scope",
        ),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_principal_role_grant"),
    )
    op.create_index(
        "ix_principal_role_grant_lookup",
        "principal_role_grant",
        ["tenant_id", "app_id", "membership_id"],
    )
    op.execute(
        "CREATE UNIQUE INDEX uq_principal_role_grant_active ON principal_role_grant "
        "(tenant_id, membership_id, app_id, role_code, "
        "COALESCE(scope_instance_id, '00000000-0000-0000-0000-000000000000'::uuid)) "
        "WHERE revoked_at IS NULL"
    )

    op.create_table(
        "audit_event",
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("id", sa.Uuid(), nullable=False),
        sa.Column(
            "occurred_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("actor_principal_id", sa.Uuid(), nullable=True),
        sa.Column("actor_type", sa.String(32), nullable=False),
        sa.Column("action", sa.String(128), nullable=False),
        sa.Column("target_type", sa.String(64), nullable=False),
        sa.Column("target_id", sa.String(255), nullable=False),
        sa.Column("network_zone", sa.String(16), nullable=True),
        sa.Column("correlation_id", sa.String(128), nullable=True),
        sa.Column("metadata_json", postgresql.JSONB(), nullable=False),
        sa.PrimaryKeyConstraint("tenant_id", "id", name="pk_audit_event"),
    )
    op.create_index("ix_audit_event_tenant_occurred", "audit_event", ["tenant_id", "occurred_at"])
    op.create_index("ix_audit_event_action", "audit_event", ["tenant_id", "action"])

    for table_name in _MUTABLE_TABLES:
        grant(table_name, TENANCY.app_role, ("SELECT", "INSERT", "UPDATE", "DELETE"))

    for append_table in APPEND_ONLY_TABLES:
        grant(append_table, TENANCY.app_role, ("SELECT", "INSERT"))
        make_append_only(append_table, revoke_from=(TENANCY.app_role,))

    for rls_table in RING2_TENANT_RLS_TABLES:
        enable_tenant_rls(rls_table, role=TENANCY.app_role, setting=TENANCY.setting_name)


def downgrade() -> None:
    """Drop Track B tables and append-only mutation function in reverse dependency order."""
    op.drop_table("audit_event")
    op.drop_table("principal_role_grant")
    op.drop_table("custom_role_definition")
    op.drop_table("scope_instance")
    op.drop_table("channel_access_policy")
    op.drop_table("tenant_app_subscription")
    op.drop_table("tenant_membership")
    op.drop_constraint(
        "fk_app_registration_active_manifest_version",
        "app_registration",
        type_="foreignkey",
    )
    op.drop_table("app_manifest_version")
    op.drop_table("app_registration")
    op.drop_table("external_identity")
    op.drop_table("principal")
    op.drop_table("tenant")
    op.drop_table("outbox_events")
    op.drop_table("idempotency_keys")
    op.execute(f"DROP FUNCTION IF EXISTS {REJECT_MUTATION_FUNCTION}()")
