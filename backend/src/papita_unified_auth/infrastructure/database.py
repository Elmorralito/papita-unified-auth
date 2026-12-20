"""Database wiring: tenancy configuration and table classifications shared by migrations and tests."""

from __future__ import annotations

from uuid import UUID

from papita.data import TenancyConfig, TenancyMode

TENANCY = TenancyConfig(mode=TenancyMode.MULTI, app_role="papita_auth_app")
"""Runtime role and GUC setting enforced across all Ring 2 tenant-owned tables."""

SYSTEM_AUDIT_TENANT_ID = UUID("00000000-0000-0000-0000-000000000001")
"""Sentinel tenant ID used to record platform-level audit events without weakening RLS."""

RLS_EXEMPT_TABLES: tuple[str, ...] = ("idempotency_keys", "outbox_events")
"""Framework-managed tables with string ``tenant_id`` keys relayed across tenants."""

RING1_GLOBAL_TABLES: tuple[str, ...] = (
    "tenant",
    "principal",
    "external_identity",
    "app_registration",
    "app_manifest_version",
)

RING2_TENANT_RLS_TABLES: tuple[str, ...] = (
    "tenant_membership",
    "tenant_app_subscription",
    "channel_access_policy",
    "scope_instance",
    "custom_role_definition",
    "principal_role_grant",
    "audit_event",
)

APPEND_ONLY_TABLES: tuple[str, ...] = (
    "app_manifest_version",
    "audit_event",
)
