"""Registry SQL adapters against a migrated PostgreSQL (CI only; needs the ``postgres_url`` fixture).

Runs the same scenario as the SQLite test, then proves what only a real server can: tenant rows are
invisible across tenants, and the application role cannot rewrite published manifests.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from papita.data import TenantSessionFactory, build_engine
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from admin_sql_scenario import run_admin_scenario
from app_admin_sql_scenario import run_app_admin_scenario
from console_reads_sql_scenario import run_console_reads_scenario
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.database import TENANCY
from postgres_support import migrate_fresh_database
from registry_fakes import NOW, MutableClock
from registry_sql_scenario import run_registry_scenario, seed
from tenancy_sql_scenario import run_tenancy_scenario


@pytest.mark.postgres
def test_registry_scenario_isolation_and_append_only_manifests(postgres_url: str) -> None:
    engine = build_engine(postgres_url, application_name="pua-registry-test")
    try:
        migrate_fresh_database(engine)
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
        ids = seed(sessions, guest_ends_at=NOW + timedelta(days=7))

        run_registry_scenario(sessions, ids, MutableClock(NOW))

        # row-level security: the other tenant sees none of the first tenant's registry rows
        with sessions.tenant_session(ids.other_tenant_id) as s, s.begin():
            for model in (
                models.PrincipalRoleGrantModel,
                models.ScopeInstanceModel,
                models.CustomRoleDefinitionModel,
                models.TenantMembershipModel,
                models.AuditEventModel,
            ):
                assert s.scalars(select(model)).all() == [], model.__name__

        # and cannot write into the first tenant's scope either
        with sessions.tenant_session(ids.other_tenant_id) as s, pytest.raises(DBAPIError), s.begin():
            s.add(
                models.ScopeInstanceModel(
                    tenant_id=ids.tenant_id,
                    app_id=ids.app_id,
                    scope_type="region",
                    external_scope_id="smuggled",
                    display_name="Smuggled",
                )
            )

        # published manifests are append-only for the application role
        with sessions.tenant_session(ids.tenant_id) as s, pytest.raises(DBAPIError), s.begin():
            s.execute(update(models.AppManifestVersionModel).values(schema_version="9.9"))
        with sessions.tenant_session(ids.tenant_id) as s, pytest.raises(DBAPIError), s.begin():
            s.execute(delete(models.AppManifestVersionModel))

        # the audit trail is append-only too
        with sessions.tenant_session(ids.tenant_id) as s, pytest.raises(DBAPIError), s.begin():
            s.execute(text("DELETE FROM audit_event"))
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_admin_scenario_on_a_migrated_database(postgres_url: str) -> None:
    engine = build_engine(postgres_url, application_name="pua-admin-test")
    try:
        migrate_fresh_database(engine)
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
        ids = seed(sessions, guest_ends_at=NOW + timedelta(days=7))

        run_admin_scenario(sessions, ids, MutableClock(NOW))
        run_tenancy_scenario(sessions, ids, MutableClock(NOW))
        run_app_admin_scenario(sessions, ids)
        run_console_reads_scenario(sessions, ids)

        # the other tenant cannot read this tenant's channel policies or audit trail
        with sessions.tenant_session(ids.other_tenant_id) as s, s.begin():
            assert s.scalars(select(models.ChannelAccessPolicyModel)).all() == []
            assert all(
                row.tenant_id == ids.other_tenant_id for row in s.scalars(select(models.AuditEventModel))
            )

        # a tenant session cannot activate or promote another tenant's membership (row-level security)
        with sessions.tenant_session(ids.other_tenant_id) as s, s.begin():
            hit = s.execute(
                update(models.TenantMembershipModel)
                .where(models.TenantMembershipModel.tenant_id == ids.tenant_id)
                .values(status="revoked", tenant_admin=True)
            )
            assert hit.rowcount == 0  # type: ignore[attr-defined]
    finally:
        engine.dispose()
