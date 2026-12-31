from __future__ import annotations

import io
from pathlib import Path
from uuid import uuid4

import pytest
from alembic.config import Config
from alembic.runtime.environment import EnvironmentContext
from alembic.script import ScriptDirectory
from papita.data import Base, TenantSessionFactory, build_engine
from papita.testing.rls import assert_rls_coverage
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.orm import sessionmaker

from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.database import (
    APPEND_ONLY_TABLES,
    RING1_GLOBAL_TABLES,
    RING2_TENANT_RLS_TABLES,
    RLS_EXEMPT_TABLES,
    TENANCY,
)


def _alembic_script() -> ScriptDirectory:
    cfg = Config(str(Path(__file__).parents[1] / "alembic.ini"))
    cfg.set_main_option(
        "script_location", str(Path(__file__).parents[1] / "src" / "papita_unified_auth" / "migrations")
    )
    return ScriptDirectory.from_config(cfg)


def _render_sql(*, upgrade: bool) -> str:
    script = _alembic_script()
    buf = io.StringIO()

    def run_upgrade(rev: object, _context: object) -> list[object]:
        return script._upgrade_revs("head", rev)  # type: ignore[arg-type, return-value]

    def run_downgrade(rev: object, _context: object) -> list[object]:
        return script._downgrade_revs("0001", rev)  # type: ignore[arg-type, return-value]

    fn = run_upgrade if upgrade else run_downgrade
    starting = None if upgrade else "0003"
    with EnvironmentContext(
        Config(),
        script,
        fn=fn,
        as_sql=True,
        starting_rev=starting,
        destination_rev="head" if upgrade else "0001",
    ) as env:
        env.configure(
            dialect_name="postgresql",
            output_buffer=buf,
            target_metadata=Base.metadata,
            literal_binds=True,
        )
        with env.begin_transaction():
            env.run_migrations()
    return buf.getvalue()


def test_metadata_declares_all_ring1_ring2_and_platform_tables() -> None:
    expected = set(RING1_GLOBAL_TABLES) | set(RING2_TENANT_RLS_TABLES) | set(RLS_EXEMPT_TABLES)
    assert set(Base.metadata.tables) == expected

    for rls_name in RING2_TENANT_RLS_TABLES:
        table = Base.metadata.tables[rls_name]
        pk_cols = [col.name for col in table.primary_key.columns]
        assert pk_cols == ["tenant_id", "id"], rls_name

    for global_name in RING1_GLOBAL_TABLES:
        table = Base.metadata.tables[global_name]
        assert "tenant_id" not in table.c, global_name


def test_offline_migrations_emit_rls_append_only_and_reversible_downgrade() -> None:
    sql_up = _render_sql(upgrade=True)
    assert f"CREATE ROLE {TENANCY.app_role} NOLOGIN NOBYPASSRLS" in sql_up
    for rls_table in RING2_TENANT_RLS_TABLES:
        assert f"ALTER TABLE {rls_table} ENABLE ROW LEVEL SECURITY" in sql_up
        assert f"ALTER TABLE {rls_table} FORCE ROW LEVEL SECURITY" in sql_up
        assert f"CREATE POLICY tenant_isolation ON {rls_table}" in sql_up
    for append_table in APPEND_ONLY_TABLES:
        assert f"REVOKE UPDATE, DELETE, TRUNCATE ON {append_table} FROM {TENANCY.app_role}" in sql_up

    sql_down = _render_sql(upgrade=False)
    assert "ALTER TABLE tenant_membership DROP COLUMN tenant_admin" in sql_down
    for table_name in (*RING2_TENANT_RLS_TABLES, *RING1_GLOBAL_TABLES, *RLS_EXEMPT_TABLES):
        assert f"DROP TABLE {table_name}" in sql_down


@pytest.mark.postgres
def test_postgres_rls_coverage_isolation_and_append_only(postgres_url: str) -> None:
    cfg = Config(str(Path(__file__).parents[1] / "alembic.ini"))
    cfg.set_main_option(
        "script_location", str(Path(__file__).parents[1] / "src" / "papita_unified_auth" / "migrations")
    )
    engine = build_engine(postgres_url, application_name="pua-schema-test")
    try:
        with engine.begin() as conn:
            # A recreated schema grants nothing; without USAGE the app role cannot see any table in it.
            conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
            conn.execute(text("GRANT USAGE ON SCHEMA public TO PUBLIC"))
            for stmt in _render_sql(upgrade=True).split(";\n"):
                cleaned = "\n".join(
                    line for line in stmt.splitlines() if not line.strip().startswith("--")
                ).strip()
                is_alembic_meta = cleaned.startswith(
                    ("INSERT INTO alembic_version", "CREATE TABLE alembic_version", "UPDATE alembic_version")
                )
                if cleaned and cleaned not in {"BEGIN", "COMMIT"} and not is_alembic_meta:
                    # Offline rendering already escapes "%" as "%%"; text() would escape it twice.
                    conn.execute(text(cleaned.replace("%%", "%")))
            conn.execute(text(f"GRANT {TENANCY.app_role} TO CURRENT_USER"))

        with engine.connect() as conn:
            assert_rls_coverage(
                conn,
                exempt=RLS_EXEMPT_TABLES,
                app_role=TENANCY.app_role,
            )

        tenant_a = uuid4()
        tenant_b = uuid4()
        principal_id = uuid4()
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)

        with sessions.unscoped_session(reason="seed_test_tenants") as s, s.begin():
            s.add(models.TenantModel(id=tenant_a, slug="tenant-a", display_name="Tenant A"))
            s.add(models.TenantModel(id=tenant_b, slug="tenant-b", display_name="Tenant B"))
            s.add(
                models.PrincipalModel(
                    id=principal_id,
                    primary_email="person@example.com",
                    email_verified=True,
                    display_name="Person",
                    status="active",
                )
            )

        with sessions.tenant_session(tenant_a) as s, s.begin():
            s.add(
                models.TenantMembershipModel(
                    tenant_id=tenant_a,
                    principal_id=principal_id,
                    membership_kind="internal",
                    status="active",
                )
            )
            s.add(
                models.AuditEventModel(
                    tenant_id=tenant_a,
                    actor_principal_id=principal_id,
                    actor_type="principal",
                    action="channel.issued",
                    target_type="app",
                    target_id="piggies-vetpharma",
                    network_zone="vpn",
                    metadata_json={},
                )
            )

        with sessions.tenant_session(tenant_b) as s, s.begin():
            assert s.scalars(select(models.TenantMembershipModel.id)).all() == []
            assert s.scalars(select(models.AuditEventModel.id)).all() == []

        with pytest.raises(DBAPIError), sessions.tenant_session(tenant_a) as s, s.begin():
            s.execute(text("DELETE FROM audit_event"))
    finally:
        engine.dispose()
