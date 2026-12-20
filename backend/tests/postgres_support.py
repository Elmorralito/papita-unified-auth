"""Shared PostgreSQL bootstrap for tests that need the real migrated schema (CI service container)."""

from __future__ import annotations

import io
from pathlib import Path

from alembic.config import Config
from alembic.runtime.environment import EnvironmentContext
from alembic.script import ScriptDirectory
from papita.data import Base
from sqlalchemy import text
from sqlalchemy.engine import Engine

from papita_unified_auth.infrastructure.database import TENANCY

_ROOT = Path(__file__).parents[1]


def _alembic_script() -> ScriptDirectory:
    cfg = Config(str(_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_ROOT / "src" / "papita_unified_auth" / "migrations"))
    return ScriptDirectory.from_config(cfg)


def render_upgrade_sql() -> str:
    """Offline SQL for every migration up to head, as the migration tests render it."""
    script = _alembic_script()
    buf = io.StringIO()

    def run_upgrade(rev: object, _context: object) -> list[object]:
        return script._upgrade_revs("head", rev)  # type: ignore[arg-type, return-value]

    with EnvironmentContext(
        Config(),
        script,
        fn=run_upgrade,
        as_sql=True,
        starting_rev=None,
        destination_rev="head",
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


def migrate_fresh_database(engine: Engine) -> None:
    """Drop ``public``, apply every migration and grant the application role to the test user."""
    with engine.begin() as conn:
        # A recreated schema grants nothing; without USAGE the app role cannot see any table in it.
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
        conn.execute(text("GRANT USAGE ON SCHEMA public TO PUBLIC"))
        for stmt in render_upgrade_sql().split(";\n"):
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
