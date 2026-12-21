"""Registry SQL adapters against SQLite: checks the queries and transaction handling without a server.

SQLite has no row-level security, ``FOR UPDATE`` or per-role privileges, so isolation and privilege
checks live in ``test_sql_registry_postgres.py`` (CI). Everything else the adapter does runs here.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from datetime import timedelta
from typing import Any

import pytest
from papita.data import Base
from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from admin_sql_scenario import run_admin_scenario
from app_admin_sql_scenario import run_app_admin_scenario
from console_reads_sql_scenario import run_console_reads_scenario
from papita_unified_auth.infrastructure import models  # noqa: F401 - registers the tables on Base.metadata
from registry_fakes import NOW, MutableClock
from registry_sql_scenario import run_registry_scenario, seed
from tenancy_sql_scenario import run_tenancy_scenario


class SqliteSessions:
    """Stands in for ``TenantSessionFactory`` where there is no tenant GUC to set."""

    def __init__(self) -> None:
        engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
        Base.metadata.create_all(engine)
        self._factory = sessionmaker(engine, expire_on_commit=False)
        self.engine = engine

    @contextmanager
    def tenant_session(self, tenant_id: Any = None) -> Iterator[Session]:
        session = self._factory()
        try:
            yield session
        finally:
            session.close()

    @contextmanager
    def unscoped_session(self, *, reason: str) -> Iterator[Session]:
        assert reason
        with self.tenant_session() as session:
            yield session


@pytest.fixture
def sessions() -> Iterator[SqliteSessions]:
    stand_in = SqliteSessions()
    yield stand_in
    stand_in.engine.dispose()


def test_registry_scenario_runs_on_the_sql_adapters(sessions: SqliteSessions) -> None:
    ids = seed(sessions, guest_ends_at=NOW + timedelta(days=7))

    run_registry_scenario(sessions, ids, MutableClock(NOW))


def test_admin_scenario_runs_on_the_sql_adapters(sessions: SqliteSessions) -> None:
    ids = seed(sessions, guest_ends_at=NOW + timedelta(days=7))

    run_admin_scenario(sessions, ids, MutableClock(NOW), microsecond_timestamps=False)


def test_tenancy_scenario_runs_on_the_sql_adapters(sessions: SqliteSessions) -> None:
    ids = seed(sessions, guest_ends_at=NOW + timedelta(days=7))

    run_tenancy_scenario(sessions, ids, MutableClock(NOW))


def test_app_admin_scenario_runs_on_the_sql_adapters(sessions: SqliteSessions) -> None:
    ids = seed(sessions, guest_ends_at=NOW + timedelta(days=7))

    run_app_admin_scenario(sessions, ids)


def test_console_reads_scenario_runs_on_the_sql_adapters(sessions: SqliteSessions) -> None:
    ids = seed(sessions, guest_ends_at=NOW + timedelta(days=7))

    run_console_reads_scenario(sessions, ids)
