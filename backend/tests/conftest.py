from __future__ import annotations

import os
import secrets

import pytest

from papita_unified_auth.settings import AppSettings


@pytest.fixture(scope="session", autouse=True)
def _bridge_ci_database_env() -> None:
    """Bridge ``PUA_TEST_DATABASE_URL`` (from CI workflow) to ``PAPITA_TEST_DATABASE_URL``."""
    pua_url = os.environ.get("PUA_TEST_DATABASE_URL")
    if pua_url and "PAPITA_TEST_DATABASE_URL" not in os.environ:
        os.environ["PAPITA_TEST_DATABASE_URL"] = pua_url


@pytest.fixture
def settings() -> AppSettings:
    """Settings for tests: no real services, a fresh random secret per test."""
    return AppSettings(
        environment="ci",
        log_json=False,
        session_secret=secrets.token_urlsafe(48),
        database_url="postgresql+psycopg://app@localhost:5432/app",
        redis_url="redis://localhost:6379/0",
    )
