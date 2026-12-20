"""Readiness checks for the backing services; each raises when its service is unavailable."""

from __future__ import annotations

from collections.abc import Callable

import redis
from sqlalchemy import Engine, text


def database_check(engine: Engine) -> Callable[[], None]:
    """Run ``SELECT 1`` on a pooled connection."""

    def check() -> None:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))

    return check


def redis_check(client: redis.Redis) -> Callable[[], None]:
    """``PING`` the security-state instance."""

    def check() -> None:
        if not client.ping():
            raise ConnectionError("redis did not answer PING")

    return check


def always_ready() -> Callable[[], None]:
    """Placeholder check for services without backing stores."""

    def check() -> None:
        return None

    return check
