"""The relay loop drains, idles and survives failures; the worker refuses to start unsigned."""

from __future__ import annotations

import logging
import secrets
import threading

import pytest

from papita_unified_auth.infrastructure.relay_worker import run_loop, run_relay
from papita_unified_auth.settings import AppSettings


class ScriptedRelay:
    """Returns scripted results; stops the loop when the script is used up."""

    def __init__(self, script: list[int | Exception], stop: threading.Event) -> None:
        self.script = script
        self.stop = stop
        self.calls = 0

    def relay_once(self) -> int:
        self.calls += 1
        result = self.script.pop(0)
        if not self.script:
            self.stop.set()
        if isinstance(result, Exception):
            raise result
        return result


def test_the_loop_keeps_draining_and_survives_an_unexpected_failure(caplog: pytest.LogCaptureFixture) -> None:
    stop = threading.Event()
    relay = ScriptedRelay([5, RuntimeError("database away"), 0, 3], stop)

    with caplog.at_level(logging.ERROR):
        run_loop(relay, stop, idle_seconds=0, failure_seconds=0)

    assert relay.calls == 4
    assert "grant sync relay iteration failed" in caplog.text


def test_a_stopped_loop_does_nothing() -> None:
    stop = threading.Event()
    stop.set()
    relay = ScriptedRelay([1], stop)

    run_loop(relay, stop)

    assert relay.calls == 0


def test_the_worker_refuses_to_start_without_a_signing_secret(settings: AppSettings) -> None:
    assert settings.grant_sync_signing_secret is None
    assert run_relay(settings, threading.Event()) == 2


def test_a_weak_signing_secret_is_rejected() -> None:
    with pytest.raises(ValueError, match="grant_sync_signing_secret"):
        AppSettings(
            environment="ci",
            session_secret=secrets.token_urlsafe(48),
            database_url="postgresql+psycopg://app@localhost:5432/app",
            redis_url="redis://localhost:6379/0",
            grant_sync_signing_secret="-".join(["change", "me"]),
        )
