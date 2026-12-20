"""Container entrypoint: ``papita-unified-auth api`` | ``relay`` | ``migrate`` | ``--version``."""

from __future__ import annotations

import argparse
import sys
from collections.abc import Sequence

from papita_unified_auth import __version__


def _api() -> int:
    """Serve the API with uvicorn until the process is stopped."""
    import uvicorn  # noqa: PLC0415 - only the API command needs the server

    from papita_unified_auth.settings import get_settings  # noqa: PLC0415

    settings = get_settings()
    uvicorn.run(
        "papita_unified_auth.presentation.app:build_app",
        factory=True,
        host=settings.host,
        port=settings.port,
        proxy_headers=False,  # the platform middleware resolves client IPs from trusted proxies only
        server_header=False,
        access_log=False,  # requests are logged by the platform middleware with redaction
        log_config=None,
    )
    return 0


def _relay() -> int:
    """Deliver queued grant batches to applications until SIGTERM or SIGINT."""
    import signal  # noqa: PLC0415
    import threading  # noqa: PLC0415

    from papita.core.logging import configure_logging  # noqa: PLC0415

    from papita_unified_auth.infrastructure.relay_worker import run_relay  # noqa: PLC0415
    from papita_unified_auth.settings import get_settings  # noqa: PLC0415

    settings = get_settings()
    configure_logging(
        service=f"{settings.service_name}-relay",
        environment=settings.environment.value,
        level=settings.log_level,
        json_output=settings.log_json,
    )
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda _signum, _frame: stop.set())
    return run_relay(settings, stop)


def _migrate() -> int:
    """Apply every pending Alembic migration (the pre-deploy Job runs this)."""
    from alembic import command  # noqa: PLC0415
    from alembic.config import Config  # noqa: PLC0415

    config = Config()
    config.set_main_option("script_location", "papita_unified_auth:migrations")
    command.upgrade(config, "head")
    return 0


COMMANDS = {
    "api": _api,
    "relay": _relay,
    "migrate": _migrate,
}


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its exit status."""
    parser = argparse.ArgumentParser(prog="papita-unified-auth")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("command", choices=sorted(COMMANDS))
    args = parser.parse_args(argv)
    return COMMANDS[args.command]()


if __name__ == "__main__":
    sys.exit(main())
