"""Container entrypoint: ``papita-unified-auth api`` | ``migrate`` | ``--version``."""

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
