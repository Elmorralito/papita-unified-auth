"""CLI entrypoint: ``api`` | ``relay`` | ``migrate`` | ``bootstrap-operator`` | ``revoke-operator``."""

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
    from pathlib import Path  # noqa: PLC0415

    from alembic import command  # noqa: PLC0415
    from alembic.config import Config  # noqa: PLC0415

    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parent / "migrations"))
    command.upgrade(cfg, "head")
    return 0


def _bootstrap_operator(args: argparse.Namespace) -> int:
    """Create or promote the first platform operator from the command line."""
    from papita.data import TenantSessionFactory, build_engine  # noqa: PLC0415
    from sqlalchemy.exc import IntegrityError  # noqa: PLC0415
    from sqlalchemy.orm import sessionmaker  # noqa: PLC0415

    from papita_unified_auth.infrastructure.bootstrap import bootstrap_operator  # noqa: PLC0415
    from papita_unified_auth.infrastructure.database import TENANCY  # noqa: PLC0415
    from papita_unified_auth.settings import get_settings  # noqa: PLC0415

    settings = get_settings()
    if not (settings.cognito_region and settings.cognito_user_pool_id):
        print("PUA_COGNITO_REGION and PUA_COGNITO_USER_POOL_ID must be set", file=sys.stderr)
        return 2
    issuer = f"https://cognito-idp.{settings.cognito_region}.amazonaws.com/{settings.cognito_user_pool_id}"
    engine = build_engine(settings.database_url, application_name=f"{settings.service_name}-bootstrap")
    sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
    try:
        principal_id = bootstrap_operator(
            sessions,
            email=args.email,
            display_name=args.display_name or args.email,
            issuer=issuer,
            subject=args.subject,
        )
    except ValueError as exc:
        print(f"bootstrap-operator refused: {exc}", file=sys.stderr)
        return 2
    except IntegrityError:
        # The driver message carries the SQL and the email; report only the outcome.
        print(
            "bootstrap-operator refused: the operator changed concurrently; re-run to confirm",
            file=sys.stderr,
        )
        return 2
    finally:
        engine.dispose()
    print(f"platform operator ready: {principal_id}")
    return 0


def _revoke_operator(args: argparse.Namespace) -> int:
    """Break-glass demotion of a platform operator and immediate Redis session eviction."""
    import redis  # noqa: PLC0415
    from papita.core.errors import ServiceUnavailableError  # noqa: PLC0415
    from papita.data import TenantSessionFactory, build_engine  # noqa: PLC0415
    from sqlalchemy.orm import sessionmaker  # noqa: PLC0415

    from papita_unified_auth.infrastructure.bootstrap import revoke_operator  # noqa: PLC0415
    from papita_unified_auth.infrastructure.database import TENANCY  # noqa: PLC0415
    from papita_unified_auth.infrastructure.wiring import build_broker_sessions  # noqa: PLC0415
    from papita_unified_auth.settings import get_settings  # noqa: PLC0415

    settings = get_settings()
    engine = build_engine(settings.database_url, application_name=f"{settings.service_name}-revoke-operator")
    sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
    client = redis.Redis.from_url(
        settings.redis_url.get_secret_value(), socket_timeout=2, socket_connect_timeout=2
    )
    try:
        principal_id, changed = revoke_operator(sessions, email=args.email)
        revoked = build_broker_sessions(settings, client).revoke_all(principal_id)
    except ValueError as exc:
        print(f"revoke-operator refused: {exc}", file=sys.stderr)
        return 2
    except ServiceUnavailableError:
        print(
            "revoke-operator: database flag cleared, but Redis sessions could not be evicted; re-run",
            file=sys.stderr,
        )
        return 2
    finally:
        client.close()
        engine.dispose()
    print(f"platform operator revoked: {principal_id} (changed={changed}, sessions_revoked={revoked})")
    return 0


def _break_glass_ticket(args: argparse.Namespace) -> int:
    """Mint a single-use LAN break-glass recovery ticket for an active platform operator."""
    import redis  # noqa: PLC0415
    from papita.core.errors import ServiceUnavailableError  # noqa: PLC0415
    from papita.data import TenantSessionFactory, build_engine  # noqa: PLC0415
    from papita.redis import KeyBuilder  # noqa: PLC0415
    from sqlalchemy.orm import sessionmaker  # noqa: PLC0415

    from papita_unified_auth.infrastructure.bootstrap import prepare_break_glass_operator  # noqa: PLC0415
    from papita_unified_auth.infrastructure.database import TENANCY  # noqa: PLC0415
    from papita_unified_auth.infrastructure.redis_sso import RedisBreakGlassTicketStore  # noqa: PLC0415
    from papita_unified_auth.infrastructure.wiring import APP_NAME  # noqa: PLC0415
    from papita_unified_auth.settings import get_settings  # noqa: PLC0415

    settings = get_settings()
    engine = build_engine(settings.database_url, application_name=f"{settings.service_name}-break-glass")
    sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
    client = redis.Redis.from_url(
        settings.redis_url.get_secret_value(), socket_timeout=2, socket_connect_timeout=2
    )
    keys = KeyBuilder(APP_NAME, settings.environment.value)
    try:
        principal_id = prepare_break_glass_operator(sessions, email=args.email, ttl_seconds=args.ttl_seconds)
        ticket = RedisBreakGlassTicketStore(client, keys).issue(
            principal_id=principal_id, ttl_seconds=args.ttl_seconds
        )
    except ValueError as exc:
        print(f"break-glass-ticket refused: {exc}", file=sys.stderr)
        return 2
    except ServiceUnavailableError:
        print("break-glass-ticket refused: Redis session store is unavailable", file=sys.stderr)
        return 2
    finally:
        client.close()
        engine.dispose()
    print(f"break-glass ticket ready for {principal_id} (lan-only, expires in {args.ttl_seconds}s):")
    print(ticket)
    return 0


COMMANDS = {
    "api": _api,
    "relay": _relay,
    "migrate": _migrate,
}
BOOTSTRAP_OPERATOR = "bootstrap-operator"
REVOKE_OPERATOR = "revoke-operator"
BREAK_GLASS_TICKET = "break-glass-ticket"


def main(argv: Sequence[str] | None = None) -> int:
    """Run one command and return its exit status."""
    parser = argparse.ArgumentParser(prog="papita-unified-auth")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "command",
        choices=sorted([*COMMANDS, BOOTSTRAP_OPERATOR, REVOKE_OPERATOR, BREAK_GLASS_TICKET]),
    )
    parser.add_argument("--email", help="operator email for bootstrap/revoke/break-glass commands")
    parser.add_argument("--subject", help="bootstrap-operator: the operator's Cognito sub")
    parser.add_argument("--display-name", help="bootstrap-operator: name shown in the console")
    parser.add_argument(
        "--ttl-seconds",
        type=int,
        default=300,
        help="break-glass-ticket: lifetime in seconds (60..900, default 300)",
    )
    args = parser.parse_args(argv)
    if args.command in COMMANDS:
        return COMMANDS[args.command]()
    if args.command == BOOTSTRAP_OPERATOR:
        if not (args.email and args.subject):
            parser.error("bootstrap-operator needs --email and --subject")
        return _bootstrap_operator(args)
    if args.command == REVOKE_OPERATOR:
        if not args.email:
            parser.error("revoke-operator needs --email")
        return _revoke_operator(args)
    if not args.email:
        parser.error("break-glass-ticket needs --email")
    return _break_glass_ticket(args)


if __name__ == "__main__":
    sys.exit(main())
