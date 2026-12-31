"""Long-running worker that delivers queued grant batches to the applications.

The API only writes batches to the outbox, in the same transaction as the grant change. This
worker is a separate process (``papita-unified-auth relay``) so a slow or failing application
webhook can never slow an operator's request.
"""

from __future__ import annotations

import logging
import threading
from typing import Protocol

from papita.data import TenantSessionFactory, build_engine
from sqlalchemy.orm import sessionmaker

from papita_unified_auth.domain.apps import parse_webhook_allowlist
from papita_unified_auth.infrastructure.clock import SystemClock
from papita_unified_auth.infrastructure.database import TENANCY
from papita_unified_auth.infrastructure.grant_sync import (
    HttpGrantSyncPublisher,
    SqlWebhookDirectory,
    build_grant_sync_relay,
)
from papita_unified_auth.settings import AppSettings

logger = logging.getLogger(__name__)

IDLE_SLEEP_SECONDS = 1.0
FAILURE_SLEEP_SECONDS = 5.0


class RelayPort(Protocol):
    """What the loop needs from the framework relay."""

    def relay_once(self) -> int:
        """Publish one batch and return how many events were processed."""
        ...


def run_loop(
    relay: RelayPort,
    stop: threading.Event,
    *,
    idle_seconds: float = IDLE_SLEEP_SECONDS,
    failure_seconds: float = FAILURE_SLEEP_SECONDS,
) -> None:
    """Drain the outbox until ``stop`` is set.

    A busy outbox is drained without sleeping; an empty one polls every ``idle_seconds``; an
    unexpected error (for example the database being unreachable) is logged and retried after
    ``failure_seconds``. Per-event delivery failures never reach this level: the relay records
    them against the event and retries with backoff.
    """
    while not stop.is_set():
        try:
            processed = relay.relay_once()
        except Exception:
            logger.exception("grant sync relay iteration failed")
            stop.wait(failure_seconds)
            continue
        if processed == 0:
            stop.wait(idle_seconds)


def run_relay(settings: AppSettings, stop: threading.Event) -> int:
    """Build the relay from settings and run it until ``stop``; returns a process exit status."""
    secret = settings.grant_sync_signing_secret
    if secret is None:
        logger.error("PUA_GRANT_SYNC_SIGNING_SECRET is not set; the relay cannot sign deliveries")
        return 2
    engine = build_engine(settings.database_url, application_name=f"{settings.service_name}-relay")
    session_factory = sessionmaker(engine, expire_on_commit=False)
    directory = SqlWebhookDirectory(TenantSessionFactory(session_factory, TENANCY))
    allowlist = parse_webhook_allowlist(
        cidrs=settings.webhook_allowed_cidrs,
        suffixes=settings.webhook_allowed_suffixes,
    )
    publisher = HttpGrantSyncPublisher(
        directory=directory,
        master_secret=secret.get_secret_value().encode("utf-8"),
        clock=SystemClock(),
        allowlist=allowlist,
    )
    relay = build_grant_sync_relay(session_factory=session_factory, publisher=publisher)
    try:
        run_loop(relay, stop)
    finally:
        engine.dispose()
    return 0
