"""Delivery of ``GrantSyncBatch`` events from the outbox to onboarded applications.

The hub holds only a hash of each application's credential, so it cannot present one when calling
the application. Instead each delivery is signed with HMAC-SHA256 under a per-application key
derived from one hub secret; the application receives its own derived key once, out of band, and
verifies the signature, the timestamp window and the event id before applying a batch.

Delivery is at-least-once and unordered across retries. That is safe because each batch carries a
monotonic ``sync_revision`` and receivers apply the next revision, discard stale ones and pull the
grants snapshot when they detect a gap (:func:`papita_unified_auth.domain.registry.decide_sync_delivery`).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import socket
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from papita.data import TenantSessionFactory
from papita.data.outbox import OutboxEvent, OutboxRelay
from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from papita_unified_auth.application.ports import Clock
from papita_unified_auth.domain.apps import (
    WebhookAllowlist,
    is_allowed_webhook_ip,
    is_blocked_webhook_host,
)
from papita_unified_auth.infrastructure.models import OUTBOX_TABLE, AppRegistrationModel
from papita_unified_auth.infrastructure.sql_registry import GRANT_SYNC_TOPIC

SIGNATURE_HEADER = "X-Papita-Signature"
TIMESTAMP_HEADER = "X-Papita-Timestamp"
IDEMPOTENCY_HEADER = "Idempotency-Key"
SIGNATURE_VERSION = "v1"
_KEY_CONTEXT = b"papita-unified-auth/grant-sync/v1/"
_DELIVERY_TIMEOUT_SECONDS = 5.0
# 2xx means applied or queued. 409 means the receiver already holds this state or a newer one.
_ACCEPTED_CONFLICT = 409


class GrantSyncDeliveryError(Exception):
    """A delivery was not accepted; the relay records it and retries with backoff."""


class WebhookDirectoryPort(Protocol):
    """Where an application wants grant batches delivered."""

    def webhook_url(self, app_id: UUID) -> str | None:
        """The registered ``sync_webhook_url`` of the application, if any."""
        ...


def derive_app_key(master_secret: bytes, app_slug: str) -> bytes:
    """Per-application signing key; the hub hands this to the application operator, never the master."""
    return hmac.new(master_secret, _KEY_CONTEXT + app_slug.encode("utf-8"), hashlib.sha256).digest()


def sign_payload(key: bytes, *, timestamp: str, body: bytes) -> str:
    """``v1=<hex>`` HMAC over ``<timestamp>.<body>`` so a captured body cannot be replayed later."""
    mac = hmac.new(key, timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    return f"{SIGNATURE_VERSION}={mac}"


def verify_signature(key: bytes, *, timestamp: str, body: bytes, signature: str) -> bool:
    """Constant-time check of a delivery signature (the reference for application-side verifiers)."""
    return hmac.compare_digest(sign_payload(key, timestamp=timestamp, body=body), signature)


def canonical_body(batch: dict[str, Any]) -> bytes:
    """Stable JSON encoding so the signature does not depend on key order."""
    return json.dumps(batch, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _assert_safe_webhook_url(url: str, *, allowlist: WebhookAllowlist | None = None) -> None:
    """Block SSRF targets at delivery time by resolving DNS and enforcing allowlist policy."""
    parts = urlsplit(url)
    if parts.scheme != "https":
        raise GrantSyncDeliveryError("the sync webhook must use https")
    host = (parts.hostname or "").strip().lower().rstrip(".")
    if is_blocked_webhook_host(host, allowlist=allowlist):
        raise GrantSyncDeliveryError("the sync webhook target is not permitted")
    try:
        literal = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        if not is_allowed_webhook_ip(literal, host=host, allowlist=allowlist):
            raise GrantSyncDeliveryError("the sync webhook target is not permitted")
        return
    try:
        infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise GrantSyncDeliveryError("the sync webhook host could not be resolved") from exc
    if not infos:
        raise GrantSyncDeliveryError("the sync webhook host could not be resolved")
    for info in infos:
        raw_addr = info[4][0]
        try:
            resolved = ipaddress.ip_address(raw_addr)
        except ValueError as exc:
            raise GrantSyncDeliveryError("the sync webhook target is not permitted") from exc
        if not is_allowed_webhook_ip(resolved, host=host, allowlist=allowlist):
            raise GrantSyncDeliveryError("the sync webhook target is not permitted")


class HttpGrantSyncPublisher:
    """Outbox publisher that POSTs a signed batch to the application's registered webhook."""

    def __init__(
        self,
        *,
        directory: WebhookDirectoryPort,
        master_secret: bytes,
        clock: Clock,
        client: httpx.Client | None = None,
        allowlist: WebhookAllowlist | None = None,
    ) -> None:
        self._directory = directory
        self._master = master_secret
        self._clock = clock
        self._allowlist = allowlist
        # No redirects: a registered webhook must answer itself, never bounce the signed body elsewhere.
        self._client = client or httpx.Client(timeout=_DELIVERY_TIMEOUT_SECONDS, follow_redirects=False)

    def __call__(self, event: OutboxEvent) -> None:
        """Deliver one event; raises :class:`GrantSyncDeliveryError` unless the receiver accepts it."""
        if event.topic != GRANT_SYNC_TOPIC:
            raise GrantSyncDeliveryError(f"unsupported outbox topic {event.topic!r}")
        batch = dict(event.payload["batch"])
        url = self._directory.webhook_url(UUID(str(event.payload["app_id"])))
        if url is None:
            raise GrantSyncDeliveryError("the application has no sync webhook registered")
        _assert_safe_webhook_url(url, allowlist=self._allowlist)
        body = canonical_body(batch)
        timestamp = str(int(self._clock.now().timestamp()))
        key = derive_app_key(self._master, str(batch["app_slug"]))
        try:
            response = self._client.post(
                url,
                content=body,
                headers={
                    "Content-Type": "application/json",
                    TIMESTAMP_HEADER: timestamp,
                    SIGNATURE_HEADER: sign_payload(key, timestamp=timestamp, body=body),
                    IDEMPOTENCY_HEADER: str(event.id),
                },
            )
        except httpx.HTTPError as exc:
            # The exception text can carry the URL; only the type is recorded.
            raise GrantSyncDeliveryError(f"delivery failed: {type(exc).__name__}") from exc
        if response.is_success or response.status_code == _ACCEPTED_CONFLICT:
            return
        raise GrantSyncDeliveryError(f"the application answered {response.status_code}")


class SqlWebhookDirectory:
    """Looks up application webhooks in the global registration table."""

    def __init__(self, sessions: TenantSessionFactory) -> None:
        self._sessions = sessions

    def webhook_url(self, app_id: UUID) -> str | None:
        """The application's registered webhook, if any."""
        with self._sessions.unscoped_session(reason="grant sync webhook lookup") as session:
            return session.scalars(
                select(AppRegistrationModel.sync_webhook_url).where(AppRegistrationModel.id == app_id)
            ).one_or_none()


def build_grant_sync_relay(
    *,
    session_factory: Callable[[], Session] | sessionmaker[Session],
    publisher: Callable[[OutboxEvent], None],
    batch_size: int = 50,
    max_attempts: int = 10,
) -> OutboxRelay:
    """The framework relay bound to this service's outbox table."""
    return OutboxRelay(
        session_factory, OUTBOX_TABLE, publisher, batch_size=batch_size, max_attempts=max_attempts
    )
