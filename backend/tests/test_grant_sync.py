"""Signed delivery of grant batches and the outbox relay that drives it."""

from __future__ import annotations

import json
import re
import secrets
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from papita.data import Base
from papita.data.outbox import DEAD, PENDING, SENT, OutboxEvent
from sqlalchemy import create_engine, insert, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from papita_unified_auth.domain.apps import (
    WebhookAllowlist,
    normalize_webhook,
    parse_webhook_allowlist,
)
from papita_unified_auth.domain.errors import InvalidAppError
from papita_unified_auth.infrastructure.grant_sync import (
    IDEMPOTENCY_HEADER,
    SIGNATURE_HEADER,
    TIMESTAMP_HEADER,
    GrantSyncDeliveryError,
    HttpGrantSyncPublisher,
    build_grant_sync_relay,
    canonical_body,
    derive_app_key,
    sign_payload,
    verify_signature,
)
from papita_unified_auth.infrastructure.models import OUTBOX_TABLE
from papita_unified_auth.infrastructure.sql_registry import GRANT_SYNC_TOPIC
from papita_unified_auth.settings import AppSettings
from registry_fakes import NOW, MutableClock

MASTER = b"m" * 32
APP_ID = uuid4()
URL = "https://piggies.example.com/internal/v1/auth-contract/grants-sync"


class Directory:
    def __init__(self, url: str | None = URL) -> None:
        self.url = url

    def webhook_url(self, app_id: UUID) -> str | None:
        return self.url


def _batch(revision: int = 3) -> dict[str, Any]:
    return {"app_slug": "piggies", "tenant_id": str(uuid4()), "sync_revision": revision, "custom_roles": []}


def _event(batch: dict[str, Any] | None = None, topic: str = GRANT_SYNC_TOPIC) -> OutboxEvent:
    return OutboxEvent(
        id=uuid4(),
        tenant_id=None,
        topic=topic,
        payload={"app_id": str(APP_ID), "batch": batch or _batch()},
        correlation_id=None,
        attempts=0,
    )


def _publisher(
    handler: Any,
    directory: Directory | None = None,
    *,
    allowlist: WebhookAllowlist | None = None,
) -> HttpGrantSyncPublisher:
    return HttpGrantSyncPublisher(
        directory=directory or Directory(),
        master_secret=MASTER,
        clock=MutableClock(NOW),
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        allowlist=allowlist,
    )


@pytest.fixture(autouse=True)
def _public_dns(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve test hostnames to a public IP so unit tests never perform real DNS."""
    monkeypatch.setattr(
        "papita_unified_auth.infrastructure.grant_sync.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("93.184.216.34", 0))],
    )


def test_keys_are_per_application_and_signatures_bind_timestamp_and_body() -> None:
    key = derive_app_key(MASTER, "piggies")
    assert key != derive_app_key(MASTER, "save-ma-money")
    assert key != derive_app_key(b"x" * 32, "piggies")

    signature = sign_payload(key, timestamp="1000", body=b"{}")
    assert verify_signature(key, timestamp="1000", body=b"{}", signature=signature)
    assert not verify_signature(key, timestamp="1001", body=b"{}", signature=signature)
    assert not verify_signature(key, timestamp="1000", body=b'{"a":1}', signature=signature)
    assert not verify_signature(
        derive_app_key(MASTER, "other"), timestamp="1000", body=b"{}", signature=signature
    )


def test_the_canonical_body_does_not_depend_on_key_order() -> None:
    assert canonical_body({"b": 1, "a": 2}) == canonical_body({"a": 2, "b": 1})


def test_a_delivery_is_signed_and_carries_the_event_id_for_idempotency() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(202)

    event = _event()
    _publisher(handler)(event)

    [request] = seen
    assert str(request.url) == URL
    assert request.headers[IDEMPOTENCY_HEADER] == str(event.id)
    assert json.loads(request.content) == event.payload["batch"]
    assert verify_signature(
        derive_app_key(MASTER, "piggies"),
        timestamp=request.headers[TIMESTAMP_HEADER],
        body=request.content,
        signature=request.headers[SIGNATURE_HEADER],
    )


def test_a_conflict_means_the_receiver_already_has_that_state() -> None:
    _publisher(lambda request: httpx.Response(409))(_event())


@pytest.mark.parametrize("status", [400, 401, 500, 503])
def test_other_statuses_are_failures_without_leaking_the_body(status: int) -> None:
    publisher = _publisher(lambda request: httpx.Response(status, text="secret-detail"))
    with pytest.raises(GrantSyncDeliveryError) as caught:
        publisher(_event())
    assert str(status) in str(caught.value)
    assert "secret-detail" not in str(caught.value)


def test_transport_errors_do_not_leak_the_url() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("could not reach https://piggies.example.com")

    with pytest.raises(GrantSyncDeliveryError) as caught:
        _publisher(handler)(_event())
    assert "piggies.example.com" not in str(caught.value)


def test_only_https_webhooks_are_called_and_a_missing_webhook_fails() -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not be reached
        raise AssertionError("no request expected")

    with pytest.raises(GrantSyncDeliveryError, match="https"):
        _publisher(handler, Directory("http://piggies.example.com/hook"))(_event())
    with pytest.raises(GrantSyncDeliveryError, match="no sync webhook"):
        _publisher(handler, Directory(None))(_event())


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://127.0.0.1/hook",
        "https://10.0.0.5/hook",  # papita: allow-secret
        "https://169.254.169.254/latest",
        "https://[::ffff:169.254.169.254]/hook",
        "https://localhost/hook",
        "https://localhost./hook",
        "https://metadata.google.internal/hook",
        "https://metadata.google.internal./hook",
        "https://internal.service.local/hook",
        "https://internal.service.local./hook",
    ],
)
def test_ssrf_targets_are_refused_in_domain_and_publisher(bad_url: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not be reached
        raise AssertionError("no request expected")

    with pytest.raises(InvalidAppError):
        normalize_webhook(bad_url)
    with pytest.raises(GrantSyncDeliveryError, match="not permitted"):
        _publisher(handler, Directory(bad_url))(_event())


def test_dns_rebinding_and_unresolved_hosts_are_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not be reached
        raise AssertionError("no request expected")

    monkeypatch.setattr(
        "papita_unified_auth.infrastructure.grant_sync.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("169.254.169.254", 0))],
    )
    with pytest.raises(GrantSyncDeliveryError, match="not permitted"):
        _publisher(handler)(_event())

    def _fail_dns(host: str, port: Any, type: int = 0) -> Any:
        raise OSError("NXDOMAIN")

    monkeypatch.setattr("papita_unified_auth.infrastructure.grant_sync.socket.getaddrinfo", _fail_dns)
    with pytest.raises(GrantSyncDeliveryError, match="could not be resolved"):
        _publisher(handler)(_event())


def test_allowlisted_suffix_and_cidr_deliver_to_private_targets(monkeypatch: pytest.MonkeyPatch) -> None:
    allowlist = parse_webhook_allowlist(
        cidrs=["10.42.0.0/16", "100.64.0.0/10", "192.0.2.0/24"],  # papita: allow-secret
        suffixes=[".svc.cluster.local"],
    )
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(202)

    monkeypatch.setattr(
        "papita_unified_auth.infrastructure.grant_sync.socket.getaddrinfo",
        lambda host, port, type=0: [(2, 1, 6, "", ("10.42.1.25", 0))],  # papita: allow-secret
    )
    cluster_url = "https://piggies-api.piggies.svc.cluster.local/internal/v1/auth-contract/grants-sync"
    assert normalize_webhook(cluster_url, allowlist=allowlist) == cluster_url
    _publisher(handler, Directory(cluster_url), allowlist=allowlist)(_event())

    lan_url = "https://192.0.2.50/internal/v1/auth-contract/grants-sync"
    assert normalize_webhook(lan_url, allowlist=allowlist) == lan_url
    _publisher(handler, Directory(lan_url), allowlist=allowlist)(_event())

    tailnet_url = "https://100.64.0.10/internal/v1/auth-contract/grants-sync"  # papita: allow-secret
    assert normalize_webhook(tailnet_url, allowlist=allowlist) == tailnet_url
    _publisher(handler, Directory(tailnet_url), allowlist=allowlist)(_event())

    assert seen == [cluster_url, lan_url, tailnet_url]


@pytest.mark.parametrize(
    "blocked_url",
    [
        "https://169.254.169.254/latest",
        "https://[::ffff:169.254.169.254]/hook",
        "https://[fe80::1]/hook",
        "https://127.0.0.1/hook",
        "https://[::1]/hook",
        "https://localhost/hook",
        "https://metadata.google.internal/hook",
        "https://172.16.5.4/hook",  # papita: allow-secret
        "https://other-app.internal/hook",
    ],
)
def test_metadata_loopback_and_unallowlisted_private_stay_blocked_with_allowlist(
    blocked_url: str,
) -> None:
    allowlist = parse_webhook_allowlist(
        cidrs=["10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16"],  # papita: allow-secret
        suffixes=[".svc.cluster.local"],
    )

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not be reached
        raise AssertionError("no request expected")

    with pytest.raises(InvalidAppError):
        normalize_webhook(blocked_url, allowlist=allowlist)
    with pytest.raises(GrantSyncDeliveryError, match="not permitted"):
        _publisher(handler, Directory(blocked_url), allowlist=allowlist)(_event())


def test_allowlisted_suffix_dns_rebinding_to_metadata_or_loopback_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    allowlist = parse_webhook_allowlist(suffixes=[".svc.cluster.local"])
    cluster_url = "https://piggies-api.piggies.svc.cluster.local/internal/v1/auth-contract/grants-sync"

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must not be reached
        raise AssertionError("no request expected")

    for bad_ip in ("169.254.169.254", "127.0.0.1", "::1", "not-an-ip"):
        monkeypatch.setattr(
            "papita_unified_auth.infrastructure.grant_sync.socket.getaddrinfo",
            lambda host, port, type=0, _ip=bad_ip: [(2, 1, 6, "", (_ip, 0))],
        )
        with pytest.raises(GrantSyncDeliveryError, match="not permitted"):
            _publisher(handler, Directory(cluster_url), allowlist=allowlist)(_event())


def test_parse_webhook_allowlist_rejects_wildcard_and_zero_prefix() -> None:
    with pytest.raises(InvalidAppError, match=re.escape("0.0.0.0/0")):
        parse_webhook_allowlist(cidrs=["0.0.0.0/0"])
    with pytest.raises(InvalidAppError, match="invalid CIDR"):
        parse_webhook_allowlist(cidrs=["not-a-cidr"])
    with pytest.raises(InvalidAppError, match="invalid hostname suffix"):
        parse_webhook_allowlist(suffixes=["*.svc.cluster.local"])
    with pytest.raises(InvalidAppError, match="blocked hosts"):
        parse_webhook_allowlist(suffixes=["localhost"])


def test_settings_parses_csv_webhook_allowlists() -> None:
    loaded = AppSettings(
        environment="ci",
        session_secret=secrets.token_urlsafe(48),
        database_url="postgresql+psycopg://app@localhost:5432/app",
        redis_url="redis://localhost:6379/0",
        webhook_allowed_cidrs="10.42.0.0/16, 100.64.0.0/10",  # papita: allow-secret
        webhook_allowed_suffixes=".svc.cluster.local, .internal.example",
    )
    assert loaded.webhook_allowed_cidrs == ("10.42.0.0/16", "100.64.0.0/10")  # papita: allow-secret
    assert loaded.webhook_allowed_suffixes == (".svc.cluster.local", ".internal.example")

    loaded_json = AppSettings(
        environment="ci",
        session_secret=secrets.token_urlsafe(48),
        database_url="postgresql+psycopg://app@localhost:5432/app",
        redis_url="redis://localhost:6379/0",
        webhook_allowed_cidrs='["10.42.0.0/16"]',  # papita: allow-secret
        webhook_allowed_suffixes='[".svc.cluster.local"]',
    )
    assert loaded_json.webhook_allowed_cidrs == ("10.42.0.0/16",)  # papita: allow-secret
    assert loaded_json.webhook_allowed_suffixes == (".svc.cluster.local",)

    with pytest.raises(InvalidAppError, match=re.escape("0.0.0.0/0")):
        AppSettings(
            environment="ci",
            session_secret=secrets.token_urlsafe(48),
            database_url="postgresql+psycopg://app@localhost:5432/app",
            redis_url="redis://localhost:6379/0",
            webhook_allowed_cidrs="0.0.0.0/0",
        )


def test_an_unknown_topic_is_refused() -> None:
    with pytest.raises(GrantSyncDeliveryError, match="topic"):
        _publisher(lambda request: httpx.Response(200))(_event(topic="something.else"))


# --- relay over the real outbox table (SQLite stand-in) -----------------------------------------


@pytest.fixture
def factory() -> Any:
    engine = create_engine("sqlite://", poolclass=StaticPool, connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    yield sessionmaker(engine, expire_on_commit=False)
    engine.dispose()


def _queue(factory: Any, batch: dict[str, Any]) -> None:
    """Insert an already-due event (explicit times keep the relay deterministic without a DB clock)."""
    with factory() as session, session.begin():
        session.execute(
            insert(OUTBOX_TABLE).values(
                id=uuid4(),
                topic=GRANT_SYNC_TOPIC,
                payload={"app_id": str(APP_ID), "batch": batch},
                status=PENDING,
                attempts=0,
                available_at=NOW - timedelta(hours=1),
                created_at=NOW - timedelta(hours=1),
            )
        )


def _statuses(factory: Any) -> list[tuple[str, int]]:
    with factory() as session:
        rows = session.execute(select(OUTBOX_TABLE.c.status, OUTBOX_TABLE.c.attempts)).all()
    return [(status, attempts) for status, attempts in rows]


def test_the_relay_marks_accepted_events_sent(factory: Any) -> None:
    _queue(factory, _batch(1))
    relay = build_grant_sync_relay(
        session_factory=factory, publisher=_publisher(lambda r: httpx.Response(200))
    )

    assert relay.relay_once(now=NOW) == 1

    assert _statuses(factory) == [(SENT, 1)]


def test_a_failed_delivery_is_retried_later_and_finally_parked(factory: Any) -> None:
    _queue(factory, _batch(1))
    relay = build_grant_sync_relay(
        session_factory=factory,
        publisher=_publisher(lambda r: httpx.Response(503)),
        max_attempts=2,
    )

    relay.relay_once(now=NOW)
    assert _statuses(factory) == [(PENDING, 1)]
    assert relay.relay_once(now=NOW) == 0  # backoff has not elapsed

    relay.relay_once(now=NOW + timedelta(hours=1))
    assert _statuses(factory) == [(DEAD, 2)]
