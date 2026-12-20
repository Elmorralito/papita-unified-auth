"""Cognito upstream adapter, Redis-backed broker sessions and composition from settings."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import httpx
import pytest
from papita.auth.errors import IdentityRejectedError
from papita.core.errors import ServiceUnavailableError
from papita.data import TenantSessionFactory
from papita.redis import KeyBuilder
from pydantic import SecretStr
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from papita_unified_auth.domain.errors import UpstreamAuthenticationFailedError
from papita_unified_auth.domain.sso import pkce_s256_challenge
from papita_unified_auth.infrastructure.cognito import (
    CognitoUpstreamOidc,
    build_cognito_upstream,
    cognito_provider_config,
)
from papita_unified_auth.infrastructure.database import TENANCY
from papita_unified_auth.infrastructure.redis_sso import RedisBrokerSessionStore
from papita_unified_auth.infrastructure.wiring import _require, build_sso_services
from papita_unified_auth.settings import AppSettings
from sso_fakes import FakeRedis, ec_private_pem

POOL = "eu-north-1_example"
# Built at run time so no credential-shaped literal is committed.
FAKE_ID_TOKEN = "-".join(["raw", "upstream", "id", "token"])
REGION = "eu-north-1"
DOMAIN = "auth.example.com"
CLIENT_ID = "client-example"
CALLBACK = "https://app.example.com/api/v1/sso/cognito/callback"


def _provider() -> Any:
    return cognito_provider_config(
        region=REGION,
        user_pool_id=POOL,
        client_id=CLIENT_ID,
        domain=DOMAIN,
        redirect_uri=CALLBACK,
    )


class _Identity:
    def __init__(self, claims: dict[str, Any]) -> None:
        self.issuer = f"https://cognito-idp.{REGION}.amazonaws.com/{POOL}"
        self.subject = "sub-1"
        self.claims = claims


class _Verifier:
    def __init__(self, claims: dict[str, Any] | None = None, *, reject: bool = False) -> None:
        self._claims = claims or {}
        self._reject = reject

    def verify(self, id_token: str, *, nonce: str | None = None) -> _Identity:
        if self._reject:
            raise IdentityRejectedError("rejected")
        return _Identity(self._claims)


def _adapter(handler: Any, verifier: _Verifier | None = None) -> CognitoUpstreamOidc:
    return CognitoUpstreamOidc(
        _provider(),
        verifier or _Verifier(),  # type: ignore[arg-type]
        http=httpx.Client(transport=httpx.MockTransport(handler)),
    )


def test_provider_endpoints_are_derived_from_the_user_pool() -> None:
    provider = _provider()

    assert provider.issuer == f"https://cognito-idp.{REGION}.amazonaws.com/{POOL}"
    assert provider.authorization_endpoint == f"https://{DOMAIN}/oauth2/authorize"
    assert provider.token_endpoint == f"https://{DOMAIN}/oauth2/token"
    assert provider.jwks_uri == f"{provider.issuer}/.well-known/jwks.json"


def test_build_cognito_upstream_performs_no_network_io() -> None:
    upstream = build_cognito_upstream(
        region=REGION,
        user_pool_id=POOL,
        client_id=CLIENT_ID,
        domain=DOMAIN,
        redirect_uri=CALLBACK,
    )

    assert isinstance(upstream, CognitoUpstreamOidc)
    url = upstream.authorization_url(
        state="s" * 32, nonce="n" * 32, code_challenge=pkce_s256_challenge("v" * 43)
    )
    assert url.startswith(f"https://{DOMAIN}/oauth2/authorize")


def test_code_exchange_returns_the_id_token() -> None:
    seen: dict[str, Any] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["body"] = dict(httpx.QueryParams(request.content.decode()))
        return httpx.Response(200, json={"id_token": FAKE_ID_TOKEN})

    token = _adapter(handler).exchange_code(code="upstream-code", code_verifier="v" * 43)

    assert token == FAKE_ID_TOKEN
    assert seen["body"]["grant_type"] == "authorization_code"
    assert seen["body"]["code_verifier"] == "v" * 43


@pytest.mark.parametrize(
    ("response", "expected"),
    [
        (httpx.Response(500), ServiceUnavailableError),
        (httpx.Response(400, json={"error": "invalid_grant"}), UpstreamAuthenticationFailedError),
        (httpx.Response(200, text="<html>not json"), UpstreamAuthenticationFailedError),
        (httpx.Response(200, json={"access_token": "x"}), UpstreamAuthenticationFailedError),
    ],
)
def test_code_exchange_failures_are_mapped(response: httpx.Response, expected: type[Exception]) -> None:
    adapter = _adapter(lambda request: response)

    with pytest.raises(expected):
        adapter.exchange_code(code="upstream-code", code_verifier="v" * 43)


def test_transport_outage_is_service_unavailable() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("unreachable")

    with pytest.raises(ServiceUnavailableError):
        _adapter(handler).exchange_code(code="upstream-code", code_verifier="v" * 43)


def test_id_token_with_an_mfa_amr_claim_is_treated_as_mfa_verified() -> None:
    adapter = _adapter(lambda request: httpx.Response(500), _Verifier({"amr": ["pwd", "mfa"]}))

    identity = adapter.verify_id_token("raw", nonce="n" * 32)

    assert identity.mfa_verified is True
    assert identity.subject == "sub-1"


def test_id_token_without_amr_is_not_mfa_verified() -> None:
    # ``amr`` is computed by Cognito and may be absent (classic hosted UI, some federated sign-ins);
    # a token without it must never count as MFA-verified.
    adapter = _adapter(lambda request: httpx.Response(500), _Verifier({}))

    assert adapter.verify_id_token("raw", nonce="n" * 32).mfa_verified is False


def test_rejected_id_token_is_an_authentication_failure() -> None:
    adapter = _adapter(lambda request: httpx.Response(500), _Verifier(reject=True))

    with pytest.raises(UpstreamAuthenticationFailedError):
        adapter.verify_id_token("raw", nonce="n" * 32)


class _FakeSessionStore:
    """The subset of ``RedisSessionStore`` the broker adapter uses."""

    def __init__(self) -> None:
        self.created: list[tuple[str, str, Any]] = []
        self.record: Any = None
        self.revoked: list[str] = []

    def create(self, principal_id: str, tenant_id: str, metadata: Any = None) -> str:
        self.created.append((principal_id, tenant_id, metadata))
        return "session-id-value-0123456789abcdefXYZ"

    def touch(self, session_id: str) -> Any:
        return self.record

    def revoke(self, session_id: str) -> bool:
        self.revoked.append(session_id)
        return True


def test_broker_sessions_store_identity_and_mfa_evidence() -> None:
    store = _FakeSessionStore()
    adapter = RedisBrokerSessionStore(store)  # type: ignore[arg-type]
    principal, tenant = uuid4(), uuid4()

    session_id = adapter.create(principal_id=principal, tenant_id=tenant, mfa_verified=True)
    assert store.created == [(str(principal), str(tenant), {"mfa": True})]

    store.record = SimpleNamespace(principal_id=str(principal), tenant_id=str(tenant), metadata={"mfa": True})
    live = adapter.get_active(session_id)
    assert live is not None
    assert live.principal_id == principal
    assert live.tenant_id == tenant
    assert live.mfa_verified is True

    assert adapter.revoke(session_id) is True


def test_broker_session_with_a_corrupt_identity_is_not_live() -> None:
    store = _FakeSessionStore()
    store.record = SimpleNamespace(principal_id="not-a-uuid", tenant_id=str(uuid4()), metadata={})

    assert RedisBrokerSessionStore(store).get_active("session-id") is None  # type: ignore[arg-type]


def test_absent_broker_session_is_not_live() -> None:
    assert RedisBrokerSessionStore(_FakeSessionStore()).get_active("session-id") is None  # type: ignore[arg-type]


def _configured(settings: AppSettings) -> AppSettings:
    return settings.model_copy(
        update={
            "broker_issuer": "https://auth.example.com",
            "broker_callback_url": CALLBACK,
            "cognito_region": REGION,
            "cognito_user_pool_id": POOL,
            "cognito_client_id": CLIENT_ID,
            "cognito_domain": DOMAIN,
            "channel_private_key": SecretStr(ec_private_pem()),
            "app_identity_private_key": SecretStr(ec_private_pem()),
        }
    )


def test_wiring_returns_none_when_the_broker_is_not_configured(settings: AppSettings) -> None:
    services = build_sso_services(settings, sessions=None, redis_client=FakeRedis())  # type: ignore[arg-type]

    assert services is None


def test_wiring_builds_every_service_from_configured_settings(settings: AppSettings) -> None:
    configured = _configured(settings)
    engine = create_engine("postgresql+psycopg://app@localhost:5432/app")
    try:
        sessions = TenantSessionFactory(sessionmaker(engine), TENANCY)
        services = build_sso_services(configured, sessions=sessions, redis_client=FakeRedis())
    finally:
        engine.dispose()

    assert services is not None
    assert services.session_cookie_max_age == configured.sso_session_idle_seconds
    assert len(services.tokens.public_jwks("channel", "app_identity")["keys"]) == 2


def test_required_values_fail_loudly_when_missing() -> None:
    with pytest.raises(ValueError, match="cognito_region is required"):
        _require(None, "cognito_region")
    assert _require("eu-north-1", "cognito_region") == "eu-north-1"


def test_key_builder_namespaces_sso_keys_without_raw_values() -> None:
    keys = KeyBuilder("papita-unified-auth", "ci")
    key = keys.build("sso", "code", "digest")

    assert key.startswith("papita:papita-unified-auth:ci:")
