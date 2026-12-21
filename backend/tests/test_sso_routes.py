"""HTTP surface of single sign-on, driven through the real app over in-memory doubles."""

from __future__ import annotations

import secrets
from typing import Any
from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

from fastapi import FastAPI
from fastapi.testclient import TestClient
from papita.auth import api_tokens
from papita.testing.routes import iter_api_routes
from papita.web.dependencies import access_zone

from papita_unified_auth.domain.apps import M2M_CREDENTIAL_PREFIX
from papita_unified_auth.domain.sso import pkce_s256_challenge
from papita_unified_auth.presentation.app import build_app
from papita_unified_auth.presentation.sso_router import SESSION_COOKIE
from papita_unified_auth.settings import AppSettings
from sso_fakes import (
    APP_SLUG,
    REDIRECT_URI,
    TENANT_SLUG,
    client_state,
    client_verifier,
    make_harness,
    make_services,
)

_IDEMPOTENCY = {"Idempotency-Key": str(uuid4())}


def _sso_app(settings: AppSettings, zone: str = "vpn") -> tuple[FastAPI, Any]:
    app = build_app(settings)
    harness = make_harness(mfa_verified=True)
    app.state.sso = make_services(harness)
    app.dependency_overrides[access_zone] = lambda: zone
    return app, harness


def _authorize_params(verifier: str) -> dict[str, str]:
    return {
        "client_id": APP_SLUG,
        "tenant": TENANT_SLUG,
        "redirect_uri": REDIRECT_URI,
        "state": client_state(),
        "code_challenge": pkce_s256_challenge(verifier),
        "code_challenge_method": "S256",
    }


def test_spoofed_zone_header_from_an_untrusted_peer_is_refused(settings: AppSettings) -> None:
    app = build_app(settings)
    app.state.sso = make_services(make_harness())
    client = TestClient(app)

    response = client.get(
        "/api/v1/sso/authorize",
        params=_authorize_params(client_verifier()),
        headers={"X-Papita-Zone": "vpn"},
        follow_redirects=False,
    )

    assert response.status_code == 403
    assert "UNTRUSTED_NETWORK_ZONE" in response.text


def test_authorize_redirects_to_the_upstream_sign_in_without_storing_the_response(
    settings: AppSettings,
) -> None:
    app, _ = _sso_app(settings)
    client = TestClient(app)

    response = client.get(
        "/api/v1/sso/authorize", params=_authorize_params(client_verifier()), follow_redirects=False
    )

    assert response.status_code == 302
    assert response.headers["location"].startswith("https://login.example.com/oauth2/authorize")
    assert response.headers["cache-control"] == "no-store"


def test_full_browser_and_bff_flow_over_http(settings: AppSettings) -> None:
    app, harness = _sso_app(settings)
    client = TestClient(app)
    verifier = client_verifier()
    params = _authorize_params(verifier)

    authorize = client.get("/api/v1/sso/authorize", params=params, follow_redirects=False)
    upstream_state = parse_qs(urlsplit(authorize.headers["location"]).query)["state"][0]

    callback = client.get(
        "/api/v1/sso/cognito/callback",
        params={"state": upstream_state, "code": "upstream-code"},
        follow_redirects=False,
    )
    assert callback.status_code == 302
    cookie = callback.headers["set-cookie"]
    assert cookie.startswith(f"{SESSION_COOKIE}=")
    for attribute in ("HttpOnly", "Secure", "Path=/", "SameSite=lax"):
        assert attribute in cookie
    broker_code = parse_qs(urlsplit(callback.headers["location"]).query)["code"][0]
    assert parse_qs(urlsplit(callback.headers["location"]).query)["state"][0] == params["state"]

    machine_token = _register_machine_credential(harness)
    exchange = client.post(
        "/internal/v1/sso/token",
        json={"code": broker_code, "code_verifier": verifier},
        headers={"Authorization": f"Bearer {machine_token}"},
    )
    assert exchange.status_code == 200
    body = exchange.json()
    assert body["id_token"] and body["channel_ticket"]
    assert exchange.headers["cache-control"] == "no-store"

    replay = client.post(
        "/internal/v1/sso/token",
        json={"code": broker_code, "code_verifier": verifier},
        headers={"Authorization": f"Bearer {machine_token}"},
    )
    assert replay.status_code == 401
    assert "AUTHORIZATION_CODE_INVALID" in replay.text


def test_missing_upstream_code_is_an_authentication_failure(settings: AppSettings) -> None:
    app, _ = _sso_app(settings)
    client = TestClient(app)

    response = client.get(
        "/api/v1/sso/cognito/callback",
        params={"state": secrets.token_urlsafe(24)},
        follow_redirects=False,
    )

    assert response.status_code == 401
    assert "UPSTREAM_AUTHENTICATION_FAILED" in response.text


def test_token_exchange_requires_a_machine_credential(settings: AppSettings) -> None:
    app, _ = _sso_app(settings)
    client = TestClient(app)

    response = client.post(
        "/internal/v1/sso/token",
        json={"code": secrets.token_urlsafe(24), "code_verifier": client_verifier()},
    )

    assert response.status_code == 401
    assert "M2M_AUTHENTICATION_FAILED" in response.text


def test_token_exchange_rejects_an_unknown_machine_credential(settings: AppSettings) -> None:
    app, _ = _sso_app(settings)
    client = TestClient(app)
    unknown = M2M_CREDENTIAL_PREFIX + secrets.token_urlsafe(32)

    response = client.post(
        "/internal/v1/sso/token",
        json={"code": secrets.token_urlsafe(24), "code_verifier": client_verifier()},
        headers={"Authorization": f"Bearer {unknown}"},
    )

    assert response.status_code == 401
    assert "M2M_AUTHENTICATION_FAILED" in response.text


def test_token_exchange_rejects_unknown_fields(settings: AppSettings) -> None:
    app, harness = _sso_app(settings)
    client = TestClient(app)
    machine_token = _register_machine_credential(harness)

    response = client.post(
        "/internal/v1/sso/token",
        json={"code": secrets.token_urlsafe(24), "code_verifier": client_verifier(), "tenant_id": "x"},
        headers={"Authorization": f"Bearer {machine_token}"},
    )

    assert response.status_code == 422


def test_logout_requires_an_idempotency_key(settings: AppSettings) -> None:
    app, _ = _sso_app(settings)
    client = TestClient(app)

    response = client.post("/api/v1/sso/logout")

    assert response.status_code == 428


def test_logout_ends_the_session_named_by_the_cookie(settings: AppSettings) -> None:
    app, harness = _sso_app(settings)
    client = TestClient(app)
    session_id = harness.sessions.create(
        principal_id=uuid4(), tenant_id=harness.repo.tenant_id, mfa_verified=True
    )

    response = client.post(
        "/api/v1/sso/logout",
        headers={**_IDEMPOTENCY, "Cookie": f"{SESSION_COOKIE}={session_id}"},
    )

    assert response.status_code == 204
    assert session_id not in harness.sessions.items
    assert SESSION_COOKIE in response.headers["set-cookie"]


def test_channel_renew_issues_a_fresh_ticket_for_a_live_session(settings: AppSettings) -> None:
    app, harness = _sso_app(settings)
    client = TestClient(app)
    machine_token = _register_machine_credential(harness)
    verifier = client_verifier()
    code, _ = _login_directly(harness, verifier)
    client.post(
        "/internal/v1/sso/token",
        json={"code": code, "code_verifier": verifier},
        headers={"Authorization": f"Bearer {machine_token}"},
    )
    session_id = next(iter(harness.sessions.items))

    response = client.post(
        "/internal/v1/channel/renew",
        json={"broker_session_id": session_id, "tenant_id": str(harness.repo.tenant_id)},
        headers={"Authorization": f"Bearer {machine_token}", **_IDEMPOTENCY},
    )

    assert response.status_code == 200
    assert response.json()["channel_ticket"]
    assert response.headers["cache-control"] == "no-store"


def test_channel_renew_requires_an_idempotency_key(settings: AppSettings) -> None:
    app, harness = _sso_app(settings)
    client = TestClient(app)
    machine_token = _register_machine_credential(harness)

    response = client.post(
        "/internal/v1/channel/renew",
        json={"broker_session_id": secrets.token_urlsafe(32), "tenant_id": str(uuid4())},
        headers={"Authorization": f"Bearer {machine_token}"},
    )

    assert response.status_code == 428


def test_machine_routes_are_never_under_the_public_api_prefix(settings: AppSettings) -> None:
    app, _ = _sso_app(settings)
    paths = {path for path, _route, _deps in iter_api_routes(app.routes)}

    assert "/internal/v1/sso/token" in paths
    assert "/internal/v1/channel/renew" in paths
    assert not [path for path in paths if path.startswith("/api/internal")]


def test_jwks_publishes_only_public_keys(settings: AppSettings) -> None:
    app, _ = _sso_app(settings)
    client = TestClient(app)

    response = client.get("/api/.well-known/jwks.json")

    assert response.status_code == 200
    keys = response.json()["keys"]
    assert len(keys) == 2
    for key in keys:
        assert key["kty"] == "EC"
        assert key["kid"]
        assert "d" not in key, "private scalar must never be published"


def test_sso_routes_answer_503_when_the_broker_is_not_configured(settings: AppSettings) -> None:
    app = build_app(settings)
    app.dependency_overrides[access_zone] = lambda: "vpn"
    client = TestClient(app)

    response = client.get(
        "/api/v1/sso/authorize", params=_authorize_params(client_verifier()), follow_redirects=False
    )

    assert response.status_code == 503


def _login_directly(harness: Any, verifier: str) -> tuple[str, str]:
    """Drive the use cases directly to obtain a broker code for ``verifier``."""
    upstream_url = harness.start.execute(
        app_slug=APP_SLUG,
        tenant_slug=TENANT_SLUG,
        redirect_uri=REDIRECT_URI,
        client_state=client_state(),
        client_code_challenge=pkce_s256_challenge(verifier),
        zone="vpn",
    )
    upstream_state = parse_qs(urlsplit(upstream_url).query)["state"][0]
    outcome = harness.complete.execute(server_state=upstream_state, upstream_code="upstream-code", zone="vpn")
    return parse_qs(urlsplit(outcome.redirect_url).query)["code"][0], verifier


def _register_machine_credential(harness: Any) -> str:
    """Install a machine credential for the test application and return the plaintext."""
    plaintext = M2M_CREDENTIAL_PREFIX + secrets.token_urlsafe(32)
    harness.repo.m2m_hashes[api_tokens.hash_token(plaintext)] = APP_SLUG
    return plaintext
