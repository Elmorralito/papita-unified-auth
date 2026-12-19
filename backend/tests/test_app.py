from __future__ import annotations

import pytest
from fastapi import APIRouter
from fastapi.testclient import TestClient
from papita.core import ErrorRegistry
from papita.web import create_app
from pydantic import ValidationError

from papita_unified_auth import __version__
from papita_unified_auth.__main__ import main
from papita_unified_auth.domain.errors import (
    ChannelZoneDeniedError,
    InvalidGrantScopeError,
    ManifestBreakingChangeError,
    MfaRequiredForZoneError,
)
from papita_unified_auth.presentation.app import build_app, register_domain_errors
from papita_unified_auth.settings import AppSettings


def test_liveness_and_info(settings: AppSettings) -> None:
    client = TestClient(build_app(settings))  # no lifespan: the metrics port stays closed

    live = client.get("/health/live")
    assert live.status_code == 200
    assert live.headers["x-correlation-id"]

    info = client.get("/api/v1/info")
    assert info.status_code == 200
    assert info.json() == {"name": "papita-unified-auth", "version": __version__}


def test_unknown_route_uses_the_error_envelope(settings: AppSettings) -> None:
    response = TestClient(build_app(settings)).get("/api/v1/missing")
    assert response.status_code == 404
    assert "error" in response.json()


@pytest.mark.parametrize("secret", ["", "short", "changeme" * 8])
def test_weak_session_secret_is_refused(settings: AppSettings, secret: str) -> None:
    with pytest.raises(ValidationError):
        AppSettings(**{**settings.model_dump(), "session_secret": secret})


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in capsys.readouterr().out


@pytest.mark.parametrize(
    ("exc", "expected_status", "expected_code"),
    [
        (ChannelZoneDeniedError("denied"), 403, "CHANNEL_ZONE_DENIED"),
        (MfaRequiredForZoneError("mfa"), 403, "MFA_REQUIRED_FOR_ZONE"),
        (ManifestBreakingChangeError("orphan"), 409, "MANIFEST_BREAKING_CHANGE"),
        (InvalidGrantScopeError("scope"), 422, "INVALID_GRANT_SCOPE"),
    ],
)
def test_domain_errors_map_to_envelope(
    settings: AppSettings, exc: Exception, expected_status: int, expected_code: str
) -> None:
    probe_router = APIRouter()

    @probe_router.get("/v1/fail")
    def fail_route() -> None:
        raise exc

    app = create_app(
        settings,
        routers=[probe_router],
        error_registry=register_domain_errors(ErrorRegistry()),
        metrics="off",
    )
    res = TestClient(app, raise_server_exceptions=False).get("/api/v1/fail")
    assert res.status_code == expected_status
    assert res.json()["error"]["error_code"] == expected_code

