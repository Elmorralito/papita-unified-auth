"""Operator console sign-in use cases, exercised over in-memory doubles."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit

import pytest

from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.domain.errors import (
    ChannelZoneDeniedError,
    IdentityNotProvisionedError,
    MfaRequiredForZoneError,
    OperatorRequiredError,
    PrincipalInactiveError,
    SsoRequestInvalidError,
    UpstreamAuthenticationFailedError,
)
from papita_unified_auth.domain.sso import pkce_s256_challenge, validate_return_path
from sso_fakes import (
    APP_SLUG,
    REDIRECT_URI,
    TENANT_SLUG,
    Harness,
    client_state,
    client_verifier,
    make_harness,
)


def _start(h: Harness, *, return_path: str = "/admin/principals", zone: str = "vpn") -> str:
    url = h.start_operator.execute(return_path=return_path, zone=zone)  # type: ignore[arg-type]
    return parse_qs(urlsplit(url).query)["state"][0]


def _operator_harness(**kwargs: bool) -> Harness:
    h = make_harness(**kwargs)
    h.repo.platform_operator = True
    return h


def test_an_operator_signs_in_to_a_system_session_and_lands_on_the_return_path() -> None:
    h = _operator_harness(mfa_verified=True)

    outcome = h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert outcome.redirect_url == "/admin/principals"
    session = h.sessions.items[outcome.session_id]
    assert session.principal_id == h.repo.principal_id
    assert session.tenant_id == SYSTEM_AUDIT_TENANT_ID
    assert session.mfa_verified is True
    assert [(a["action"], a["tenant_id"], a["zone"]) for a in h.repo.audit] == [
        ("operator.signed_in", SYSTEM_AUDIT_TENANT_ID, "vpn")
    ]


@pytest.mark.parametrize("zone", ["public", "other"])
def test_the_console_sign_in_is_refused_outside_vpn_and_lan(zone: str) -> None:
    h = _operator_harness()

    with pytest.raises(ChannelZoneDeniedError):
        h.start_operator.execute(return_path="/", zone=zone)  # type: ignore[arg-type]

    assert h.transactions._items == {}


@pytest.mark.parametrize(
    "path",
    [
        "",
        "admin",
        "//evil.example.com",
        "/\\evil",
        "https://evil.example.com",
        "/a://b",
        "/a b",
        "/a\nb",
        "/" + "a" * 256,
    ],
)
def test_a_return_path_that_could_redirect_off_site_is_refused(path: str) -> None:
    h = _operator_harness()

    with pytest.raises(SsoRequestInvalidError):
        h.start_operator.execute(return_path=path, zone="vpn")
    assert h.transactions._items == {}


def test_a_plain_path_with_a_query_is_kept() -> None:
    assert validate_return_path("/admin/audit?correlation_id=abc") == "/admin/audit?correlation_id=abc"


def test_someone_who_is_not_a_platform_operator_gets_no_session_and_is_audited() -> None:
    h = make_harness(mfa_verified=True)

    with pytest.raises(OperatorRequiredError):
        h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert h.sessions.items == {}
    assert [a["action"] for a in h.repo.audit] == ["operator.denied"]


def test_an_operator_without_a_second_factor_gets_no_session_and_is_audited() -> None:
    h = _operator_harness(mfa_verified=False)

    with pytest.raises(MfaRequiredForZoneError):
        h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert h.sessions.items == {}
    assert [a["action"] for a in h.repo.audit] == ["operator.denied"]


def test_an_inactive_operator_gets_no_session() -> None:
    h = _operator_harness(principal_active=False)

    with pytest.raises(PrincipalInactiveError):
        h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert h.sessions.items == {}
    assert [a["action"] for a in h.repo.audit] == ["operator.denied"]


def test_an_unlinked_identity_is_not_provisioned() -> None:
    h = _operator_harness()
    h.upstream.identity = type(h.upstream.identity)(
        issuer=h.upstream.identity.issuer, subject="someone-else", mfa_verified=True
    )

    with pytest.raises(IdentityNotProvisionedError):
        h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert h.sessions.items == {}


def test_the_transaction_is_single_use() -> None:
    h = _operator_harness()
    state = _start(h)
    h.complete.execute(server_state=state, upstream_code="code", zone="vpn")

    with pytest.raises(UpstreamAuthenticationFailedError):
        h.complete.execute(server_state=state, upstream_code="code", zone="vpn")


def test_a_sign_in_that_changes_zone_midway_is_refused() -> None:
    h = _operator_harness()
    state = _start(h, zone="vpn")

    with pytest.raises(ChannelZoneDeniedError):
        h.complete.execute(server_state=state, upstream_code="code", zone="lan")

    assert h.sessions.items == {}


def test_a_session_is_not_kept_when_its_sign_in_cannot_be_audited(monkeypatch: pytest.MonkeyPatch) -> None:
    h = _operator_harness(mfa_verified=True)

    def unavailable(**_: object) -> None:
        raise RuntimeError("audit store unavailable")

    monkeypatch.setattr(h.repo, "record_audit", unavailable)

    with pytest.raises(RuntimeError):
        h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert h.sessions.items == {}


def _stranger(h: Harness, subject: str) -> None:
    h.upstream.identity = type(h.upstream.identity)(
        issuer=h.upstream.identity.issuer, subject=subject, mfa_verified=True
    )


def test_unlinked_operator_refusals_are_audited_five_times_per_identity_then_ignored() -> None:
    h = _operator_harness(mfa_verified=True)
    _stranger(h, "stranger-a")

    for _ in range(7):
        with pytest.raises(IdentityNotProvisionedError):
            h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert [a["action"] for a in h.repo.audit] == ["operator.denied"] * 5
    assert h.sessions.items == {}


def test_the_unlinked_refusal_budget_is_kept_per_identity() -> None:
    h = _operator_harness(mfa_verified=True)
    _stranger(h, "stranger-a")
    for _ in range(5):
        with pytest.raises(IdentityNotProvisionedError):
            h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")
    _stranger(h, "stranger-b")

    with pytest.raises(IdentityNotProvisionedError):
        h.complete.execute(server_state=_start(h), upstream_code="code", zone="vpn")

    assert len(h.repo.audit) == 6


def test_an_unlinked_application_sign_in_is_refused_without_an_audit_row() -> None:
    h = make_harness(mfa_verified=True)
    _stranger(h, "stranger-a")
    upstream_url = h.start.execute(
        app_slug=APP_SLUG,
        tenant_slug=TENANT_SLUG,
        redirect_uri=REDIRECT_URI,
        client_state=client_state(),
        client_code_challenge=pkce_s256_challenge(client_verifier()),
        zone="vpn",  # type: ignore[arg-type]
    )
    server_state = parse_qs(urlsplit(upstream_url).query)["state"][0]

    with pytest.raises(IdentityNotProvisionedError):
        h.complete.execute(server_state=server_state, upstream_code="code", zone="vpn")

    assert h.repo.audit == []
