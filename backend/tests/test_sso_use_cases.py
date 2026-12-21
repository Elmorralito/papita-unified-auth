"""Single sign-on use cases, exercised over in-memory doubles."""

from __future__ import annotations

from urllib.parse import parse_qs, urlsplit
from uuid import uuid4

import pytest
from papita.auth.errors import InvalidTokenError

from papita_unified_auth.application.ports import UpstreamIdentity
from papita_unified_auth.domain.errors import (
    AppMismatchError,
    AuthorizationCodeInvalidError,
    ChannelZoneDeniedError,
    IdentityNotProvisionedError,
    MfaRequiredForZoneError,
    PrincipalInactiveError,
    SsoRequestInvalidError,
    SsoSessionInvalidError,
    UpstreamAuthenticationFailedError,
)
from papita_unified_auth.domain.sso import pkce_s256_challenge, session_digest
from papita_unified_auth.infrastructure.tokens import verify_channel_ticket
from sso_fakes import (
    APP_SLUG,
    REDIRECT_URI,
    TENANT_SLUG,
    Harness,
    client_state,
    client_verifier,
    default_policy,
    make_harness,
)


def _authorize(h: Harness, *, zone: str = "vpn", verifier: str | None = None) -> tuple[str, str]:
    """Start a login and return ``(server_state_from_upstream_url, client_verifier)``."""
    verifier = verifier or client_verifier()
    upstream_url = h.start.execute(
        app_slug=APP_SLUG,
        tenant_slug=TENANT_SLUG,
        redirect_uri=REDIRECT_URI,
        client_state=client_state(),
        client_code_challenge=pkce_s256_challenge(verifier),
        zone=zone,  # type: ignore[arg-type]
    )
    server_state = parse_qs(urlsplit(upstream_url).query)["state"][0]
    return server_state, verifier


def _login(h: Harness, *, zone: str = "vpn", verifier: str | None = None) -> tuple[str, str]:
    """Complete authorize and the upstream callback; return ``(broker_code, client_verifier)``."""
    server_state, verifier = _authorize(h, zone=zone, verifier=verifier)
    outcome = h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone=zone)  # type: ignore[arg-type]
    code = parse_qs(urlsplit(outcome.redirect_url).query)["code"][0]
    return code, verifier


def test_full_login_issues_zone_bound_ticket_and_identity_token() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")

    bundle = h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")

    assert bundle.id_token.token
    assert bundle.channel_ticket.expires_in > 0
    verified = verify_channel_ticket(h.tokens, bundle.channel_ticket.token, app_slug=APP_SLUG, zone="vpn")
    assert verified.claims["mfa"] is True
    # The ticket carries a digest of the session id, never the bearer session id itself.
    assert verified.claims["sid_digest"] in {session_digest(s) for s in h.sessions.items}
    assert all(s not in bundle.channel_ticket.token for s in h.sessions.items)


def test_channel_ticket_is_rejected_for_another_zone() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")
    bundle = h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")

    with pytest.raises(InvalidTokenError):
        verify_channel_ticket(h.tokens, bundle.channel_ticket.token, app_slug=APP_SLUG, zone="public")


def test_pkce_mismatch_is_rejected_and_the_code_is_spent() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")

    with pytest.raises(AuthorizationCodeInvalidError):
        h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=client_verifier(), zone="vpn")
    # The correct verifier no longer works: the failed attempt consumed the code.
    with pytest.raises(AuthorizationCodeInvalidError):
        h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")


def test_authorization_code_cannot_be_redeemed_twice() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")
    h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")

    with pytest.raises(AuthorizationCodeInvalidError):
        h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")


def test_code_issued_to_one_application_cannot_be_exchanged_by_another() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")

    with pytest.raises(AppMismatchError):
        h.exchange.execute(app_slug="save-ma-money", code=code, code_verifier=verifier, zone="vpn")


def test_zone_changed_between_sign_in_and_exchange_is_denied() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")

    with pytest.raises(ChannelZoneDeniedError):
        h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="public")


def test_authorize_refuses_a_zone_the_application_does_not_allow() -> None:
    h = make_harness()

    with pytest.raises(ChannelZoneDeniedError):
        h.start.execute(
            app_slug=APP_SLUG,
            tenant_slug=TENANT_SLUG,
            redirect_uri=REDIRECT_URI,
            client_state=client_state(),
            client_code_challenge=pkce_s256_challenge(client_verifier()),
            zone="lan",
        )


def test_vpn_login_without_mfa_is_denied_audited_and_leaves_no_session() -> None:
    h = make_harness(mfa_verified=False)
    server_state, _ = _authorize(h, zone="vpn")

    with pytest.raises(MfaRequiredForZoneError):
        h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="vpn")

    assert h.sessions.items == {}
    assert [event["action"] for event in h.repo.audit] == ["channel.denied"]


def test_inactive_principal_cannot_sign_in() -> None:
    h = make_harness(principal_active=False)
    server_state, _ = _authorize(h, zone="public")

    with pytest.raises(PrincipalInactiveError):
        h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="public")


def test_first_verified_sign_in_activates_an_invited_member_before_the_zone_gate() -> None:
    h = make_harness(policy=default_policy(membership_active=False))
    h.repo.awaiting_first_sign_in = True
    server_state, _ = _authorize(h, zone="public")

    outcome = h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="public")

    assert h.repo.activations == [(h.repo.tenant_id, h.repo.principal_id)]
    assert "code=" in outcome.redirect_url


def test_an_activated_invitation_is_still_subject_to_the_zone_policy() -> None:
    h = make_harness(mfa_verified=False, policy=default_policy(membership_active=False))
    h.repo.awaiting_first_sign_in = True
    server_state, _ = _authorize(h, zone="vpn")

    with pytest.raises(MfaRequiredForZoneError):
        h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="vpn")

    assert h.sessions.items == {}


def test_a_signed_in_active_principal_is_not_reactivated() -> None:
    h = make_harness()
    server_state, _ = _authorize(h, zone="public")

    h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="public")

    assert h.repo.activations == []


def test_unprovisioned_identity_is_refused() -> None:
    h = make_harness()
    h.upstream.identity = UpstreamIdentity(
        issuer="https://cognito.example.com/pool", subject="unknown", mfa_verified=True
    )
    server_state, _ = _authorize(h, zone="public")

    with pytest.raises(IdentityNotProvisionedError):
        h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="public")


def test_unregistered_redirect_uri_is_rejected() -> None:
    h = make_harness()

    with pytest.raises(SsoRequestInvalidError):
        h.start.execute(
            app_slug=APP_SLUG,
            tenant_slug=TENANT_SLUG,
            redirect_uri="https://evil.example.net/callback",
            client_state=client_state(),
            client_code_challenge=pkce_s256_challenge(client_verifier()),
            zone="public",
        )


def test_upstream_state_is_single_use() -> None:
    h = make_harness()
    server_state, _ = _authorize(h, zone="public")
    h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="public")

    with pytest.raises(UpstreamAuthenticationFailedError):
        h.complete.execute(server_state=server_state, upstream_code="upstream-code", zone="public")


def test_renew_issues_a_fresh_ticket_for_a_live_session() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")
    bundle = h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")
    session_id = next(iter(h.sessions.items))
    tenant_id = h.repo.tenant_id

    renewed = h.renew.execute(
        app_slug=APP_SLUG, broker_session_id=session_id, tenant_id=tenant_id, zone="vpn"
    )

    assert renewed.token != bundle.channel_ticket.token
    verify_channel_ticket(h.tokens, renewed.token, app_slug=APP_SLUG, zone="vpn")


def test_renew_rejects_a_session_from_another_tenant() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")
    h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")
    session_id = next(iter(h.sessions.items))

    with pytest.raises(SsoSessionInvalidError):
        h.renew.execute(app_slug=APP_SLUG, broker_session_id=session_id, tenant_id=uuid4(), zone="vpn")


def test_logout_ends_the_session_so_renew_and_exchange_fail() -> None:
    h = make_harness(mfa_verified=True)
    code, verifier = _login(h, zone="vpn")
    session_id = next(iter(h.sessions.items))

    assert h.logout.execute(broker_session_id=session_id) is True
    assert h.logout.execute(broker_session_id=session_id) is False

    with pytest.raises(SsoSessionInvalidError):
        h.renew.execute(
            app_slug=APP_SLUG, broker_session_id=session_id, tenant_id=h.repo.tenant_id, zone="vpn"
        )
    with pytest.raises(SsoSessionInvalidError):
        h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="vpn")


def test_public_login_does_not_require_mfa() -> None:
    h = make_harness(mfa_verified=False, policy=default_policy())
    code, verifier = _login(h, zone="public")

    bundle = h.exchange.execute(app_slug=APP_SLUG, code=code, code_verifier=verifier, zone="public")

    verified = verify_channel_ticket(h.tokens, bundle.channel_ticket.token, app_slug=APP_SLUG, zone="public")
    assert verified.claims["mfa"] is False
