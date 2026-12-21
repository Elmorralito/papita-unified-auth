"""Redis adapters for login transactions and authorization codes, and the pure PKCE/session helpers."""

from __future__ import annotations

from dataclasses import replace
from uuid import uuid4

import pytest
from papita.redis import KeyBuilder

from papita_unified_auth.application.ports import IssuedAuthzCode, LoginTransaction
from papita_unified_auth.domain.sso import (
    is_valid_s256_challenge,
    mfa_satisfied,
    pkce_s256_challenge,
    pkce_s256_matches,
    session_digest,
)
from papita_unified_auth.infrastructure.redis_sso import RedisAuthzCodeStore, RedisLoginTransactionStore
from sso_fakes import FakeRedis

RFC7636_VERIFIER = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
RFC7636_CHALLENGE = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"


def _keys() -> KeyBuilder:
    return KeyBuilder("papita-unified-auth", "ci")


def _transaction() -> LoginTransaction:
    return LoginTransaction(
        app_slug="piggies",
        tenant_id=uuid4(),
        client_redirect_uri="https://app.example.com/callback",
        client_state="client-state-value-1234",
        client_code_challenge=RFC7636_CHALLENGE,
        zone="vpn",
        upstream_nonce="nonce-value",
        upstream_code_verifier="upstream-verifier-value-that-is-long-enough-to-pass",
    )


def test_login_transaction_is_single_use_and_its_key_is_a_digest() -> None:
    redis = FakeRedis()
    store = RedisLoginTransactionStore(redis, _keys())

    state = store.issue(_transaction())

    assert not any(state in key for key in redis.data), "the raw state must never appear in a key name"
    consumed = store.consume(state)
    assert consumed is not None
    assert consumed.app_slug == "piggies"
    assert consumed.zone == "vpn"
    assert consumed.purpose == "app"
    assert store.consume(state) is None


def test_the_operator_purpose_survives_the_round_trip() -> None:
    store = RedisLoginTransactionStore(FakeRedis(), _keys())

    state = store.issue(replace(_transaction(), purpose="operator"))

    consumed = store.consume(state)
    assert consumed is not None and consumed.purpose == "operator"


def test_login_transaction_rejects_malformed_state_without_touching_redis() -> None:
    redis = FakeRedis()
    store = RedisLoginTransactionStore(redis, _keys())

    assert store.consume("short") is None
    assert redis.data == {}


def test_authorization_code_is_single_use() -> None:
    redis = FakeRedis()
    store = RedisAuthzCodeStore(redis, _keys())
    record = IssuedAuthzCode(
        principal_id=uuid4(),
        broker_session_id="session-id-value-0123456789abcdef",
        app_slug="piggies",
        tenant_id=uuid4(),
        code_challenge_s256=RFC7636_CHALLENGE,
        verified_zone="public",
        mfa_verified=False,
    )

    code = store.issue(record)

    assert not any(code in key for key in redis.data)
    redeemed = store.consume_once(code)
    assert redeemed is not None
    assert redeemed.verified_zone == "public"
    assert store.consume_once(code) is None


def test_pkce_s256_matches_the_rfc_7636_vector() -> None:
    assert pkce_s256_challenge(RFC7636_VERIFIER) == RFC7636_CHALLENGE
    assert pkce_s256_matches(RFC7636_VERIFIER, RFC7636_CHALLENGE)


def test_pkce_rejects_wrong_or_malformed_values() -> None:
    assert not pkce_s256_matches(RFC7636_VERIFIER + "x", RFC7636_CHALLENGE)
    assert not pkce_s256_matches("too-short", RFC7636_CHALLENGE)
    assert not pkce_s256_matches(RFC7636_VERIFIER, "not-a-challenge")
    assert is_valid_s256_challenge(RFC7636_CHALLENGE)
    assert not is_valid_s256_challenge(RFC7636_CHALLENGE + "=")


def test_challenge_generation_rejects_a_malformed_verifier() -> None:
    with pytest.raises(ValueError, match="code verifier"):
        pkce_s256_challenge("too-short")


def test_session_digest_is_stable_and_hides_the_session_id() -> None:
    digest = session_digest("session-id-value")

    assert digest == session_digest("session-id-value")
    assert len(digest) == 64
    assert "session-id-value" not in digest


def test_mfa_evidence_requires_a_second_factor_amr_value() -> None:
    assert mfa_satisfied(["pwd", "mfa"])
    assert mfa_satisfied(["otp"])
    assert not mfa_satisfied(["pwd"])
    assert not mfa_satisfied([])
