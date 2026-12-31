"""Tests for Issue #17: delegated ``tenant_admin``, console read models, and operator hardening."""

from __future__ import annotations

import logging
import secrets
from datetime import timedelta
from uuid import uuid4

import pytest
from papita.redis import KeyBuilder
from papita.web.dependencies import access_zone

from admin_fakes import directory_down
from papita_unified_auth.__main__ import main
from papita_unified_auth.domain.errors import BreakGlassTicketInvalidError, ChannelZoneDeniedError
from papita_unified_auth.infrastructure.redis_sso import (
    RedisBreakGlassTicketStore,
    RedisBrokerSessionStore,
)
from papita_unified_auth.presentation.sso_router import SESSION_COOKIE
from papita_unified_auth.settings import AppSettings
from registry_fakes import NOW, OutboxRow, manifest_payload
from sso_fakes import FakeRedis, make_harness, make_services
from test_admin_routes import _build as build_rig

ADMIN = "/api/v1/admin"


def _idem() -> dict[str, str]:
    return {"Idempotency-Key": str(uuid4())}


# --- 1. Delegated tenant_admin authorization & cross-tenant isolation -------------------------


def test_tenant_admin_manages_own_tenant_and_is_refused_everywhere_else(settings: AppSettings) -> None:
    rig = build_rig(settings, zone="vpn")
    other_tenant = uuid4()
    rig.admin.world.tenant(other_tenant)
    rig.admin.world.names[rig.tenant_id] = ("acme", "Acme Corp")
    rig.admin.world.names[other_tenant] = ("globex", "Globex")
    app_slug = rig.sso.repo.app.slug

    # Publish manifest so the tenant admin can manage custom roles and grants
    rig.admin.world.versions[rig.sso.repo.app.app_id] = []
    from papita_unified_auth.application.registry_ports import ManifestVersionView  # noqa: PLC0415

    payload = manifest_payload()
    rig.admin.world.versions[rig.sso.repo.app.app_id].append(ManifestVersionView(1, "a" * 64, payload))

    ta_member = rig.admin.world.add_person(rig.tenant_id, email="ta@example.com", tenant_admin=True)
    ta_headers = rig.headers(
        operator=False,
        tenant_admin_for=frozenset({rig.tenant_id}),
        principal_id=ta_member.principal_id,
    )

    # /me identifies the actor as tenant_admin with strictly their administered tenant list
    me = rig.client.get(f"{ADMIN}/session/me", headers=ta_headers)
    assert me.status_code == 200
    assert me.json()["actor_type"] == "tenant_admin"
    assert me.json()["platform_operator"] is False
    assert me.json()["administered_tenant_ids"] == [str(rig.tenant_id)]

    # GET /tenants returns ONLY their administered tenant; GET other tenant is 403
    listed = rig.client.get(f"{ADMIN}/tenants", headers=ta_headers)
    assert listed.status_code == 200
    assert [t["tenant_id"] for t in listed.json()["items"]] == [str(rig.tenant_id)]
    assert rig.client.get(f"{ADMIN}/tenants/{rig.tenant_id}", headers=ta_headers).status_code == 200
    assert rig.client.get(f"{ADMIN}/tenants/{other_tenant}", headers=ta_headers).status_code == 403

    # Tenant admin can invite a member, set channel policy, define custom role, grant, and narrow subscription
    invited = rig.client.post(
        f"{ADMIN}/tenants/{rig.tenant_id}/invitations",
        json={"email": "vet@example.com", "display_name": "Vet"},
        headers={**ta_headers, **_idem()},
    )
    assert invited.status_code == 201
    member_id = invited.json()["membership_id"]

    pol = rig.client.put(
        f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app_slug}/members/{member_id}/channel-policy",
        json={"allowed_zones": ["vpn"], "require_mfa": True, "max_ticket_ttl_seconds": 300},
        headers={**ta_headers, **_idem()},
    )
    assert pol.status_code == 200

    role = rig.client.put(
        f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app_slug}/custom-roles/auditor",
        json={
            "display_name": "Auditor",
            "permissions": ["inventory:read"],
            "assignable_scope_types": [],
            "tenant_wide": True,
        },
        headers={**ta_headers, **_idem()},
    )
    assert role.status_code == 200

    granted = rig.client.post(
        f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app_slug}/grants",
        json={"membership_id": member_id, "role_code": "auditor"},
        headers={**ta_headers, **_idem()},
    )
    assert granted.status_code == 201

    # Can toggle/narrow existing subscription within platform ceiling, but CANNOT widen past ceiling
    narrowed = rig.client.put(
        f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app_slug}/subscription",
        json={"enabled": True, "zone_ceiling": ["vpn"]},
        headers={**ta_headers, **_idem()},
    )
    assert narrowed.status_code == 200
    widened = rig.client.put(
        f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app_slug}/subscription",
        json={"enabled": True, "zone_ceiling": ["public", "vpn"]},
        headers={**ta_headers, **_idem()},
    )
    assert widened.status_code == 403
    assert widened.json()["error"]["error_code"] == "ADMIN_FORBIDDEN"

    # Cannot self-demote or self-suspend as tenant_admin
    self_demote = rig.client.put(
        f"{ADMIN}/tenants/{rig.tenant_id}/memberships/{ta_member.membership_id}/tenant-admin",
        json={"tenant_admin": False},
        headers={**ta_headers, **_idem()},
    )
    assert self_demote.status_code == 403
    self_suspend = rig.client.put(
        f"{ADMIN}/tenants/{rig.tenant_id}/memberships/{ta_member.membership_id}/status",
        json={"status": "suspended"},
        headers={**ta_headers, **_idem()},
    )
    assert self_suspend.status_code == 403

    # Every cross-tenant and platform-wide endpoint returns 403
    forbidden_calls = [
        rig.client.get(f"{ADMIN}/tenants/{other_tenant}/members", headers=ta_headers),
        rig.client.post(
            f"{ADMIN}/tenants/{other_tenant}/invitations",
            json={"email": "x@example.com", "display_name": "X"},
            headers={**ta_headers, **_idem()},
        ),
        rig.client.post(
            f"{ADMIN}/tenants",
            json={"slug": "unauthorized", "display_name": "No"},
            headers={**ta_headers, **_idem()},
        ),
        rig.client.patch(
            f"{ADMIN}/tenants/{rig.tenant_id}",
            json={"display_name": "Renamed"},
            headers={**ta_headers, **_idem()},
        ),
        rig.client.get(f"{ADMIN}/apps", headers=ta_headers),
        rig.client.get(f"{ADMIN}/platform/audit-events", headers=ta_headers),
        rig.client.get(f"{ADMIN}/operators", headers=ta_headers),
        rig.client.put(
            f"{ADMIN}/principals/{ta_member.principal_id}/platform-operator",
            json={"platform_operator": True},
            headers={**ta_headers, **_idem()},
        ),
        rig.client.put(
            f"{ADMIN}/principals/{ta_member.principal_id}/status",
            json={"status": "disabled"},
            headers={**ta_headers, **_idem()},
        ),
        rig.client.post(
            f"{ADMIN}/principals/{ta_member.principal_id}/sign-out",
            headers={**ta_headers, **_idem()},
        ),
    ]
    for resp in forbidden_calls:
        assert resp.status_code == 403, resp.text

    # Audit trail records actor_type == "tenant_admin"
    audit = rig.client.get(f"{ADMIN}/tenants/{rig.tenant_id}/audit-events", headers=ta_headers)
    assert audit.status_code == 200
    assert any(item["actor_type"] == "tenant_admin" for item in audit.json()["items"])


def test_tenant_admin_manifest_reads_require_subscription(settings: AppSettings) -> None:
    from test_apps_routes import BODY  # noqa: PLC0415

    rig = build_rig(settings, zone="vpn")
    app_slug = rig.sso.repo.app.slug
    op_headers = rig.headers(operator=True)
    assert rig.client.post(f"{ADMIN}/apps", json=BODY, headers=op_headers).status_code == 201
    other_body = BODY | {
        "slug": "unsubscribed-app",
        "display_name": "Other App",
    }
    assert (
        rig.client.post(f"{ADMIN}/apps", json=other_body, headers=rig.headers(operator=True)).status_code
        == 201
    )

    ta_member = rig.admin.world.add_person(rig.tenant_id, email="ta@example.com", tenant_admin=True)
    ta_headers = rig.headers(
        operator=False,
        tenant_admin_for=frozenset({rig.tenant_id}),
        principal_id=ta_member.principal_id,
    )

    rig.apps.store.publish(
        "unsubscribed-app",
        manifest_payload(app_slug="unsubscribed-app", display_name="Other App"),
    )
    unsub_calls = (
        rig.client.get(f"{ADMIN}/apps/unsubscribed-app/manifest", headers=ta_headers),
        rig.client.get(f"{ADMIN}/apps/unsubscribed-app/manifests", headers=ta_headers),
        rig.client.get(f"{ADMIN}/apps/unsubscribed-app/manifests/1", headers=ta_headers),
        rig.client.get(
            f"{ADMIN}/apps/unsubscribed-app/manifests/diff?from_version=1&to_version=1",
            headers=ta_headers,
        ),
    )
    for resp in unsub_calls:
        assert resp.status_code == 403, resp.text
        assert resp.json()["error"]["error_code"] == "ADMIN_FORBIDDEN"

    # Subscribed app manifest reads succeed for the tenant_admin
    rig.apps.store.publish(app_slug, manifest_payload(app_slug=app_slug, display_name="Piggies"))
    assert rig.client.get(f"{ADMIN}/apps/{app_slug}/manifest", headers=ta_headers).status_code == 200
    assert rig.client.get(f"{ADMIN}/apps/{app_slug}/manifests", headers=ta_headers).status_code == 200
    assert rig.client.get(f"{ADMIN}/apps/{app_slug}/manifests/1", headers=ta_headers).status_code == 200
    assert (
        rig.client.get(
            f"{ADMIN}/apps/{app_slug}/manifests/diff?from_version=1&to_version=1",
            headers=ta_headers,
        ).status_code
        == 200
    )


def test_tenant_admin_requires_mfa_and_private_zone_and_can_sign_in_to_console(
    settings: AppSettings,
) -> None:
    # Console callback admits an MFA-verified tenant_admin even when platform_operator is False
    h = make_harness(mfa_verified=True)
    h.repo.platform_operator = False
    h.repo.administered_tenant_ids = frozenset({h.repo.tenant_id})
    from urllib.parse import parse_qs, urlsplit  # noqa: PLC0415

    url = h.start_operator.execute(return_path="/tenant", zone="vpn")
    state = parse_qs(urlsplit(url).query)["state"][0]
    outcome = h.complete.execute(server_state=state, upstream_code="code", zone="vpn")
    assert outcome.admin_session is True
    assert outcome.redirect_url == "/tenant"

    # Without MFA, tenant_admin is refused
    rig = build_rig(settings, zone="vpn")
    no_mfa = rig.headers(
        mfa=False,
        operator=False,
        tenant_admin_for=frozenset({rig.tenant_id}),
    )
    resp = rig.client.get(f"{ADMIN}/tenants/{rig.tenant_id}/members", headers=no_mfa)
    assert resp.status_code == 403
    assert resp.json()["error"]["error_code"] == "MFA_REQUIRED_FOR_ZONE"


# --- 2. Grant sync-status read model ----------------------------------------------------------


def test_sync_status_reports_revision_pending_age_and_sanitized_error_class(
    settings: AppSettings,
) -> None:
    rig = build_rig(settings)
    app = rig.sso.repo.app
    url = f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app.slug}/sync-status"

    # Initially 0 pending
    initial = rig.client.get(url, headers=rig.headers())
    assert initial.status_code == 200 and initial.headers["cache-control"] == "no-store"
    assert initial.json() == {
        "app_slug": app.slug,
        "last_sync_revision": 0,
        "pending_outbox_count": 0,
        "oldest_pending_age_seconds": None,
        "last_delivery_error_class": None,
    }

    # Add pending and failed outbox rows (including another tenant's row that must not bleed in)
    other_tenant = uuid4()
    rig.admin.world.outbox.extend(
        [
            OutboxRow(
                tenant_id=rig.tenant_id,
                app_id=app.app_id,
                payload={"secret": "must-not-leak"},
                status="pending",
                created_at=NOW - timedelta(seconds=125),
                last_error=None,
            ),
            OutboxRow(
                tenant_id=rig.tenant_id,
                app_id=app.app_id,
                payload={"secret": "must-not-leak-2"},
                status="pending",
                created_at=NOW - timedelta(seconds=30),
                last_error="GrantSyncDeliveryError: delivery failed: ConnectTimeout https://internal.hook/secret",
            ),
            OutboxRow(
                tenant_id=other_tenant,
                app_id=app.app_id,
                payload={},
                status="pending",
                created_at=NOW - timedelta(seconds=999),
                last_error="GrantSyncDeliveryError: the application answered 500",
            ),
        ]
    )

    after_fail = rig.client.get(url, headers=rig.headers())
    assert after_fail.status_code == 200
    body = after_fail.json()
    assert body["pending_outbox_count"] == 2
    assert body["oldest_pending_age_seconds"] == 125
    assert body["last_delivery_error_class"] == "ConnectTimeout"
    assert "internal.hook" not in after_fail.text and "must-not-leak" not in after_fail.text

    # Mark rows sent -> pending drops to 0 and error clears
    for row in rig.admin.world.outbox:
        if row.tenant_id == rig.tenant_id:
            row.status = "sent"
            row.last_error = None
    recovered = rig.client.get(url, headers=rig.headers())
    assert recovered.json()["pending_outbox_count"] == 0
    assert recovered.json()["oldest_pending_age_seconds"] is None
    assert recovered.json()["last_delivery_error_class"] is None


# --- 3. Principal MFA enrollment & linked identities ------------------------------------------


def test_members_and_principal_reads_expose_mfa_and_identities_and_tolerate_directory_outage(
    settings: AppSettings, caplog: pytest.LogCaptureFixture
) -> None:
    rig = build_rig(settings)
    enrolled = rig.admin.world.add_person(rig.tenant_id, email="alice@example.com")
    unenrolled = rig.admin.world.add_person(rig.tenant_id, email="bob@example.com")
    sub_alice = rig.admin.world.identities[enrolled.principal_id][0].subject
    sub_bob = rig.admin.world.identities[unenrolled.principal_id][0].subject
    rig.admin.directory.mfa_by_subject[sub_alice] = True
    rig.admin.directory.mfa_by_subject[sub_bob] = False

    with caplog.at_level(logging.INFO):
        members = rig.client.get(f"{ADMIN}/tenants/{rig.tenant_id}/members", headers=rig.headers())
        detail = rig.client.get(f"{ADMIN}/principals/{enrolled.principal_id}", headers=rig.headers())

    assert members.status_code == 200
    items = members.json()["items"]
    assert [i["mfa_status"] for i in items] == ["enrolled", "not_enrolled"]
    assert items[0]["linked_identities"][0]["provider"] == "cognito"
    assert "subject" not in items[0]["linked_identities"][0]
    assert sub_alice not in members.text and sub_bob not in members.text

    assert detail.status_code == 200
    assert detail.json()["mfa_status"] == "enrolled"
    assert sub_alice not in detail.text
    for record in caplog.records:
        assert sub_alice not in record.getMessage()

    # Directory outage degrades mfa_status to "unknown" without failing the principals view
    rig.admin.directory.fail_with = directory_down()
    degraded = rig.client.get(f"{ADMIN}/tenants/{rig.tenant_id}/members", headers=rig.headers())
    assert degraded.status_code == 200
    assert [i["mfa_status"] for i in degraded.json()["items"]] == ["unknown", "unknown"]

    degraded_one = rig.client.get(f"{ADMIN}/principals/{enrolled.principal_id}", headers=rig.headers())
    assert degraded_one.status_code == 200
    assert degraded_one.json()["mfa_status"] == "unknown"


# --- 4. Dedicated admin session TTL & separate login rate limiter -----------------------------


def test_operator_sessions_expire_on_admin_lifetime_while_app_sessions_remain_live() -> None:
    now = [1_000_000.0]

    def clock() -> float:
        return now[0]

    # Use a real Lua-capable stub or test RedisBrokerSessionStore routing between two stores
    class _TimedStore:
        def __init__(self, idle: float, absolute: float) -> None:
            self.idle = idle
            self.absolute = absolute
            self.rows: dict[str, tuple[str, str, dict[str, object], float, float]] = {}

        def create(self, principal_id: str, tenant_id: str, metadata: dict[str, object]) -> str:
            sid = secrets.token_urlsafe(32)
            self.rows[sid] = (principal_id, tenant_id, metadata, now[0], now[0])
            return sid

        def touch(self, sid: str) -> object | None:
            row = self.rows.get(sid)
            if row is None:
                return None
            principal_id, tenant_id, metadata, created, seen = row
            if now[0] - seen >= self.idle or now[0] - created >= self.absolute:
                self.rows.pop(sid, None)
                return None
            self.rows[sid] = (principal_id, tenant_id, metadata, created, now[0])
            from types import SimpleNamespace  # noqa: PLC0415

            return SimpleNamespace(principal_id=principal_id, tenant_id=tenant_id, metadata=metadata)

        def revoke(self, sid: str) -> bool:
            return self.rows.pop(sid, None) is not None

        def revoke_all(self, principal_id: str) -> int:
            gone = [k for k, v in self.rows.items() if v[0] == principal_id]
            for k in gone:
                del self.rows[k]
            return len(gone)

    sso_store = _TimedStore(idle=3600, absolute=28800)
    admin_store = _TimedStore(idle=900, absolute=7200)
    sessions = RedisBrokerSessionStore(
        sso_store,  # type: ignore[arg-type]
        admin_store=admin_store,  # type: ignore[arg-type]
    )
    pid, tid = uuid4(), uuid4()
    app_sid = sessions.create(principal_id=pid, tenant_id=tid, mfa_verified=True, admin_session=False)
    op_sid = sessions.create(principal_id=pid, tenant_id=tid, mfa_verified=True, admin_session=True)

    now[0] += 901
    assert sessions.get_active(op_sid) is None
    assert sessions.get_active(app_sid) is not None


def test_exhausting_operator_login_rate_limiter_does_not_block_app_sso_authorize(
    settings: AppSettings,
) -> None:
    from dataclasses import replace  # noqa: PLC0415

    from papita.redis import RateLimitDecision  # noqa: PLC0415

    from papita_unified_auth.domain.sso import pkce_s256_challenge  # noqa: PLC0415
    from sso_fakes import APP_SLUG, REDIRECT_URI, TENANT_SLUG, client_state, client_verifier  # noqa: PLC0415

    class _ExhaustedLimiter:
        def hit(self, key: str) -> RateLimitDecision:
            return RateLimitDecision(allowed=False, remaining=0, retry_after_seconds=60)

    rig = build_rig(settings, zone="vpn")
    rig.app.state.sso = replace(
        make_services(rig.sso),
        operator_login_limiter=_ExhaustedLimiter(),  # type: ignore[arg-type]
    )

    op_resp = rig.client.get(f"{ADMIN}/session/login", follow_redirects=False)
    assert op_resp.status_code == 429

    app_resp = rig.client.get(
        "/api/v1/sso/authorize",
        params={
            "client_id": APP_SLUG,
            "tenant": TENANT_SLUG,
            "redirect_uri": REDIRECT_URI,
            "state": client_state(),
            "code_challenge": pkce_s256_challenge(client_verifier()),
            "code_challenge_method": "S256",
        },
        follow_redirects=False,
    )
    assert app_resp.status_code == 302


# --- 5. Operator management, last-operator guard & LAN break-glass ----------------------------


def test_operator_promotion_demotion_session_revocation_and_last_operator_guard(
    settings: AppSettings,
) -> None:
    rig = build_rig(settings, zone="vpn")
    op1 = rig.admin.world.add_person(rig.tenant_id, email="op1@example.com", platform_operator=True)
    candidate = rig.admin.world.add_person(rig.tenant_id, email="op2@example.com", platform_operator=False)
    op1_headers = rig.headers(operator=True, principal_id=op1.principal_id)

    # Cannot demote or disable the sole active platform operator
    demote_sole = rig.client.put(
        f"{ADMIN}/principals/{op1.principal_id}/platform-operator",
        json={"platform_operator": False},
        headers={**op1_headers, **_idem()},
    )
    assert demote_sole.status_code == 409
    assert demote_sole.json()["error"]["error_code"] == "LAST_OPERATOR_PROTECTED"

    disable_sole = rig.client.put(
        f"{ADMIN}/principals/{op1.principal_id}/status",
        json={"status": "disabled"},
        headers={**op1_headers, **_idem()},
    )
    assert disable_sole.status_code == 409
    assert disable_sole.json()["error"]["error_code"] == "LAST_OPERATOR_PROTECTED"

    # Promote candidate -> now two operators exist
    promoted = rig.client.put(
        f"{ADMIN}/principals/{candidate.principal_id}/platform-operator",
        json={"platform_operator": True},
        headers={**op1_headers, **_idem()},
    )
    assert promoted.status_code == 200 and promoted.json()["changed"] is True
    rig.admins.operators.add(candidate.principal_id)

    operators = rig.client.get(f"{ADMIN}/operators", headers=op1_headers)
    assert [o["email"] for o in operators.json()["items"]] == ["op1@example.com", "op2@example.com"]

    # Candidate opens a live console session, then gets demoted -> session is revoked immediately
    op2_headers = rig.headers(operator=True, principal_id=candidate.principal_id)
    assert rig.client.get(f"{ADMIN}/session/me", headers=op2_headers).status_code == 200

    demoted = rig.client.put(
        f"{ADMIN}/principals/{candidate.principal_id}/platform-operator",
        json={"platform_operator": False},
        headers={**op1_headers, **_idem()},
    )
    assert demoted.status_code == 200
    assert demoted.json()["sessions_revoked"] >= 1
    rig.admins.operators.discard(candidate.principal_id)

    # Demoted operator's session is dead immediately (401)
    assert rig.client.get(f"{ADMIN}/session/me", headers=op2_headers).status_code == 401

    # Platform audit trail captured both promotion and demotion
    platform_audit = rig.client.get(f"{ADMIN}/platform/audit-events", headers=op1_headers)
    actions = [e["action"] for e in platform_audit.json()["items"]]
    assert "operator.promoted" in actions and "operator.demoted" in actions


def test_lan_only_break_glass_recovery_flow_and_single_use_ticket(settings: AppSettings) -> None:
    # RedisBreakGlassTicketStore hashes the ticket and consumes it atomically once
    fake_redis = FakeRedis()
    store = RedisBreakGlassTicketStore(fake_redis, KeyBuilder("papita-unified-auth", "ci"))
    pid = uuid4()
    raw_ticket = store.issue(principal_id=pid, ttl_seconds=300)
    assert not any(raw_ticket in k for k in fake_redis.data)
    consumed = store.consume_once(raw_ticket)
    assert consumed is not None and consumed.principal_id == pid
    assert store.consume_once(raw_ticket) is None

    # Over HTTP: refused on vpn, accepted once on lan (even when app.state.sso is None during WAN outages)
    rig = build_rig(settings, zone="vpn")
    rig.sso.repo.platform_operator = True
    rig.admins.operators.add(rig.sso.repo.principal_id)
    rig.admin.world.principals[rig.sso.repo.principal_id] = (
        rig.admin.world.add_person(rig.tenant_id, email="emergency@example.com", platform_operator=True)
        and rig.admin.world.principals[rig.sso.repo.principal_id]
        if rig.sso.repo.principal_id in rig.admin.world.principals
        else __import__(
            "papita_unified_auth.application.admin_ports", fromlist=["PrincipalRecord"]
        ).PrincipalRecord(
            rig.sso.repo.principal_id,
            "emergency@example.com",
            "Emergency Ops",
            "active",
            platform_operator=True,
        )
    )
    ticket = rig.sso.break_glass_tickets.issue(principal_id=rig.sso.repo.principal_id)

    # Refused from vpn (403) without burning the ticket
    vpn_attempt = rig.client.post(
        f"{ADMIN}/session/break-glass",
        json={"ticket": ticket},
        headers=_idem(),
    )
    assert vpn_attempt.status_code == 403

    # Simulate SSO broker completely unconfigured / Cognito unreachable
    rig.app.state.sso = None
    rig.app.dependency_overrides[access_zone] = lambda: "lan"

    lan_ok = rig.client.post(
        f"{ADMIN}/session/break-glass",
        json={"ticket": ticket},
        headers=_idem(),
    )
    assert lan_ok.status_code == 200
    assert lan_ok.json()["email"] == "emergency@example.com"
    assert SESSION_COOKIE in lan_ok.headers["set-cookie"]

    # Replay of the same ticket fails with 401
    replay = rig.client.post(
        f"{ADMIN}/session/break-glass",
        json={"ticket": ticket},
        headers=_idem(),
    )
    assert replay.status_code == 401
    assert replay.json()["error"]["error_code"] == "BREAK_GLASS_TICKET_INVALID"

    # And the issued break-glass session works against admin routes while sso is None
    cookie_val = lan_ok.cookies.get(SESSION_COOKIE)
    me = rig.client.get(
        f"{ADMIN}/session/me",
        headers={"Cookie": f"{SESSION_COOKIE}={cookie_val}"},
    )
    assert me.status_code == 200
    assert me.json()["platform_operator"] is True


def test_cli_revoke_operator_and_break_glass_ticket_commands(
    monkeypatch: pytest.MonkeyPatch, settings: AppSettings, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("papita_unified_auth.settings.get_settings", lambda: settings)
    pid = uuid4()

    class _DummyClient:
        def close(self) -> None:
            pass

    class _DummySessions:
        def revoke_all(self, principal_id: object) -> int:
            return 2

    monkeypatch.setattr("redis.Redis.from_url", lambda *_a, **_kw: _DummyClient())
    monkeypatch.setattr(
        "papita_unified_auth.infrastructure.bootstrap.revoke_operator",
        lambda *_a, **_kw: (pid, True),
    )
    monkeypatch.setattr(
        "papita_unified_auth.infrastructure.wiring.build_broker_sessions",
        lambda *_a, **_kw: _DummySessions(),
    )
    assert main(["revoke-operator", "--email", "ops@example.com"]) == 0
    out = capsys.readouterr().out
    assert str(pid) in out and "sessions_revoked=2" in out

    monkeypatch.setattr(
        "papita_unified_auth.infrastructure.bootstrap.prepare_break_glass_operator",
        lambda *_a, **_kw: pid,
    )
    monkeypatch.setattr(
        "papita_unified_auth.infrastructure.redis_sso.RedisBreakGlassTicketStore.issue",
        lambda *_a, **_kw: "bg-ticket-token-value-123456",
    )
    assert main(["break-glass-ticket", "--email", "ops@example.com", "--ttl-seconds", "180"]) == 0
    bg_out = capsys.readouterr().out
    assert "bg-ticket-token-value-123456" in bg_out

    # Use-case level check for non-LAN rejection on RedeemBreakGlassTicket
    h = make_harness()
    h.repo.platform_operator = True
    t = h.break_glass_tickets.issue(principal_id=h.repo.principal_id)
    with pytest.raises(ChannelZoneDeniedError):
        h.redeem_break_glass.execute(ticket=t, zone="vpn")
    assert h.redeem_break_glass.execute(ticket=t, zone="lan")
    with pytest.raises(BreakGlassTicketInvalidError):
        h.redeem_break_glass.execute(ticket=t, zone="lan")
