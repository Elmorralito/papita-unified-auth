"""HTTP surface of access administration, driven through the real app over in-memory doubles."""

from __future__ import annotations

from dataclasses import dataclass, field, replace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from papita.testing.routes import iter_api_routes
from papita.web.dependencies import access_zone

from admin_fakes import AdminRig, directory_down, make_admin_rig
from app_admin_fakes import AppAdminRig, make_app_admin_rig
from papita_unified_auth.application.access_views import (
    ReadAccessState,
    ReadMembers,
    ReadPrincipalDetail,
)
from papita_unified_auth.application.admin import (
    InviteMember,
    QueryAuditEvents,
    ReadChannelPolicies,
    SetChannelPolicy,
    SetMembershipStatus,
    SetPrincipalStatus,
    SetTenantAdmin,
    SignOutPrincipal,
)
from papita_unified_auth.application.app_admin import (
    ReadApps,
    ReadManifests,
    RegisterApp,
    RotateCredential,
    SetAppStatus,
    UpdateApp,
)
from papita_unified_auth.application.operator import (
    ListPlatformOperators,
    ReadOperator,
    SetPlatformOperator,
)
from papita_unified_auth.application.registry import (
    DeactivateCustomRole,
    DefineCustomRole,
    GetGrantsSnapshot,
    GrantRole,
    PublishAppManifest,
    RegistryContext,
    RevokeGrant,
    SyncScopeInstances,
)
from papita_unified_auth.application.tenancy import (
    CreateTenant,
    ReadSubscriptions,
    ReadTenants,
    SetSubscription,
    UpdateTenant,
)
from papita_unified_auth.infrastructure.wiring import AdminServices, RegistryServices
from papita_unified_auth.presentation.app import build_app
from papita_unified_auth.presentation.sso_router import SESSION_COOKIE
from papita_unified_auth.settings import AppSettings
from registry_fakes import FakeManifestStore
from sso_fakes import AllowAllLimiter, Harness, make_harness, make_services


class FakeAdmins:
    """Operator and delegated tenant-admin directory double."""

    def __init__(self) -> None:
        self.operators: set[UUID] = set()
        self.tenant_admins: dict[UUID, set[UUID]] = {}

    def is_platform_operator(self, principal_id: UUID) -> bool:
        return principal_id in self.operators

    def administered_tenant_ids(self, principal_id: UUID) -> frozenset[UUID]:
        return frozenset(self.tenant_admins.get(principal_id, set()))


@dataclass
class Rig:
    """The app under test plus the doubles to steer it."""

    app: FastAPI
    client: TestClient
    sso: Harness
    admin: AdminRig
    admins: FakeAdmins
    apps: AppAdminRig = field(default_factory=make_app_admin_rig)

    @property
    def tenant_id(self) -> UUID:
        return self.admin.tenant_id

    def headers(
        self,
        *,
        mfa: bool = True,
        operator: bool = True,
        tenant_admin_for: frozenset[UUID] = frozenset(),
        principal_id: UUID | None = None,
        key: bool = True,
    ) -> dict[str, str]:
        actor_id = principal_id or uuid4()
        if operator:
            self.admins.operators.add(actor_id)
        if tenant_admin_for:
            self.admins.tenant_admins.setdefault(actor_id, set()).update(tenant_admin_for)
        session_id = self.sso.sessions.create(
            principal_id=actor_id,
            tenant_id=self.tenant_id,
            mfa_verified=mfa,
            admin_session=True,
        )
        headers = {"Cookie": f"{SESSION_COOKIE}={session_id}"}
        if key:
            headers["Idempotency-Key"] = str(uuid4())
        return headers


def _build(settings: AppSettings, zone: str = "vpn", *, with_directory: bool = True) -> Rig:
    app = build_app(settings)
    sso = make_harness(mfa_verified=True)
    admin = make_admin_rig(with_directory=with_directory)
    admin.context = replace(admin.context, sessions=sso.sessions)  # type: ignore[arg-type]
    admin.world.tenant(admin.tenant_id).subscriptions.pop(admin.app_id)  # the harness app replaces it
    admin.world.subscribe_app(
        admin.tenant_id, sso.repo.app.app_id, sso.repo.app.slug, ceiling=frozenset({"public", "vpn"})
    )
    registry_context = RegistryContext(
        FakeManifestStore(admin.world),
        admin.store,  # type: ignore[arg-type]
        admin.clock,
    )
    admins = FakeAdmins()
    app.state.sso = make_services(sso)
    app.state.registry = RegistryServices(
        repository=sso.repo,  # type: ignore[arg-type]
        admins=admins,
        publish=PublishAppManifest(registry_context),
        sync_scopes=SyncScopeInstances(registry_context),
        snapshot=GetGrantsSnapshot(registry_context),
        grant=GrantRole(registry_context),
        revoke=RevokeGrant(registry_context),
        define_role=DefineCustomRole(registry_context),
        deactivate_role=DeactivateCustomRole(registry_context),
        machine_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
    )
    context = admin.context
    apps = make_app_admin_rig()
    app.state.admin = AdminServices(
        set_channel_policy=SetChannelPolicy(context),
        read_channel_policies=ReadChannelPolicies(context),
        audit=QueryAuditEvents(context),
        invite=InviteMember(context),
        membership_status=SetMembershipStatus(context),
        tenant_admin=SetTenantAdmin(context),
        principal_status=SetPrincipalStatus(context),
        sign_out=SignOutPrincipal(context),
        read_tenants=ReadTenants(context),
        create_tenant=CreateTenant(context),
        update_tenant=UpdateTenant(context),
        read_subscriptions=ReadSubscriptions(context),
        set_subscription=SetSubscription(context),
        read_operator=ReadOperator(context),
        list_operators=ListPlatformOperators(context),
        set_operator=SetPlatformOperator(context),
        read_principal=ReadPrincipalDetail(context),
        read_members=ReadMembers(context),
        read_access=ReadAccessState(context),
        read_apps=ReadApps(apps.context),
        register_app=RegisterApp(apps.context),
        update_app=UpdateApp(apps.context),
        set_app_status=SetAppStatus(apps.context),
        rotate_credential=RotateCredential(apps.context),
        read_manifests=ReadManifests(apps.context),
        sessions=sso.sessions,
        operator_login_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
        break_glass_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
        redeem_break_glass=sso.redeem_break_glass,
        admin_session_cookie_max_age=900,
    )
    app.dependency_overrides[access_zone] = lambda: zone
    return Rig(app, TestClient(app), sso, admin, admins, apps)


@pytest.fixture
def rig(settings: AppSettings) -> Rig:
    return _build(settings)


def _policy_url(rig: Rig, membership_id: UUID) -> str:
    app = f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{rig.sso.repo.app.slug}"
    return f"{app}/members/{membership_id}/channel-policy"


def _member(rig: Rig, **kwargs: Any) -> Any:
    return rig.admin.world.add_person(rig.tenant_id, **kwargs)


# --- who may call -----------------------------------------------------------------------------


def test_administration_is_closed_to_the_public_zone(settings: AppSettings) -> None:
    rig = _build(settings, zone="public")

    response = rig.client.get(f"/api/v1/admin/tenants/{rig.tenant_id}/audit-events", headers=rig.headers())

    assert response.status_code == 403


def test_every_route_needs_a_live_mfa_session_of_a_platform_operator(rig: Rig) -> None:
    url = f"/api/v1/admin/tenants/{rig.tenant_id}/audit-events"

    anonymous = rig.client.get(url)
    no_mfa = rig.client.get(url, headers=rig.headers(mfa=False))
    not_operator = rig.client.get(url, headers=rig.headers(operator=False))
    allowed = rig.client.get(url, headers=rig.headers())

    assert anonymous.status_code == 401
    assert no_mfa.status_code == 403 and not_operator.status_code == 403
    assert allowed.status_code == 200 and allowed.headers["cache-control"] == "no-store"


def test_unsafe_routes_demand_an_idempotency_key(rig: Rig) -> None:
    member = _member(rig)
    headers = rig.headers(key=False)

    for method, url, body in (
        ("PUT", _policy_url(rig, member.membership_id), {"allowed_zones": ["vpn"]}),
        (
            "POST",
            f"/api/v1/admin/tenants/{rig.tenant_id}/invitations",
            {"email": "a@example.com", "display_name": "A"},
        ),
        (
            "PUT",
            f"/api/v1/admin/tenants/{rig.tenant_id}/memberships/{member.membership_id}/status",
            {"status": "suspended"},
        ),
        ("PUT", f"/api/v1/admin/principals/{member.principal_id}/status", {"status": "disabled"}),
        ("POST", f"/api/v1/admin/principals/{member.principal_id}/sign-out", None),
        ("POST", "/api/v1/admin/tenants", {"slug": "initech", "display_name": "Initech"}),
        ("PATCH", f"/api/v1/admin/tenants/{rig.tenant_id}", {"status": "suspended"}),
        (
            "PUT",
            f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{rig.sso.repo.app.slug}/subscription",
            {"enabled": False},
        ),
        ("POST", "/api/v1/admin/apps", {"slug": "x", "display_name": "X", "allowed_zones": ["vpn"]}),
        ("PATCH", "/api/v1/admin/apps/piggies", {"display_name": "Y"}),
        ("PUT", "/api/v1/admin/apps/piggies/status", {"status": "disabled"}),
        ("POST", "/api/v1/admin/apps/piggies/credential/rotate", None),
    ):
        response = rig.client.request(method, url, json=body, headers=headers)
        assert response.status_code == 428, url


def test_the_administration_routes_exist_under_the_admin_prefix_only(rig: Rig) -> None:
    paths = {path for path, _route, _deps in iter_api_routes(rig.app.routes)}

    assert "/api/v1/admin/tenants/{tenant_id}/audit-events" in paths
    assert "/api/v1/admin/tenants/{tenant_id}/invitations" in paths
    assert not any("channel-polic" in path and not path.startswith("/api/v1/admin") for path in paths)


def test_a_missing_service_bundle_answers_503(rig: Rig) -> None:
    rig.app.state.admin = None

    response = rig.client.get(f"/api/v1/admin/tenants/{rig.tenant_id}/audit-events", headers=rig.headers())

    assert response.status_code == 503


# --- channel policies -------------------------------------------------------------------------


def test_a_channel_policy_is_set_read_back_and_listed(rig: Rig) -> None:
    member = _member(rig)
    url = _policy_url(rig, member.membership_id)

    put = rig.client.put(
        url,
        json={"allowed_zones": ["vpn"], "require_mfa": True, "max_ticket_ttl_seconds": 300},
        headers=rig.headers(),
    )
    got = rig.client.get(url, headers=rig.headers())
    listed = rig.client.get(
        f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{rig.sso.repo.app.slug}/channel-policies",
        headers=rig.headers(),
    )

    assert put.status_code == 200 and got.status_code == 200
    expected = {
        "membership_id": str(member.membership_id),
        "allowed_zones": ["vpn"],
        "require_mfa": True,
        "max_ticket_ttl_seconds": 300,
    }
    assert got.json() == expected and listed.json() == {"items": [expected]}


def test_a_policy_above_the_ceiling_is_a_domain_error_and_bad_shapes_are_validation_errors(rig: Rig) -> None:
    member = _member(rig)
    url = _policy_url(rig, member.membership_id)

    above = rig.client.put(url, json={"allowed_zones": ["lan"]}, headers=rig.headers())
    short_ttl = rig.client.put(
        url, json={"allowed_zones": ["vpn"], "max_ticket_ttl_seconds": 5}, headers=rig.headers()
    )
    unknown_zone = rig.client.put(url, json={"allowed_zones": ["moon"]}, headers=rig.headers())
    extra = rig.client.put(url, json={"allowed_zones": ["vpn"], "admin": True}, headers=rig.headers())
    empty = rig.client.put(url, json={"allowed_zones": []}, headers=rig.headers())

    assert above.status_code == 422 and above.json()["error"]["error_code"] == "CHANNEL_POLICY_INVALID"
    assert {short_ttl.status_code, unknown_zone.status_code, extra.status_code, empty.status_code} == {422}


def test_unknown_members_policies_and_apps_are_not_found(rig: Rig) -> None:
    member = _member(rig)

    no_policy = rig.client.get(_policy_url(rig, member.membership_id), headers=rig.headers())
    ghost = rig.client.put(_policy_url(rig, uuid4()), json={"allowed_zones": ["vpn"]}, headers=rig.headers())
    bad_app = rig.client.get(
        f"/api/v1/admin/tenants/{rig.tenant_id}/apps/nope/channel-policies", headers=rig.headers()
    )

    assert no_policy.status_code == 404 and ghost.status_code == 404 and bad_app.status_code == 404
    assert no_policy.json()["error"]["error_code"] == "NOT_FOUND"


# --- audit explorer ---------------------------------------------------------------------------


def test_the_audit_explorer_pages_with_an_opaque_cursor_and_filters(rig: Rig) -> None:
    member = _member(rig)
    url = _policy_url(rig, member.membership_id)
    for _ in range(3):
        rig.admin.clock.advance(seconds=1)
        assert rig.client.put(url, json={"allowed_zones": ["vpn"]}, headers=rig.headers()).status_code == 200
    base = f"/api/v1/admin/tenants/{rig.tenant_id}/audit-events"

    first = rig.client.get(f"{base}?limit=2", headers=rig.headers()).json()
    second = rig.client.get(f"{base}?limit=2&cursor={first['next_cursor']}", headers=rig.headers()).json()
    filtered = rig.client.get(f"{base}?action=channel_policy.set&zone=vpn", headers=rig.headers()).json()

    assert len(first["items"]) == 2 and first["next_cursor"]
    assert len(second["items"]) == 1 and second["next_cursor"] is None
    assert len({e["event_id"] for e in first["items"] + second["items"]}) == 3
    assert filtered["items"] == []  # no event was recorded for the vpn zone
    event = first["items"][0]
    assert event["action"] == "channel_policy.set" and event["metadata"]["app"] == "piggies"


@pytest.mark.parametrize(
    "query",
    [
        "cursor=garbage",
        "limit=0",
        "limit=201",
        "zone=moon",
        "since=yesterday",
        "action=Has Space",
        "target_type=UP",
    ],
)
def test_bad_audit_queries_are_rejected_without_echoing_input(rig: Rig, query: str) -> None:
    response = rig.client.get(
        f"/api/v1/admin/tenants/{rig.tenant_id}/audit-events?{query}", headers=rig.headers()
    )

    assert response.status_code in {400, 422}
    assert "garbage" not in response.text.replace("cursor", "")


def test_a_cursor_from_another_tenant_is_refused(rig: Rig) -> None:
    member = _member(rig)
    url = _policy_url(rig, member.membership_id)
    for _ in range(2):
        rig.client.put(url, json={"allowed_zones": ["vpn"]}, headers=rig.headers())
    first = rig.client.get(
        f"/api/v1/admin/tenants/{rig.tenant_id}/audit-events?limit=1", headers=rig.headers()
    ).json()

    stolen = rig.client.get(
        f"/api/v1/admin/tenants/{uuid4()}/audit-events?limit=1&cursor={first['next_cursor']}",
        headers=rig.headers(),
    )

    assert stolen.status_code == 400


# --- invitations and lifecycle ----------------------------------------------------------------


def _invite(rig: Rig, **body: Any) -> Any:
    payload = {"email": "new.person@example.com", "display_name": "New Person", **body}
    return rig.client.post(
        f"/api/v1/admin/tenants/{rig.tenant_id}/invitations", json=payload, headers=rig.headers()
    )


def test_an_invitation_is_created_once_then_returned_unchanged(rig: Rig) -> None:
    first = _invite(rig)
    again = _invite(rig)

    assert first.status_code == 201 and again.status_code == 200
    assert first.json()["created_principal"] is True and first.json()["membership_status"] == "invited"
    assert again.json()["membership_id"] == first.json()["membership_id"]
    assert again.json()["created_membership"] is False
    assert [call for call in rig.admin.directory.calls if call[0] == "invite"] == [
        ("invite", "new.person@example.com")
    ]


def test_invitation_failures_map_to_stable_error_codes(rig: Rig) -> None:
    bad_email = _invite(rig, email="nope")
    external = _invite(rig, kind="external_client")
    rig.admin.directory.fail_with = directory_down()
    down = _invite(rig)

    assert bad_email.status_code == 422 and bad_email.json()["error"]["error_code"] == "INVALID_INVITATION"
    assert external.status_code == 422 and external.json()["error"]["error_code"] == "INVALID_INVITATION"
    assert down.status_code == 502 and down.json()["error"]["error_code"] == "DIRECTORY_UNAVAILABLE"
    assert "ServiceUnavailable" not in down.text


def test_inviting_without_a_directory_is_a_503(settings: AppSettings) -> None:
    rig = _build(settings, with_directory=False)

    response = _invite(rig)

    assert (
        response.status_code == 503 and response.json()["error"]["error_code"] == "DIRECTORY_NOT_CONFIGURED"
    )


def test_suspending_a_member_over_http_ends_their_sessions_and_reports_notified_apps(rig: Rig) -> None:
    member = _member(rig)
    rig.sso.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True)
    url = f"/api/v1/admin/tenants/{rig.tenant_id}/memberships/{member.membership_id}/status"

    response = rig.client.put(url, json={"status": "suspended"}, headers=rig.headers())
    refused = rig.client.put(url, json={"status": "active"}, headers=rig.headers())
    revoked = rig.client.put(url, json={"status": "revoked"}, headers=rig.headers())
    terminal = rig.client.put(url, json={"status": "active"}, headers=rig.headers())
    invalid = rig.client.put(url, json={"status": "invited"}, headers=rig.headers())

    assert response.status_code == 200
    assert response.json() == {
        "membership_id": str(member.membership_id),
        "status": "suspended",
        "changed": True,
        "apps_notified": 1,
    }
    assert all(r.principal_id != member.principal_id for r in rig.sso.sessions.items.values())
    assert refused.status_code == 200 and revoked.status_code == 200  # suspended -> active -> revoked
    assert terminal.status_code == 409
    assert terminal.json()["error"]["error_code"] == "INVALID_STATUS_TRANSITION"
    assert invalid.status_code == 422


def test_disabling_and_signing_out_a_person_over_http(rig: Rig) -> None:
    member = _member(rig)
    rig.sso.sessions.create(principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True)

    signed_out = rig.client.post(
        f"/api/v1/admin/principals/{member.principal_id}/sign-out", headers=rig.headers()
    )
    disabled = rig.client.put(
        f"/api/v1/admin/principals/{member.principal_id}/status",
        json={"status": "disabled"},
        headers=rig.headers(),
    )
    ghost = rig.client.put(
        f"/api/v1/admin/principals/{uuid4()}/status", json={"status": "disabled"}, headers=rig.headers()
    )

    assert signed_out.status_code == 200 and signed_out.json() == {"sessions_revoked": 1}
    assert disabled.status_code == 200
    assert disabled.json()["status"] == "disabled" and disabled.json()["tenants_notified"] == 1
    assert ghost.status_code == 404


def test_a_directory_outage_while_disabling_is_a_retryable_502_after_local_lockout(rig: Rig) -> None:
    member = _member(rig)
    rig.admin.directory.fail_with = directory_down()

    response = rig.client.put(
        f"/api/v1/admin/principals/{member.principal_id}/status",
        json={"status": "disabled"},
        headers=rig.headers(),
    )

    assert response.status_code == 502
    assert rig.admin.world.principals[member.principal_id].status == "disabled"


# --- tenants and subscriptions ----------------------------------------------------------------


def test_a_tenant_is_created_listed_read_renamed_and_suspended(rig: Rig) -> None:
    created = rig.client.post(
        "/api/v1/admin/tenants", json={"slug": "Initech", "display_name": "Initech"}, headers=rig.headers()
    )
    tenant_id = created.json()["tenant_id"]

    listed = rig.client.get("/api/v1/admin/tenants", headers=rig.headers())
    one = rig.client.get(f"/api/v1/admin/tenants/{tenant_id}", headers=rig.headers())
    renamed = rig.client.patch(
        f"/api/v1/admin/tenants/{tenant_id}", json={"display_name": "Initech Ltd"}, headers=rig.headers()
    )
    suspended = rig.client.patch(
        f"/api/v1/admin/tenants/{tenant_id}", json={"status": "suspended"}, headers=rig.headers()
    )

    assert created.status_code == 201
    assert created.json() == {
        "tenant_id": tenant_id,
        "slug": "initech",
        "display_name": "Initech",
        "status": "active",
    }
    assert "initech" in [item["slug"] for item in listed.json()["items"]]
    assert listed.headers["cache-control"] == "no-store" and one.json()["slug"] == "initech"
    assert renamed.json()["display_name"] == "Initech Ltd" and renamed.json()["status"] == "active"
    assert suspended.json()["status"] == "suspended" and suspended.json()["display_name"] == "Initech Ltd"


def test_tenant_errors_map_to_stable_codes_without_echoing_input(rig: Rig) -> None:
    rig.client.post(
        "/api/v1/admin/tenants", json={"slug": "initech", "display_name": "I"}, headers=rig.headers()
    )

    taken = rig.client.post(
        "/api/v1/admin/tenants", json={"slug": "INITECH", "display_name": "Other"}, headers=rig.headers()
    )
    malformed = rig.client.post(
        "/api/v1/admin/tenants", json={"slug": "bad slug!", "display_name": "X"}, headers=rig.headers()
    )
    empty_update = rig.client.patch(f"/api/v1/admin/tenants/{rig.tenant_id}", json={}, headers=rig.headers())
    bad_status = rig.client.patch(
        f"/api/v1/admin/tenants/{rig.tenant_id}", json={"status": "deleted"}, headers=rig.headers()
    )
    extra = rig.client.post(
        "/api/v1/admin/tenants",
        json={"slug": "ok", "display_name": "X", "status": "suspended"},
        headers=rig.headers(),
    )
    unknown = rig.client.get(f"/api/v1/admin/tenants/{uuid4()}", headers=rig.headers())

    assert taken.status_code == 409 and taken.json()["error"]["error_code"] == "ALREADY_EXISTS"
    assert malformed.status_code == 422 and malformed.json()["error"]["error_code"] == "INVALID_TENANT"
    assert "bad slug" not in malformed.text
    assert empty_update.status_code == 422 and empty_update.json()["error"]["error_code"] == "INVALID_TENANT"
    assert bad_status.status_code == 422 and extra.status_code == 422
    assert unknown.status_code == 404 and unknown.json()["error"]["error_code"] == "NOT_FOUND"


def test_a_subscription_is_set_listed_narrowed_and_disabled(rig: Rig) -> None:
    app_slug = rig.sso.repo.app.slug
    url = f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{app_slug}/subscription"

    narrowed = rig.client.put(url, json={"enabled": True, "zone_ceiling": ["vpn"]}, headers=rig.headers())
    disabled = rig.client.put(url, json={"enabled": False}, headers=rig.headers())
    listed = rig.client.get(f"/api/v1/admin/tenants/{rig.tenant_id}/subscriptions", headers=rig.headers())

    assert narrowed.status_code == 200
    assert narrowed.json() == {
        "app_slug": app_slug,
        "enabled": True,
        "zone_ceiling": ["vpn"],
        "last_sync_revision": 0,
    }
    assert disabled.json()["enabled"] is False and disabled.json()["zone_ceiling"] == ["vpn"]
    assert listed.json()["items"] == [disabled.json()]
    assert listed.headers["cache-control"] == "no-store"


def test_subscription_errors_map_to_stable_codes(rig: Rig) -> None:
    app_slug = rig.sso.repo.app.slug
    other = rig.client.post(
        "/api/v1/admin/tenants", json={"slug": "initech", "display_name": "Initech"}, headers=rig.headers()
    ).json()["tenant_id"]

    no_ceiling = rig.client.put(
        f"/api/v1/admin/tenants/{other}/apps/{app_slug}/subscription",
        json={"enabled": True},
        headers=rig.headers(),
    )
    bad_zone = rig.client.put(
        f"/api/v1/admin/tenants/{other}/apps/{app_slug}/subscription",
        json={"enabled": True, "zone_ceiling": ["moon"]},
        headers=rig.headers(),
    )
    empty = rig.client.put(
        f"/api/v1/admin/tenants/{other}/apps/{app_slug}/subscription",
        json={"enabled": True, "zone_ceiling": []},
        headers=rig.headers(),
    )
    unknown_tenant = rig.client.put(
        f"/api/v1/admin/tenants/{uuid4()}/apps/{app_slug}/subscription",
        json={"enabled": True, "zone_ceiling": ["vpn"]},
        headers=rig.headers(),
    )
    unknown_app = rig.client.put(
        f"/api/v1/admin/tenants/{other}/apps/nope/subscription",
        json={"enabled": True, "zone_ceiling": ["vpn"]},
        headers=rig.headers(),
    )

    assert (
        no_ceiling.status_code == 422 and no_ceiling.json()["error"]["error_code"] == "INVALID_SUBSCRIPTION"
    )
    assert bad_zone.status_code == 422 and empty.status_code == 422
    assert unknown_tenant.status_code == 404 and unknown_app.status_code == 404


def test_tenancy_routes_are_closed_to_the_public_zone_and_to_non_operators(
    rig: Rig, settings: AppSettings
) -> None:
    public = _build(settings, zone="public")

    closed = public.client.get("/api/v1/admin/tenants", headers=public.headers())
    anonymous = rig.client.get("/api/v1/admin/tenants")
    not_operator = rig.client.post(
        "/api/v1/admin/tenants",
        json={"slug": "initech", "display_name": "I"},
        headers=rig.headers(operator=False),
    )

    assert closed.status_code == 403 and anonymous.status_code == 401 and not_operator.status_code == 403


# --- operator console session -----------------------------------------------------------------

_SESSION = "/api/v1/admin/session"


def test_the_operator_sign_in_redirects_to_the_upstream_from_vpn(rig: Rig) -> None:
    response = rig.client.get(
        f"{_SESSION}/login", params={"return_to": "/admin/audit"}, follow_redirects=False
    )

    assert response.status_code == 302
    assert response.headers["location"].startswith("https://login.example.com/oauth2/authorize?")
    assert response.headers["cache-control"] == "no-store"


def test_the_operator_sign_in_defaults_to_the_console_root(rig: Rig) -> None:
    response = rig.client.get(f"{_SESSION}/login", follow_redirects=False)

    assert response.status_code == 302
    (transaction,) = rig.sso.transactions._items.values()
    assert transaction.client_redirect_uri == "/"
    assert transaction.purpose == "operator"


@pytest.mark.parametrize("return_to", ["//evil.example.com", "https://evil.example.com", "admin"])
def test_the_operator_sign_in_refuses_an_off_site_return_path(rig: Rig, return_to: str) -> None:
    response = rig.client.get(f"{_SESSION}/login", params={"return_to": return_to}, follow_redirects=False)

    assert response.status_code == 422
    assert rig.sso.transactions._items == {}


def test_the_operator_sign_in_is_closed_to_the_public_zone(settings: AppSettings) -> None:
    rig = _build(settings, zone="public")

    login = rig.client.get(f"{_SESSION}/login", follow_redirects=False)
    me = rig.client.get(f"{_SESSION}/me", headers=rig.headers())

    assert login.status_code == 403 and me.status_code == 403
    assert rig.sso.transactions._items == {}


def test_me_names_the_operator_behind_the_session_cookie(rig: Rig) -> None:
    member = _member(rig, email="ops@example.com")
    rig.admins.operators.add(member.principal_id)
    session_id = rig.sso.sessions.create(
        principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True
    )

    response = rig.client.get(f"{_SESSION}/me", headers={"Cookie": f"{SESSION_COOKIE}={session_id}"})

    assert response.status_code == 200
    assert response.json()["principal_id"] == str(member.principal_id)
    assert response.json()["email"] == "ops@example.com"
    assert response.headers["cache-control"] == "no-store"


def test_a_bearer_session_id_is_accepted_like_the_cookie(rig: Rig) -> None:
    member = _member(rig)
    rig.admins.operators.add(member.principal_id)
    session_id = rig.sso.sessions.create(
        principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True
    )
    url = f"/api/v1/admin/tenants/{rig.tenant_id}/audit-events"

    bearer = rig.client.get(url, headers={"Authorization": f"Bearer {session_id}"})
    unknown = rig.client.get(url, headers={"Authorization": f"Bearer {'x' * 43}"})
    malformed = rig.client.get(url, headers={"Authorization": "Basic abc"})

    assert bearer.status_code == 200
    assert unknown.status_code == 401 and malformed.status_code == 401


def test_a_bearer_session_still_has_to_be_an_mfa_operator_session(rig: Rig) -> None:
    member = _member(rig)
    session_id = rig.sso.sessions.create(
        principal_id=member.principal_id, tenant_id=rig.tenant_id, mfa_verified=True
    )

    response = rig.client.get(f"{_SESSION}/me", headers={"Authorization": f"Bearer {session_id}"})

    assert response.status_code == 403


def test_me_needs_a_session(rig: Rig) -> None:
    assert rig.client.get(f"{_SESSION}/me").status_code == 401
