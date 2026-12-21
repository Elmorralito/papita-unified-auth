"""Read APIs behind the operator console: directory, grants, scopes, manifest payloads, audit filter."""

from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest

from papita_unified_auth.application.admin_ports import AuditRecord
from papita_unified_auth.domain.entities import MembershipKind, RoleSource
from papita_unified_auth.domain.registry import ScopeRecord
from papita_unified_auth.settings import AppSettings
from registry_fakes import NOW, manifest_payload
from test_admin_routes import Rig
from test_admin_routes import _build as build_rig
from test_apps_routes import BODY

ADMIN = "/api/v1/admin"


@pytest.fixture
def rig(settings: AppSettings) -> Rig:
    return build_rig(settings)


def _scope(app_id, scope_type: str, name: str, *, parent=None, active: bool = True) -> ScopeRecord:  # type: ignore[no-untyped-def]
    return ScopeRecord(
        id=uuid4(),
        scope_type=scope_type,
        external_scope_id=name.lower().replace(" ", "-"),
        parent_id=parent,
        display_name=name,
        active=active,
        applied_at=NOW,
    )


# --- members ----------------------------------------------------------------------------------


def test_the_member_directory_lists_people_with_their_membership(rig: Rig) -> None:
    late = rig.admin.world.add_person(rig.tenant_id, email="zed@example.com", membership_status="invited")
    early = rig.admin.world.add_person(
        rig.tenant_id,
        email="amy@example.com",
        kind=MembershipKind.EXTERNAL_COLLABORATOR,
        expires_at=NOW + timedelta(days=30),
    )

    response = rig.client.get(f"{ADMIN}/tenants/{rig.tenant_id}/members", headers=rig.headers())

    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    items = response.json()["items"]
    assert [item["email"] for item in items] == ["amy@example.com", "zed@example.com"]
    assert items[0]["membership_id"] == str(early.membership_id)
    assert items[0]["kind"] == "external_collaborator" and items[0]["expires_at"] is not None
    assert items[1]["membership_id"] == str(late.membership_id) and items[1]["status"] == "invited"
    assert items[1]["principal_status"] == "active" and items[1]["expires_at"] is None


def test_the_member_directory_of_an_unknown_tenant_is_not_found(rig: Rig) -> None:
    response = rig.client.get(f"{ADMIN}/tenants/{uuid4()}/members", headers=rig.headers())

    assert response.status_code == 404


# --- grants and scopes ------------------------------------------------------------------------


def _seed_access(rig: Rig) -> dict[str, object]:
    app = rig.sso.repo.app
    member = rig.admin.world.add_person(rig.tenant_id, email="amy@example.com")
    region = _scope(app.app_id, "region", "North")
    site = _scope(app.app_id, "site", "Barn 1", parent=region.id)
    retired = _scope(app.app_id, "site", "Old barn", parent=region.id, active=False)
    with rig.admin.store.transaction(rig.tenant_id) as tx:
        for scope in (region, site, retired):
            tx.save_scope(app.app_id, scope)
        kept = tx.add_grant(
            app_id=app.app_id,
            membership_id=member.membership_id,
            role_source=RoleSource.MANIFEST_BUILTIN,
            role_code="site_manager",
            scope_instance_id=site.id,
            granted_by=None,
            expires_at=NOW + timedelta(days=1),
            sync_revision=1,
        )
        revoked = tx.add_grant(
            app_id=app.app_id,
            membership_id=member.membership_id,
            role_source=RoleSource.MANIFEST_BUILTIN,
            role_code="admin",
            scope_instance_id=None,
            granted_by=None,
            expires_at=None,
            sync_revision=2,
        )
        tx.revoke_grant(revoked, at=NOW, sync_revision=3)
    return {"member": member, "region": region, "site": site, "retired": retired, "kept": kept}


def test_grants_list_only_the_non_revoked_ones_with_their_scope(rig: Rig) -> None:
    seeded = _seed_access(rig)
    url = f"{ADMIN}/tenants/{rig.tenant_id}/apps/{rig.sso.repo.app.slug}/grants"

    response = rig.client.get(url, headers=rig.headers())

    assert response.status_code == 200 and response.headers["cache-control"] == "no-store"
    (item,) = response.json()["items"]
    assert item["grant_id"] == str(seeded["kept"])
    assert item["membership_id"] == str(seeded["member"].membership_id)  # type: ignore[attr-defined]
    assert item["role_code"] == "site_manager" and item["role_source"] == "manifest_builtin"
    assert item["scope_instance_id"] == str(seeded["site"].id)  # type: ignore[attr-defined]


def test_scopes_list_the_tree_flat_with_parents_and_availability(rig: Rig) -> None:
    seeded = _seed_access(rig)
    url = f"{ADMIN}/tenants/{rig.tenant_id}/apps/{rig.sso.repo.app.slug}/scopes"

    response = rig.client.get(url, headers=rig.headers())

    assert response.status_code == 200
    items = response.json()["items"]
    assert [(i["scope_type"], i["display_name"], i["active"]) for i in items] == [
        ("region", "North", True),
        ("site", "Barn 1", True),
        ("site", "Old barn", False),
    ]
    assert items[1]["parent_scope_instance_id"] == str(seeded["region"].id)  # type: ignore[attr-defined]
    assert items[0]["parent_scope_instance_id"] is None


def test_access_state_is_scoped_to_the_tenant_and_the_application(rig: Rig) -> None:
    _seed_access(rig)
    other = uuid4()
    rig.admin.world.tenant(other)
    base = f"{ADMIN}/tenants/{other}/apps/{rig.sso.repo.app.slug}"

    assert rig.client.get(f"{base}/grants", headers=rig.headers()).json()["items"] == []
    assert rig.client.get(f"{base}/scopes", headers=rig.headers()).json()["items"] == []
    unknown_app = f"{ADMIN}/tenants/{rig.tenant_id}/apps/nope"
    assert rig.client.get(f"{unknown_app}/grants", headers=rig.headers()).status_code == 404
    assert rig.client.get(f"{unknown_app}/scopes", headers=rig.headers()).status_code == 404
    assert (
        rig.client.get(f"{ADMIN}/tenants/{uuid4()}/apps/x/grants", headers=rig.headers()).status_code == 404
    )


def test_the_reads_need_an_operator_session(rig: Rig) -> None:
    app = rig.sso.repo.app.slug
    for url in (
        f"{ADMIN}/tenants/{rig.tenant_id}/members",
        f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app}/grants",
        f"{ADMIN}/tenants/{rig.tenant_id}/apps/{app}/scopes",
        f"{ADMIN}/apps/{app}/manifest",
        f"{ADMIN}/apps/{app}/manifests/1",
    ):
        assert rig.client.get(url).status_code == 401
        assert rig.client.get(url, headers=rig.headers(operator=False)).status_code == 403


# --- manifest payloads ------------------------------------------------------------------------


def _register(rig: Rig) -> None:
    created = rig.client.post(f"{ADMIN}/apps", json=BODY, headers=rig.headers())
    assert created.status_code == 201, created.text


def test_the_active_manifest_and_a_version_are_readable_with_their_payload(rig: Rig) -> None:
    _register(rig)
    rig.apps.store.publish("piggies", manifest_payload())
    rig.apps.store.publish("piggies", manifest_payload(display_name="Piggies v2"))

    active = rig.client.get(f"{ADMIN}/apps/piggies/manifest", headers=rig.headers())
    first = rig.client.get(f"{ADMIN}/apps/piggies/manifests/1", headers=rig.headers())

    assert active.status_code == 200 and active.headers["cache-control"] == "no-store"
    assert (active.json()["version_number"], active.json()["active"]) == (2, True)
    assert active.json()["manifest"]["display_name"] == "Piggies v2"
    assert [m["code"] for m in active.json()["manifest"]["modules"]] == ["inventory", "reports"]
    assert (first.json()["version_number"], first.json()["active"]) == (1, False)
    assert first.json()["manifest"]["display_name"] == "Piggies"


def test_a_missing_manifest_is_not_found_and_a_bad_version_is_invalid(rig: Rig) -> None:
    _register(rig)
    headers = rig.headers()

    assert rig.client.get(f"{ADMIN}/apps/piggies/manifest", headers=headers).status_code == 404
    assert rig.client.get(f"{ADMIN}/apps/piggies/manifests/7", headers=headers).status_code == 404
    assert rig.client.get(f"{ADMIN}/apps/piggies/manifests/0", headers=headers).status_code == 422
    assert rig.client.get(f"{ADMIN}/apps/missing/manifest", headers=headers).status_code == 404


# --- audit correlation ------------------------------------------------------------------------


def test_the_audit_stream_can_follow_one_correlation_id(rig: Rig) -> None:
    state = rig.admin.world.tenant(rig.tenant_id)
    for index, correlation in enumerate(("req-1", "req-2", None, "req-1")):
        state.events.append(
            AuditRecord(
                event_id=uuid4(),
                occurred_at=NOW + timedelta(seconds=index),
                actor_principal_id=None,
                actor_type="system",
                action=f"thing.{index}",
                target_type="thing",
                target_id=str(index),
                network_zone=None,
                correlation_id=correlation,
                metadata={},
            )
        )
    url = f"{ADMIN}/tenants/{rig.tenant_id}/audit-events"

    followed = rig.client.get(url, params={"correlation_id": "req-1"}, headers=rig.headers())
    invalid = rig.client.get(url, params={"correlation_id": "bad id"}, headers=rig.headers())
    platform = rig.client.get(
        f"{ADMIN}/platform/audit-events", params={"correlation_id": "req-1"}, headers=rig.headers()
    )

    assert [e["action"] for e in followed.json()["items"]] == ["thing.3", "thing.0"]
    assert invalid.status_code == 422
    assert platform.status_code == 200 and platform.json()["items"] == []
