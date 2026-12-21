"""HTTP surface of application registration, driven through the real app over in-memory doubles."""

from __future__ import annotations

from typing import Any

import pytest

from papita_unified_auth.application.registry_ports import AuditEntry
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.settings import AppSettings
from registry_fakes import manifest_payload
from test_admin_routes import Rig
from test_admin_routes import _build as build_rig

APPS = "/api/v1/admin/apps"
PLAINTEXT_STEM = "pua_" + "secret"
BODY: dict[str, Any] = {
    "slug": "piggies",
    "display_name": "Piggies",
    "allowed_zones": ["vpn", "lan"],
    "require_mfa_zones": ["vpn"],
    "vpn_origin": "https://piggies.vpn.example.com",
    "lan_origin": "https://piggies.lan.example.com",
    "callback_uris": ["https://piggies.vpn.example.com/auth/callback"],
    "sync_webhook_url": "https://piggies.vpn.example.com/internal/grants",
}


@pytest.fixture
def rig(settings: AppSettings) -> Rig:
    return build_rig(settings)


def _register(rig: Rig, **overrides: Any) -> Any:
    return rig.client.post(APPS, json=BODY | overrides, headers=rig.headers())


# --- registration -----------------------------------------------------------------------------


def test_registration_answers_201_with_the_credential_and_forbids_caching(rig: Rig) -> None:
    response = _register(rig)

    assert response.status_code == 201
    body = response.json()
    assert body["credential"].startswith(PLAINTEXT_STEM)
    assert body["slug"] == "piggies" and body["status"] == "active"
    assert body["allowed_zones"] == ["lan", "vpn"] and body["require_mfa_zones"] == ["vpn"]
    assert body["public_origin"] is None and body["vpn_origin"] == "https://piggies.vpn.example.com"
    assert body["credential_prefix"] == "pua_0001" and body["active_manifest_version"] is None
    assert response.headers["cache-control"] == "no-store" and response.headers["pragma"] == "no-cache"


def test_the_credential_is_never_readable_again(rig: Rig) -> None:
    created = _register(rig).json()

    one = rig.client.get(f"{APPS}/piggies", headers=rig.headers())
    listed = rig.client.get(APPS, headers=rig.headers())

    assert "credential" not in one.json() and one.json()["credential_prefix"] == created["credential_prefix"]
    assert [item["slug"] for item in listed.json()["items"]] == ["piggies"]
    for response in (one, listed):
        assert created["credential"] not in response.text and "digest" not in response.text
        assert response.headers["cache-control"] == "no-store"


def test_registration_errors_map_to_stable_codes_without_echoing_input(rig: Rig) -> None:
    _register(rig)

    taken = _register(rig, slug="PIGGIES")
    bad_origin = _register(rig, slug="other", vpn_origin="http://secret-host.example.com")
    off_origin = _register(rig, slug="other", callback_uris=["https://evil.example.net/cb"])
    bad_slug = _register(rig, slug="bad slug!")
    no_zones = _register(rig, slug="other", allowed_zones=[])
    extra = _register(rig, slug="other", status="disabled")

    assert taken.status_code == 409 and taken.json()["error"]["error_code"] == "ALREADY_EXISTS"
    for response in (bad_origin, off_origin, bad_slug):
        assert response.status_code == 422 and response.json()["error"]["error_code"] == "INVALID_APP"
    assert "secret-host" not in bad_origin.text and "evil.example.net" not in off_origin.text
    assert no_zones.status_code == 422 and extra.status_code == 422
    assert len(rig.apps.store.world.apps) == 1


# --- reading, update, status ------------------------------------------------------------------


def test_an_unknown_app_is_404_on_every_route(rig: Rig) -> None:
    headers = rig.headers()
    calls = (
        rig.client.get(f"{APPS}/missing", headers=headers),
        rig.client.patch(f"{APPS}/missing", json={"display_name": "X"}, headers=headers),
        rig.client.put(f"{APPS}/missing/status", json={"status": "disabled"}, headers=headers),
        rig.client.post(f"{APPS}/missing/credential/rotate", headers=headers),
        rig.client.get(f"{APPS}/missing/manifests", headers=headers),
        rig.client.get(f"{APPS}/missing/manifests/diff?from_version=1&to_version=2", headers=headers),
    )

    assert [response.status_code for response in calls] == [404] * 6


def test_patch_changes_only_the_fields_sent_and_null_clears(rig: Rig) -> None:
    _register(rig)

    renamed = rig.client.patch(
        f"{APPS}/piggies", json={"display_name": "Piggies VetPharma"}, headers=rig.headers()
    )
    cleared = rig.client.patch(
        f"{APPS}/piggies", json={"lan_origin": None, "sync_webhook_url": None}, headers=rig.headers()
    )

    assert renamed.json()["display_name"] == "Piggies VetPharma"
    assert renamed.json()["lan_origin"] == "https://piggies.lan.example.com"
    assert cleared.json()["lan_origin"] is None and cleared.json()["sync_webhook_url"] is None
    assert cleared.json()["vpn_origin"] == "https://piggies.vpn.example.com"
    assert cleared.json()["display_name"] == "Piggies VetPharma"


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"display_name": None},
        {"allowed_zones": None},
        {"slug": "other"},
        {"vpn_origin": None},
        {"allowed_zones": ["vpn"]},
    ],
)
def test_patch_refuses_empty_unknown_nulled_required_and_inconsistent_changes(
    rig: Rig, body: dict[str, Any]
) -> None:
    _register(rig)

    response = rig.client.patch(f"{APPS}/piggies", json=body, headers=rig.headers())

    assert response.status_code == 422
    assert rig.client.get(f"{APPS}/piggies", headers=rig.headers()).json()["allowed_zones"] == ["lan", "vpn"]


def test_status_disables_and_re_enables(rig: Rig) -> None:
    _register(rig)

    disabled = rig.client.put(f"{APPS}/piggies/status", json={"status": "disabled"}, headers=rig.headers())
    bad = rig.client.put(f"{APPS}/piggies/status", json={"status": "deleted"}, headers=rig.headers())
    enabled = rig.client.put(f"{APPS}/piggies/status", json={"status": "active"}, headers=rig.headers())

    assert disabled.json()["status"] == "disabled" and bad.status_code == 422
    assert enabled.json()["status"] == "active"


def test_a_disabled_app_can_still_be_inspected_and_rotated(rig: Rig) -> None:
    _register(rig)
    rig.client.put(f"{APPS}/piggies/status", json={"status": "disabled"}, headers=rig.headers())

    one = rig.client.get(f"{APPS}/piggies", headers=rig.headers())
    rotated = rig.client.post(f"{APPS}/piggies/credential/rotate", headers=rig.headers())

    assert one.status_code == 200 and one.json()["status"] == "disabled"
    assert rotated.status_code == 200 and rotated.json()["status"] == "disabled"


# --- rotation ---------------------------------------------------------------------------------


def test_rotation_returns_a_new_credential_once_and_the_old_one_is_gone(rig: Rig) -> None:
    first = _register(rig).json()

    rotated = rig.client.post(f"{APPS}/piggies/credential/rotate", headers=rig.headers())

    body = rotated.json()
    assert rotated.status_code == 200 and body["credential"] != first["credential"]
    assert body["credential_prefix"] == "pua_0002"
    assert rotated.headers["cache-control"] == "no-store" and rotated.headers["pragma"] == "no-cache"
    assert rig.apps.store.world.apps["piggies"].credential.token_hash != "digest-0001"  # noqa: S105
    assert first["credential"] not in rig.client.get(f"{APPS}/piggies", headers=rig.headers()).text


# --- manifests --------------------------------------------------------------------------------


def test_manifest_history_and_diff(rig: Rig) -> None:
    _register(rig)
    rig.apps.store.publish("piggies", manifest_payload())
    rig.apps.store.publish("piggies", manifest_payload(display_name="Piggies v2"))

    history = rig.client.get(f"{APPS}/piggies/manifests", headers=rig.headers())
    diff = rig.client.get(f"{APPS}/piggies/manifests/diff?from_version=1&to_version=2", headers=rig.headers())
    missing = rig.client.get(
        f"{APPS}/piggies/manifests/diff?from_version=1&to_version=9", headers=rig.headers()
    )
    invalid = rig.client.get(
        f"{APPS}/piggies/manifests/diff?from_version=0&to_version=1", headers=rig.headers()
    )

    assert [(item["version_number"], item["active"]) for item in history.json()["items"]] == [
        (1, False),
        (2, True),
    ]
    assert history.json()["items"][0]["manifest_sha256"] == "sha-1"
    assert diff.status_code == 200 and diff.json()["added_permissions"] == []
    assert diff.json()["from_version"] == 1 and diff.json()["to_version"] == 2
    assert missing.status_code == 404 and invalid.status_code == 422


# --- platform audit ---------------------------------------------------------------------------


def test_platform_audit_events_are_listed_newest_first_and_filtered(rig: Rig) -> None:
    for action in ("app.registered", "app.disabled"):
        with rig.admin.store.transaction(SYSTEM_AUDIT_TENANT_ID) as tx:
            tx.record_audit(AuditEntry(None, "platform_operator", action, "app_registration", "piggies", {}))

    everything = rig.client.get("/api/v1/admin/platform/audit-events", headers=rig.headers())
    filtered = rig.client.get(
        "/api/v1/admin/platform/audit-events?action=app.disabled", headers=rig.headers()
    )

    assert everything.status_code == 200 and everything.headers["cache-control"] == "no-store"
    assert {item["action"] for item in everything.json()["items"]} == {"app.registered", "app.disabled"}
    assert [item["action"] for item in filtered.json()["items"]] == ["app.disabled"]


# --- access -----------------------------------------------------------------------------------


def test_app_routes_need_vpn_or_lan_and_an_operator_with_mfa(rig: Rig, settings: AppSettings) -> None:
    public = build_rig(settings, zone="public")

    closed = public.client.get(APPS, headers=public.headers())
    anonymous = rig.client.get(APPS)
    no_mfa = rig.client.get(APPS, headers=rig.headers(mfa=False))
    not_operator = rig.client.post(APPS, json=BODY, headers=rig.headers(operator=False))
    no_key = rig.client.post(APPS, json=BODY, headers=rig.headers(key=False))

    assert closed.status_code == 403 and anonymous.status_code == 401
    assert no_mfa.status_code == 403 and not_operator.status_code == 403
    assert no_key.status_code == 428
    assert rig.apps.store.world.apps == {}


def test_a_missing_service_bundle_answers_503(rig: Rig) -> None:
    rig.app.state.admin = None

    assert rig.client.get(APPS, headers=rig.headers()).status_code == 503
