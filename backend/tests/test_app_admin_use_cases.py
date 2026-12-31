"""Application registration use cases over in-memory doubles."""

from __future__ import annotations

from typing import Any
from uuid import uuid4

import pytest
from papita.auth.contract import ModuleSpec, RoleTemplateSpec, ScopeTypeSpec

from app_admin_fakes import AppAdminRig, digest_of, make_app_admin_rig
from papita_unified_auth.application.app_admin import (
    AppAdminContext,
    ReadApps,
    ReadManifests,
    RegisterApp,
    RotateCredential,
    SetAppStatus,
    UpdateApp,
)
from papita_unified_auth.application.registry import Actor
from papita_unified_auth.domain.apps import (
    normalize_app_slug,
    normalize_callback,
    normalize_origin,
    normalize_webhook,
    parse_webhook_allowlist,
)
from papita_unified_auth.domain.errors import (
    AlreadyExistsError,
    InvalidAppError,
    RegistryEntityNotFoundError,
)
from registry_fakes import manifest_payload

ACTOR = Actor(principal_id=uuid4(), actor_type="platform_operator")
PLAINTEXT_STEM = "pua_" + "secret"


@pytest.fixture
def rig() -> AppAdminRig:
    return make_app_admin_rig()


def _register(rig: AppAdminRig, **overrides: Any):  # type: ignore[no-untyped-def]
    values: dict[str, Any] = {
        "slug": "piggies",
        "display_name": "Piggies",
        "allowed_zones": ["vpn", "lan"],
        "require_mfa_zones": ["vpn"],
        "origins": {"vpn": "https://piggies.vpn.example.com", "lan": "https://piggies.lan.example.com"},
        "callback_uris": ["https://piggies.vpn.example.com/auth/callback"],
        "sync_webhook_url": "https://piggies.vpn.example.com/internal/grants",
        "actor": ACTOR,
    }
    values.update(overrides)
    return RegisterApp(rig.context).execute(**values)


def _actions(rig: AppAdminRig) -> list[str]:
    return [entry.action for entry in rig.store.world.audit]


# --- pure rules -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"), [("piggies", "piggies"), ("  Save-Ma-Money ", "save-ma-money"), ("a1", "a1")]
)
def test_app_slugs_are_trimmed_and_lower_cased(raw: str, expected: str) -> None:
    assert normalize_app_slug(raw) == expected


@pytest.mark.parametrize("raw", ["", "-app", "app_one", "app.one", "a" * 64, "ap p"])
def test_malformed_app_slugs_are_refused(raw: str) -> None:
    with pytest.raises(InvalidAppError):
        normalize_app_slug(raw)


@pytest.mark.parametrize(
    "raw",
    [
        "http://app.example.com",
        "https://app.example.com/path",
        "https://app.example.com?x=1",
        "https://app.example.com?",
        "https://app.example.com#frag",
        "https://user:pw@app.example.com",
        "https://*.example.com",
        "app.example.com",
        "https://",
        "https://app.example.com/" + "x" * 600,
    ],
)
def test_origins_are_bare_https_origins(raw: str) -> None:
    with pytest.raises(InvalidAppError):
        normalize_origin(raw, what="the origin")


def test_origins_are_normalised() -> None:
    assert normalize_origin("HTTPS://App.Example.com:443", what="the origin") == "https://app.example.com"
    assert (
        normalize_origin("https://app.example.com:8443", what="the origin") == "https://app.example.com:8443"
    )


def test_callbacks_keep_their_path_exactly_and_report_their_origin() -> None:
    origin, uri = normalize_callback("https://App.example.com/auth/callback")
    assert (origin, uri) == ("https://app.example.com", "https://app.example.com/auth/callback")
    # no trailing slash is invented: the application sends exactly what was registered
    assert normalize_callback("https://app.example.com")[1] == "https://app.example.com"


@pytest.mark.parametrize(
    "raw",
    [
        "http://app.example.com/cb",
        "https://app.example.com/cb?next=/x",
        "https://app.example.com/cb#x",
        "https://app.example.com/*",
        "https://user@app.example.com/cb",
    ],
)
def test_callbacks_are_exact_https_urls(raw: str) -> None:
    with pytest.raises(InvalidAppError):
        normalize_callback(raw)


@pytest.mark.parametrize(
    "raw",
    ["http://app.example.com/hook", "https://u:p@app.example.com/hook", "https://app.example.com/h?x=1"],
)
def test_webhooks_are_https_without_credentials_or_query(raw: str) -> None:
    with pytest.raises(InvalidAppError):
        normalize_webhook(raw)


# --- registration -----------------------------------------------------------------------------


def test_registration_returns_the_credential_once_and_stores_only_its_digest(rig: AppAdminRig) -> None:
    issued = _register(rig)

    assert issued.credential.startswith(PLAINTEXT_STEM)
    assert issued.app.slug == "piggies" and issued.app.status == "active"
    assert issued.app.credential_prefix == "pua_0001"
    stored = rig.store.world.apps["piggies"]
    assert stored.credential.token_hash == digest_of(1)
    # reading it back never reveals the credential
    assert not hasattr(ReadApps(rig.context).one("piggies"), "credential")
    assert PLAINTEXT_STEM not in repr(ReadApps(rig.context).one("piggies"))
    assert PLAINTEXT_STEM not in repr(stored.credential)


def test_registration_is_audited_without_the_credential(rig: AppAdminRig) -> None:
    _register(rig)

    (entry,) = rig.store.world.audit
    assert (entry.action, entry.target_type, entry.target_id) == (
        "app.registered",
        "app_registration",
        "piggies",
    )
    assert entry.actor_principal_id == ACTOR.principal_id
    assert entry.metadata["credential_prefix"] == "pua_0001"
    assert PLAINTEXT_STEM not in repr(entry.metadata) and "digest" not in repr(entry.metadata)


def test_registration_normalises_settings(rig: AppAdminRig) -> None:
    issued = _register(
        rig,
        slug=" Piggies ",
        origins={"vpn": "HTTPS://Piggies.vpn.example.com:443", "lan": None},
        callback_uris=["https://piggies.vpn.example.com/cb", "https://piggies.vpn.example.com/cb"],
    )

    config = issued.app.config
    assert issued.app.slug == "piggies"
    assert dict(config.origins) == {"vpn": "https://piggies.vpn.example.com"}
    assert config.callback_uris == ("https://piggies.vpn.example.com/cb",)


def test_a_taken_slug_is_refused_and_mints_no_second_app(rig: AppAdminRig) -> None:
    _register(rig)

    with pytest.raises(AlreadyExistsError):
        _register(rig, slug="PIGGIES")

    assert len(rig.store.world.apps) == 1 and _actions(rig) == ["app.registered"]
    assert rig.store.world.apps["piggies"].credential.prefix == "pua_0001"


@pytest.mark.parametrize(
    "overrides",
    [
        {"allowed_zones": []},
        {"allowed_zones": ["vpn", "moon"]},
        {"require_mfa_zones": ["public"]},
        {"display_name": "   "},
        {"display_name": "x" * 121},
        {"origins": {"public": "https://piggies.example.com"}},  # public is not an allowed zone
        {"origins": {"vpn": "http://piggies.vpn.example.com"}},
        {"callback_uris": ["https://elsewhere.example.com/cb"]},  # not on a declared origin
        {"callback_uris": [f"https://piggies.vpn.example.com/cb{n}" for n in range(11)]},
        {"sync_webhook_url": "http://piggies.vpn.example.com/hook"},
    ],
)
def test_invalid_settings_register_nothing(rig: AppAdminRig, overrides: dict[str, Any]) -> None:
    with pytest.raises(InvalidAppError):
        _register(rig, **overrides)

    assert rig.store.world.apps == {} and rig.store.world.audit == []


def test_an_app_may_have_no_origins_callbacks_or_webhook_yet(rig: AppAdminRig) -> None:
    issued = _register(rig, origins={}, callback_uris=[], sync_webhook_url=None, require_mfa_zones=[])

    assert dict(issued.app.config.origins) == {} and issued.app.config.callback_uris == ()


# --- reading ----------------------------------------------------------------------------------


def test_apps_are_listed_by_slug_and_unknown_slugs_are_not_found(rig: AppAdminRig) -> None:
    _register(rig, slug="zeta", origins={}, callback_uris=[], sync_webhook_url=None, require_mfa_zones=[])
    _register(rig, slug="alpha", origins={}, callback_uris=[], sync_webhook_url=None, require_mfa_zones=[])

    assert [app.slug for app in ReadApps(rig.context).all()] == ["alpha", "zeta"]
    with pytest.raises(RegistryEntityNotFoundError):
        ReadApps(rig.context).one("missing")


# --- update -----------------------------------------------------------------------------------


def test_update_changes_only_the_fields_given_and_audits_their_names(rig: AppAdminRig) -> None:
    _register(rig)

    updated = UpdateApp(rig.context).execute(
        slug="piggies", changes={"display_name": "Piggies VetPharma"}, actor=ACTOR
    )

    assert updated.config.display_name == "Piggies VetPharma"
    assert updated.config.callback_uris == ("https://piggies.vpn.example.com/auth/callback",)
    entry = rig.store.world.audit[-1]
    assert entry.action == "app.updated" and entry.metadata["fields"] == ["display_name"]
    assert "Vet" not in repr(entry.metadata)  # values are not copied into the audit trail


def test_update_can_clear_an_origin_and_the_webhook_with_null(rig: AppAdminRig) -> None:
    _register(rig)

    updated = UpdateApp(rig.context).execute(
        slug="piggies", changes={"lan_origin": None, "sync_webhook_url": None}, actor=ACTOR
    )

    assert dict(updated.config.origins) == {"vpn": "https://piggies.vpn.example.com"}
    assert updated.config.sync_webhook_url is None


def test_update_validates_the_whole_result_and_changes_nothing_on_failure(rig: AppAdminRig) -> None:
    _register(rig)
    before = rig.store.world.apps["piggies"].config

    # dropping the vpn origin would strand the registered callback
    with pytest.raises(InvalidAppError):
        UpdateApp(rig.context).execute(slug="piggies", changes={"vpn_origin": None}, actor=ACTOR)
    # narrowing the zones while an origin for the removed zone remains
    with pytest.raises(InvalidAppError):
        UpdateApp(rig.context).execute(slug="piggies", changes={"allowed_zones": ["vpn"]}, actor=ACTOR)

    assert rig.store.world.apps["piggies"].config == before and _actions(rig) == ["app.registered"]


def test_update_can_narrow_zones_together_with_their_origin(rig: AppAdminRig) -> None:
    _register(rig)

    updated = UpdateApp(rig.context).execute(
        slug="piggies", changes={"allowed_zones": ["vpn"], "lan_origin": None}, actor=ACTOR
    )

    assert updated.config.allowed_zones == frozenset({"vpn"})
    assert rig.store.world.audit[-1].metadata["previous_allowed_zones"] == ["lan", "vpn"]


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"slug": "other"},
        {"status": "disabled"},
        {"display_name": None},
        {"allowed_zones": None},
        {"callback_uris": None},
    ],
)
def test_update_refuses_empty_unknown_and_nullified_required_fields(
    rig: AppAdminRig, changes: dict[str, Any]
) -> None:
    _register(rig)

    with pytest.raises(InvalidAppError):
        UpdateApp(rig.context).execute(slug="piggies", changes=changes, actor=ACTOR)

    assert _actions(rig) == ["app.registered"]


def test_an_update_that_changes_nothing_writes_no_audit_event(rig: AppAdminRig) -> None:
    _register(rig)

    UpdateApp(rig.context).execute(slug="piggies", changes={"display_name": "Piggies"}, actor=ACTOR)

    assert _actions(rig) == ["app.registered"]


def test_updating_an_unknown_app_is_not_found(rig: AppAdminRig) -> None:
    with pytest.raises(RegistryEntityNotFoundError):
        UpdateApp(rig.context).execute(slug="missing", changes={"display_name": "X"}, actor=ACTOR)


def test_update_never_touches_the_credential(rig: AppAdminRig) -> None:
    _register(rig)

    UpdateApp(rig.context).execute(slug="piggies", changes={"display_name": "New"}, actor=ACTOR)

    assert rig.store.world.apps["piggies"].credential.token_hash == digest_of(1)
    assert rig.minter.count == 1


# --- status -----------------------------------------------------------------------------------


def test_disable_and_enable_are_audited_and_repeating_them_writes_nothing(rig: AppAdminRig) -> None:
    _register(rig)
    service = SetAppStatus(rig.context)

    assert service.execute(slug="piggies", status="disabled", actor=ACTOR).status == "disabled"
    service.execute(slug="piggies", status="disabled", actor=ACTOR)
    assert service.execute(slug="piggies", status="active", actor=ACTOR).status == "active"
    service.execute(slug="piggies", status="active", actor=ACTOR)

    assert _actions(rig) == ["app.registered", "app.disabled", "app.enabled"]


def test_status_must_be_active_or_disabled_and_the_app_must_exist(rig: AppAdminRig) -> None:
    _register(rig)

    with pytest.raises(InvalidAppError):
        SetAppStatus(rig.context).execute(slug="piggies", status="deleted", actor=ACTOR)
    with pytest.raises(RegistryEntityNotFoundError):
        SetAppStatus(rig.context).execute(slug="missing", status="disabled", actor=ACTOR)


# --- credential rotation ----------------------------------------------------------------------


def test_rotation_replaces_the_credential_and_audits_prefixes_only(rig: AppAdminRig) -> None:
    first = _register(rig)

    rotated = RotateCredential(rig.context).execute(slug="piggies", actor=ACTOR)

    assert rotated.credential != first.credential and rotated.credential.startswith(PLAINTEXT_STEM)
    assert rotated.app.credential_prefix == "pua_0002"
    stored = rig.store.world.apps["piggies"].credential
    assert (stored.prefix, stored.token_hash) == (
        "pua_0002",
        digest_of(2),
    )  # one slot: the old digest is gone
    entry = rig.store.world.audit[-1]
    assert entry.action == "app.credential_rotated"
    assert entry.metadata == {"previous_prefix": "pua_0001", "credential_prefix": "pua_0002"}
    assert PLAINTEXT_STEM not in repr(rig.store.world.audit)


def test_rotation_of_an_unknown_app_is_not_found(rig: AppAdminRig) -> None:
    with pytest.raises(RegistryEntityNotFoundError):
        RotateCredential(rig.context).execute(slug="missing", actor=ACTOR)

    assert rig.store.world.audit == []


# --- manifests --------------------------------------------------------------------------------


def _v2() -> dict[str, Any]:
    return manifest_payload(
        modules=(
            ModuleSpec(
                code="inventory", display_name="Inventory", permissions=("inventory:read", "inventory:write")
            ),
            ModuleSpec(code="orders", display_name="Orders", permissions=("orders:read",)),
        ),
        scope_types=(
            ScopeTypeSpec(code="region", display_name="Region"),
            ScopeTypeSpec(code="site", display_name="Site", parent_code="region"),
            ScopeTypeSpec(code="pen", display_name="Pen", parent_code="site"),
        ),
        builtin_roles=(
            RoleTemplateSpec(
                code="admin",
                display_name="Admin",
                permissions=("inventory:read", "inventory:write", "orders:read"),
                tenant_wide=True,
            ),
            RoleTemplateSpec(
                code="auditor", display_name="Auditor", permissions=("orders:read",), tenant_wide=True
            ),
        ),
    )


def test_manifest_history_lists_versions_and_marks_the_active_one(rig: AppAdminRig) -> None:
    _register(rig)
    rig.store.publish("piggies", manifest_payload())
    rig.store.publish("piggies", _v2())

    history = ReadManifests(rig.context).history("piggies")

    assert [(item.version_number, item.active) for item in history] == [(1, False), (2, True)]
    with pytest.raises(RegistryEntityNotFoundError):
        ReadManifests(rig.context).history("missing")


def test_manifest_diff_reports_permissions_roles_and_scope_types(rig: AppAdminRig) -> None:
    _register(rig)
    rig.store.publish("piggies", manifest_payload())
    rig.store.publish("piggies", _v2())

    diff = ReadManifests(rig.context).diff("piggies", from_version=1, to_version=2)

    assert (diff.from_version, diff.to_version) == (1, 2)
    assert diff.added_permissions == ("orders:read",) and diff.removed_permissions == ("reports:read",)
    assert diff.added_roles == ("auditor",) and diff.removed_roles == ("site_manager",)
    assert [(c.role_code, c.added_permissions, c.removed_permissions) for c in diff.changed_roles] == [
        ("admin", ("orders:read",), ("reports:read",))
    ]
    assert diff.added_scope_types == ("pen",) and diff.removed_scope_types == ()


def test_diffing_a_version_with_itself_is_empty_and_unknown_versions_are_not_found(rig: AppAdminRig) -> None:
    _register(rig)
    rig.store.publish("piggies", manifest_payload())

    same = ReadManifests(rig.context).diff("piggies", from_version=1, to_version=1)
    assert not (same.added_permissions or same.removed_permissions or same.changed_roles)
    with pytest.raises(RegistryEntityNotFoundError):
        ReadManifests(rig.context).diff("piggies", from_version=1, to_version=9)


def test_register_and_update_honor_operator_webhook_allowlist(rig: AppAdminRig) -> None:
    allowlist = parse_webhook_allowlist(suffixes=[".svc.cluster.local"])
    ctx = AppAdminContext(store=rig.store, minter=rig.context.minter, webhook_allowlist=allowlist)
    cluster_hook = "https://piggies-api.piggies.svc.cluster.local/internal/v1/auth-contract/grants-sync"

    issued = RegisterApp(ctx).execute(
        slug="piggies",
        display_name="Piggies",
        allowed_zones=["vpn"],
        require_mfa_zones=[],
        origins={"vpn": "https://piggies.example.com"},
        callback_uris=["https://piggies.example.com/cb"],
        sync_webhook_url=cluster_hook,
        actor=ACTOR,
    )
    assert issued.app.config.sync_webhook_url == cluster_hook

    with pytest.raises(InvalidAppError):
        UpdateApp(ctx).execute(
            slug="piggies",
            changes={"sync_webhook_url": "https://169.254.169.254/latest"},
            actor=ACTOR,
        )
