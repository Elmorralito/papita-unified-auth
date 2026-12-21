"""Tenant and subscription use cases over in-memory doubles."""

from __future__ import annotations

from uuid import uuid4

import pytest

from admin_fakes import AdminRig, make_admin_rig
from papita_unified_auth.application.ports import RegisteredAppView
from papita_unified_auth.application.registry import Actor
from papita_unified_auth.application.tenancy import (
    CreateTenant,
    ReadSubscriptions,
    ReadTenants,
    SetSubscription,
    UpdateTenant,
)
from papita_unified_auth.domain.errors import (
    AlreadyExistsError,
    InvalidSubscriptionError,
    InvalidTenantError,
    RegistryEntityNotFoundError,
)
from papita_unified_auth.domain.tenancy import normalize_display_name, normalize_tenant_slug

ACTOR = Actor(principal_id=uuid4(), actor_type="platform_operator")


@pytest.fixture
def rig() -> AdminRig:
    return make_admin_rig()


def _app(
    rig: AdminRig, *, active: bool = True, zones: frozenset[str] = frozenset({"vpn", "lan"})
) -> RegisteredAppView:
    return RegisteredAppView(
        app_id=rig.app_id,
        slug="piggies",
        active=active,
        allowed_zones=zones,  # type: ignore[arg-type]
        require_mfa_zones=frozenset(),
        callback_uris=frozenset(),
    )


def _actions(rig: AdminRig, tenant_id=None):  # type: ignore[no-untyped-def]
    return [event.action for event in rig.world.tenant(tenant_id or rig.tenant_id).events]


# --- slugs and names --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [("acme", "acme"), ("  Acme-Co  ", "acme-co"), ("a", "a"), ("a1-b2", "a1-b2"), ("x" * 63, "x" * 63)],
)
def test_slugs_are_trimmed_and_lower_cased(raw: str, expected: str) -> None:
    assert normalize_tenant_slug(raw) == expected


@pytest.mark.parametrize("raw", ["", "  ", "-acme", "acme-", "ac me", "ac_me", "acme.co", "x" * 64, "ñandú"])
def test_malformed_slugs_are_refused(raw: str) -> None:
    with pytest.raises(InvalidTenantError):
        normalize_tenant_slug(raw)


@pytest.mark.parametrize("raw", ["", "   ", "a\nb", "a\x00b", "x" * 256])
def test_display_names_must_be_printable_and_bounded(raw: str) -> None:
    with pytest.raises(InvalidTenantError):
        normalize_display_name(raw)


# --- tenants ----------------------------------------------------------------------------------


def test_a_tenant_is_created_active_and_audited_in_its_own_scope(rig: AdminRig) -> None:
    tenant = CreateTenant(rig.context).execute(slug=" Initech ", display_name=" Initech ", actor=ACTOR)

    assert (tenant.slug, tenant.display_name, tenant.status) == ("initech", "Initech", "active")
    assert ReadTenants(rig.context).one(tenant.tenant_id) == tenant
    assert _actions(rig, tenant.tenant_id) == ["tenant.created"]
    assert rig.world.tenant(tenant.tenant_id).events[0].actor_principal_id == ACTOR.principal_id


def test_a_taken_slug_is_a_conflict_whatever_its_case(rig: AdminRig) -> None:
    CreateTenant(rig.context).execute(slug="initech", display_name="Initech", actor=ACTOR)

    with pytest.raises(AlreadyExistsError):
        CreateTenant(rig.context).execute(slug="INITECH", display_name="Other", actor=ACTOR)

    assert [t.slug for t in ReadTenants(rig.context).all() if t.slug == "initech"] == ["initech"]


def test_invalid_input_creates_nothing(rig: AdminRig) -> None:
    before = len(ReadTenants(rig.context).all())

    with pytest.raises(InvalidTenantError):
        CreateTenant(rig.context).execute(slug="bad slug", display_name="X", actor=ACTOR)
    with pytest.raises(InvalidTenantError):
        CreateTenant(rig.context).execute(slug="ok", display_name="  ", actor=ACTOR)

    assert len(ReadTenants(rig.context).all()) == before


def test_tenants_are_listed_by_slug_and_unknown_ids_are_not_found(rig: AdminRig) -> None:
    for slug in ("zeta", "alpha"):
        CreateTenant(rig.context).execute(slug=slug, display_name=slug.title(), actor=ACTOR)

    slugs = [t.slug for t in ReadTenants(rig.context).all()]

    assert slugs == sorted(slugs) and {"alpha", "zeta"} <= set(slugs)
    with pytest.raises(RegistryEntityNotFoundError):
        ReadTenants(rig.context).one(uuid4())


def test_a_tenant_is_renamed_suspended_and_resumed_with_one_audit_event_per_change(rig: AdminRig) -> None:
    tenant = CreateTenant(rig.context).execute(slug="initech", display_name="Initech", actor=ACTOR)
    update = UpdateTenant(rig.context)

    renamed = update.execute(tenant_id=tenant.tenant_id, display_name="Initech Ltd", status=None, actor=ACTOR)
    suspended = update.execute(tenant_id=tenant.tenant_id, display_name=None, status="suspended", actor=ACTOR)
    resumed = update.execute(tenant_id=tenant.tenant_id, display_name=None, status="active", actor=ACTOR)

    assert renamed.display_name == "Initech Ltd" and renamed.status == "active"
    assert suspended.status == "suspended" and suspended.display_name == "Initech Ltd"
    assert resumed.status == "active"
    assert tenant.tenant_id not in rig.world.inactive_tenants
    assert _actions(rig, tenant.tenant_id) == [
        "tenant.created",
        "tenant.renamed",
        "tenant.suspended",
        "tenant.resumed",
    ]


def test_a_suspended_tenant_reads_as_inactive_to_invitations(rig: AdminRig) -> None:
    UpdateTenant(rig.context).execute(
        tenant_id=rig.tenant_id, display_name=None, status="suspended", actor=ACTOR
    )

    assert rig.store.get_tenant(rig.tenant_id).active is False  # type: ignore[union-attr]


def test_repeating_an_update_that_changes_nothing_writes_nothing(rig: AdminRig) -> None:
    tenant = CreateTenant(rig.context).execute(slug="initech", display_name="Initech", actor=ACTOR)
    update = UpdateTenant(rig.context)
    update.execute(tenant_id=tenant.tenant_id, display_name="New", status="suspended", actor=ACTOR)
    events = len(rig.world.tenant(tenant.tenant_id).events)

    again = update.execute(tenant_id=tenant.tenant_id, display_name="New", status="suspended", actor=ACTOR)

    assert again.status == "suspended" and len(rig.world.tenant(tenant.tenant_id).events) == events


@pytest.mark.parametrize(
    ("display_name", "status"),
    [(None, None), ("   ", None), (None, "deleted"), (None, "")],
)
def test_bad_updates_are_refused(rig: AdminRig, display_name: str | None, status: str | None) -> None:
    with pytest.raises(InvalidTenantError):
        UpdateTenant(rig.context).execute(
            tenant_id=rig.tenant_id, display_name=display_name, status=status, actor=ACTOR
        )
    assert "tenant.suspended" not in _actions(rig)


def test_updating_an_unknown_tenant_is_not_found(rig: AdminRig) -> None:
    with pytest.raises(RegistryEntityNotFoundError):
        UpdateTenant(rig.context).execute(tenant_id=uuid4(), display_name="X", status=None, actor=ACTOR)


# --- subscriptions ----------------------------------------------------------------------------


def test_a_new_subscription_needs_a_ceiling_inside_what_the_app_allows(rig: AdminRig) -> None:
    tenant = CreateTenant(rig.context).execute(slug="initech", display_name="Initech", actor=ACTOR)
    subscribe = SetSubscription(rig.context)

    for ceiling in (None, ["public"], [], ["moon"]):
        with pytest.raises(InvalidSubscriptionError):
            subscribe.execute(
                app=_app(rig),
                tenant_id=tenant.tenant_id,
                enabled=True,
                zone_ceiling=ceiling,
                actor=ACTOR,
            )

    assert ReadSubscriptions(rig.context).all(tenant.tenant_id) == ()
    assert _actions(rig, tenant.tenant_id) == ["tenant.created"]


def test_a_subscription_is_created_narrowed_disabled_and_enabled_again(rig: AdminRig) -> None:
    tenant = CreateTenant(rig.context).execute(slug="initech", display_name="Initech", actor=ACTOR)
    subscribe = SetSubscription(rig.context)
    app = _app(rig)

    created = subscribe.execute(
        app=app, tenant_id=tenant.tenant_id, enabled=True, zone_ceiling=["vpn", "lan"], actor=ACTOR
    )
    narrowed = subscribe.execute(
        app=app, tenant_id=tenant.tenant_id, enabled=True, zone_ceiling=["lan"], actor=ACTOR
    )
    disabled = subscribe.execute(
        app=app, tenant_id=tenant.tenant_id, enabled=False, zone_ceiling=None, actor=ACTOR
    )
    enabled = subscribe.execute(
        app=app, tenant_id=tenant.tenant_id, enabled=True, zone_ceiling=None, actor=ACTOR
    )

    assert created.zone_ceiling == frozenset({"vpn", "lan"}) and created.last_sync_revision == 0
    assert narrowed.zone_ceiling == frozenset({"lan"})
    assert disabled.enabled is False and disabled.zone_ceiling == frozenset({"lan"})
    assert enabled.enabled is True and enabled.zone_ceiling == frozenset({"lan"})
    assert ReadSubscriptions(rig.context).all(tenant.tenant_id) == (enabled,)
    assert _actions(rig, tenant.tenant_id) == [
        "tenant.created",
        "subscription.created",
        "subscription.updated",
        "subscription.updated",
        "subscription.updated",
    ]


def test_the_audit_trail_records_what_a_subscription_change_replaced(rig: AdminRig) -> None:
    SetSubscription(rig.context).execute(
        app=_app(rig), tenant_id=rig.tenant_id, enabled=False, zone_ceiling=["lan"], actor=ACTOR
    )

    event = rig.world.tenant(rig.tenant_id).events[-1]

    assert event.action == "subscription.updated" and event.target_id == str(rig.app_id)
    assert event.metadata["previous_zone_ceiling"] == ["lan", "vpn"]
    assert event.metadata["previous_enabled"] is True and event.metadata["zone_ceiling"] == ["lan"]


def test_a_disabled_application_cannot_be_enabled_for_a_tenant_but_can_be_switched_off(
    rig: AdminRig,
) -> None:
    tenant = CreateTenant(rig.context).execute(slug="initech", display_name="Initech", actor=ACTOR)
    subscribe = SetSubscription(rig.context)
    inactive = _app(rig, active=False)

    with pytest.raises(InvalidSubscriptionError):
        subscribe.execute(
            app=inactive, tenant_id=tenant.tenant_id, enabled=True, zone_ceiling=["vpn"], actor=ACTOR
        )
    # a subscription that already exists can still be turned off while the app is disabled
    switched_off = subscribe.execute(
        app=inactive, tenant_id=rig.tenant_id, enabled=False, zone_ceiling=None, actor=ACTOR
    )

    assert switched_off.enabled is False


def test_subscribing_in_an_unknown_tenant_is_not_found(rig: AdminRig) -> None:
    with pytest.raises(RegistryEntityNotFoundError):
        SetSubscription(rig.context).execute(
            app=_app(rig), tenant_id=uuid4(), enabled=True, zone_ceiling=["vpn"], actor=ACTOR
        )
    with pytest.raises(RegistryEntityNotFoundError):
        ReadSubscriptions(rig.context).all(uuid4())
