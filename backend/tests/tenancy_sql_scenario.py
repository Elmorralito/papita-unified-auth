"""Tenancy scenario over the SQL adapters, shared by the SQLite and PostgreSQL tests.

Creates a tenant, subscribes it to the seeded application, and proves with the broker repository that
the ceiling, the subscription switch and a suspended tenant each change what a member may reach.
"""

from __future__ import annotations

from collections import Counter
from typing import Any
from uuid import UUID, uuid4

import pytest
from sqlalchemy import select

from admin_fakes import CURSOR_KEY
from papita_unified_auth.application.admin import AdminContext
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
    RegistryEntityNotFoundError,
)
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.sql_admin import SqlAdminStore
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from registry_fakes import APP_SLUG, NOW, MutableClock
from registry_sql_scenario import Seeded
from sso_fakes import FakeSessions

ACTOR = Actor(principal_id=None, actor_type="platform_operator")


def _audit_actions(sessions: Any, tenant_id: UUID) -> Counter[str]:
    with sessions.tenant_session(tenant_id) as s, s.begin():
        return Counter(
            s.scalars(
                select(models.AuditEventModel.action).where(models.AuditEventModel.tenant_id == tenant_id)
            )
        )


def run_tenancy_scenario(sessions: Any, ids: Seeded, clock: MutableClock) -> None:
    """Run the scenario against ``sessions`` seeded by ``registry_sql_scenario.seed``."""
    context = AdminContext(
        store=SqlAdminStore(sessions),
        sessions=FakeSessions(),  # type: ignore[arg-type]
        clock=clock,
        cursor_key=CURSOR_KEY,
    )
    app = RegisteredAppView(
        app_id=ids.app_id,
        slug=APP_SLUG,
        active=True,
        allowed_zones=frozenset({"public", "vpn", "lan"}),
        require_mfa_zones=frozenset(),
        callback_uris=frozenset(),
    )
    broker = SqlBrokerRepository(sessions)

    # -- create: normalised, stored, audited inside its own scope, duplicates refused ---------------
    tenant = CreateTenant(context).execute(slug="  Initech ", display_name="Initech", actor=ACTOR)
    assert (tenant.slug, tenant.display_name, tenant.status) == ("initech", "Initech", "active")
    assert _audit_actions(sessions, tenant.tenant_id) == Counter({"tenant.created": 1})
    for taken in ("INITECH", "acme"):
        with pytest.raises(AlreadyExistsError):
            CreateTenant(context).execute(slug=taken, display_name="Again", actor=ACTOR)
    assert [item.slug for item in ReadTenants(context).all()] == ["acme", "globex", "initech"]
    assert ReadTenants(context).one(tenant.tenant_id) == tenant
    with pytest.raises(RegistryEntityNotFoundError):
        ReadTenants(context).one(uuid4())

    # -- subscription: a new one needs a ceiling inside what the application allows ----------------
    with pytest.raises(InvalidSubscriptionError):
        SetSubscription(context).execute(
            app=app, tenant_id=ids.other_tenant_id, enabled=True, zone_ceiling=None, actor=ACTOR
        )
    created = SetSubscription(context).execute(
        app=app, tenant_id=tenant.tenant_id, enabled=True, zone_ceiling=["vpn", "lan"], actor=ACTOR
    )
    assert created.zone_ceiling == frozenset({"vpn", "lan"}) and created.last_sync_revision == 0
    assert ReadSubscriptions(context).all(tenant.tenant_id) == (created,)

    # a member the tenant owns, allowed everywhere by their own policy
    principal_id = uuid4()
    with sessions.tenant_session(tenant.tenant_id) as s, s.begin():
        s.add(
            models.PrincipalModel(
                id=principal_id,
                primary_email="member@example.com",
                email_verified=True,
                display_name="Member",
                status="active",
            )
        )
        s.flush()
        membership = models.TenantMembershipModel(
            tenant_id=tenant.tenant_id,
            principal_id=principal_id,
            membership_kind="internal",
            status="active",
        )
        s.add(membership)
        s.flush()
        s.add(
            models.ChannelAccessPolicyModel(
                tenant_id=tenant.tenant_id,
                membership_id=membership.id,
                app_id=ids.app_id,
                allowed_zones=["public", "vpn", "lan"],
                require_mfa=False,
                max_ticket_ttl_seconds=900,
            )
        )

    def reachable() -> frozenset[str]:
        policy = broker.load_policy(tenant_id=tenant.tenant_id, principal_id=principal_id, app=app)
        return frozenset(policy.effective_zones(now=NOW))

    # the ceiling narrows the member's own policy; it never widens it
    assert reachable() == frozenset({"vpn", "lan"})
    SetSubscription(context).execute(
        app=app, tenant_id=tenant.tenant_id, enabled=True, zone_ceiling=["lan"], actor=ACTOR
    )
    assert reachable() == frozenset({"lan"})

    # disabling keeps the ceiling, so enabling again needs none
    disabled = SetSubscription(context).execute(
        app=app, tenant_id=tenant.tenant_id, enabled=False, zone_ceiling=None, actor=ACTOR
    )
    assert disabled.enabled is False and disabled.zone_ceiling == frozenset({"lan"})
    assert reachable() == frozenset()
    SetSubscription(context).execute(
        app=app, tenant_id=tenant.tenant_id, enabled=True, zone_ceiling=None, actor=ACTOR
    )
    assert reachable() == frozenset({"lan"})

    # -- suspension: renewals stop as well as sign-ins, and resuming restores access ---------------
    suspended = UpdateTenant(context).execute(
        tenant_id=tenant.tenant_id, display_name=None, status="suspended", actor=ACTOR
    )
    assert suspended.status == "suspended"
    assert reachable() == frozenset()
    stored = broker.get_tenant_by_slug("initech")
    assert stored is not None and stored.active is False
    resumed = UpdateTenant(context).execute(
        tenant_id=tenant.tenant_id, display_name="Initech Ltd", status="active", actor=ACTOR
    )
    assert (resumed.status, resumed.display_name) == ("active", "Initech Ltd")
    assert reachable() == frozenset({"lan"})

    # repeating a change that changes nothing writes nothing
    before = _audit_actions(sessions, tenant.tenant_id)
    UpdateTenant(context).execute(
        tenant_id=tenant.tenant_id, display_name="Initech Ltd", status="active", actor=ACTOR
    )
    assert _audit_actions(sessions, tenant.tenant_id) == before

    assert before == Counter(
        {
            "tenant.created": 1,
            "tenant.suspended": 1,
            "tenant.resumed": 1,
            "tenant.renamed": 1,
            "subscription.created": 1,
            "subscription.updated": 3,
        }
    )
