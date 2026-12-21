"""Console read APIs over the SQL adapters, shared by the SQLite and PostgreSQL tests.

Seeds grants, scopes and audit rows through the real adapters, then reads them back the way the
console does, including the tenant boundary and the correlation-id filter.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from uuid import uuid4

from papita_unified_auth.application.admin_ports import AuditFilter
from papita_unified_auth.domain.entities import MembershipKind, RoleSource
from papita_unified_auth.domain.registry import ScopeRecord
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.sql_admin import SqlAdminStore
from registry_fakes import NOW
from registry_sql_scenario import Seeded


def run_console_reads_scenario(sessions: Any, ids: Seeded) -> None:
    """Members, grants, scopes and the audit correlation filter, each scoped to its tenant."""
    store = SqlAdminStore(sessions)
    region, site = uuid4(), uuid4()
    with store.transaction(ids.tenant_id) as tx:
        for scope_id, kind, name, parent in (
            (region, "region", "North", None),
            (site, "site", "Barn 1", region),
        ):
            tx.save_scope(
                ids.app_id,
                ScopeRecord(
                    id=scope_id,
                    scope_type=kind,
                    external_scope_id=name.lower().replace(" ", "-"),
                    parent_id=parent,
                    display_name=name,
                    active=True,
                    applied_at=NOW,
                ),
            )
        kept = tx.add_grant(
            app_id=ids.app_id,
            membership_id=ids.internal_membership,
            role_source=RoleSource.MANIFEST_BUILTIN,
            role_code="site_manager",
            scope_instance_id=site,
            granted_by=None,
            expires_at=NOW + timedelta(days=1),
            sync_revision=1,
        )
        gone = tx.add_grant(
            app_id=ids.app_id,
            membership_id=ids.second_membership,
            role_source=RoleSource.MANIFEST_BUILTIN,
            role_code="admin",
            scope_instance_id=None,
            granted_by=None,
            expires_at=None,
            sync_revision=2,
        )
        tx.revoke_grant(gone, at=NOW, sync_revision=3)

    with store.transaction(ids.tenant_id) as tx:
        members = tx.members()
        grants = tx.grants(ids.app_id)
        scopes = tx.scopes(ids.app_id)
    # earlier scenarios on the same database may have invited more people
    assert [m.email for m in members] == sorted(m.email for m in members)
    members = tuple(m for m in members if m.principal_id in set(ids.principals))
    assert [m.email for m in members] == ["person0@example.com", "person1@example.com", "person2@example.com"]
    guest = members[2]
    assert guest.kind is MembershipKind.EXTERNAL_COLLABORATOR and guest.expires_at is not None
    assert (members[0].principal_status, members[0].status) == ("active", "active")
    assert [(g.grant_id, g.role_code, g.scope_instance_id) for g in grants] == [(kept, "site_manager", site)]
    assert [(s.scope_type, s.display_name, s.parent_id) for s in scopes] == [
        ("region", "North", None),
        ("site", "Barn 1", region),
    ]

    # the other tenant sees none of it
    with store.transaction(ids.other_tenant_id) as tx:
        seeded = {ids.internal_membership, ids.second_membership, ids.guest_membership}
        assert not {m.membership_id for m in tx.members()} & seeded
        assert (tx.grants(ids.app_id), tx.scopes(ids.app_id)) == ((), ())

    # correlation filter
    with sessions.tenant_session(ids.tenant_id) as s, s.begin():
        for action, correlation in (("a.one", "req-1"), ("a.two", "req-2"), ("a.three", None)):
            s.add(
                models.AuditEventModel(
                    tenant_id=ids.tenant_id,
                    actor_type="system",
                    action=action,
                    target_type="thing",
                    target_id="1",
                    correlation_id=correlation,
                    metadata_json={},
                )
            )
    with store.transaction(ids.tenant_id) as tx:
        followed = tx.list_audit(AuditFilter(correlation_id="req-1"), after=None, limit=10)
        everything = tx.list_audit(AuditFilter(), after=None, limit=50)
    assert [event.action for event in followed] == ["a.one"]
    assert {"a.one", "a.two", "a.three"} <= {event.action for event in everything}
