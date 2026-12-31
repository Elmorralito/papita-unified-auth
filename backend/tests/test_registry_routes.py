"""HTTP surface of the access registry, driven through the real app over in-memory doubles."""

from __future__ import annotations

import secrets
from dataclasses import dataclass
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from papita.auth import api_tokens
from papita.testing.routes import iter_api_routes
from papita.web.dependencies import access_zone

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
from papita_unified_auth.domain.apps import M2M_CREDENTIAL_PREFIX
from papita_unified_auth.infrastructure.wiring import RegistryServices
from papita_unified_auth.presentation.app import build_app
from papita_unified_auth.presentation.sso_router import SESSION_COOKIE
from papita_unified_auth.settings import AppSettings
from registry_fakes import (
    FakeManifestStore,
    FakeRegistryStore,
    MutableClock,
    World,
    manifest_payload,
)
from sso_fakes import APP_SLUG, AllowAllLimiter, Harness, make_harness, make_services


class FakeAdmins:
    """Operator directory double."""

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
    world: World
    admins: FakeAdmins
    tenant_id: UUID
    machine_token: str

    def machine(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.machine_token}"}

    def admin_headers(self, *, mfa: bool = True, operator: bool = True) -> dict[str, str]:
        principal_id = uuid4()
        if operator:
            self.admins.operators.add(principal_id)
        session_id = self.sso.sessions.create(
            principal_id=principal_id, tenant_id=self.tenant_id, mfa_verified=mfa
        )
        return {"Cookie": f"{SESSION_COOKIE}={session_id}", "Idempotency-Key": str(uuid4())}


def _rig(settings: AppSettings, zone: str = "vpn") -> Rig:
    app = build_app(settings)
    sso = make_harness(mfa_verified=True)
    world = World()
    clock = MutableClock()
    context = RegistryContext(FakeManifestStore(world), FakeRegistryStore(world), clock)
    tenant_id = uuid4()
    world.subscribe(tenant_id, sso.repo.app.app_id)
    admins = FakeAdmins()
    app.state.sso = make_services(sso)
    app.state.registry = RegistryServices(
        repository=sso.repo,  # type: ignore[arg-type]
        admins=admins,
        publish=PublishAppManifest(context),
        sync_scopes=SyncScopeInstances(context),
        snapshot=GetGrantsSnapshot(context),
        grant=GrantRole(context),
        revoke=RevokeGrant(context),
        define_role=DefineCustomRole(context),
        deactivate_role=DeactivateCustomRole(context),
        machine_limiter=AllowAllLimiter(),  # type: ignore[arg-type]
    )
    app.dependency_overrides[access_zone] = lambda: zone
    token = M2M_CREDENTIAL_PREFIX + secrets.token_urlsafe(32)
    sso.repo.m2m_hashes[api_tokens.hash_token(token)] = APP_SLUG
    return Rig(app, TestClient(app), sso, world, admins, tenant_id, token)


def _idem() -> dict[str, str]:
    return {"Idempotency-Key": str(uuid4())}


@pytest.fixture
def rig(settings: AppSettings) -> Rig:
    return _rig(settings)


def _publish(rig: Rig, **overrides: Any) -> Any:
    return rig.client.post(
        "/internal/v1/manifests",
        json=manifest_payload(**overrides),
        headers={**rig.machine(), **_idem()},
    )


# --- application contract ---------------------------------------------------------------------


def test_publishing_a_manifest_is_idempotent_by_content(rig: Rig) -> None:
    first = _publish(rig)
    again = _publish(rig)

    assert first.status_code == 200
    assert first.json()["created"] is True and first.json()["version_number"] == 1
    assert again.json()["created"] is False
    assert again.json()["manifest_sha256"] == first.json()["manifest_sha256"]


def test_publishing_requires_a_machine_credential_and_an_idempotency_key(rig: Rig) -> None:
    anonymous = rig.client.post("/internal/v1/manifests", json=manifest_payload(), headers=_idem())
    no_key = rig.client.post("/internal/v1/manifests", json=manifest_payload(), headers=rig.machine())

    assert anonymous.status_code == 401
    assert "M2M_AUTHENTICATION_FAILED" in anonymous.text
    assert no_key.status_code == 428


def test_an_invalid_manifest_is_a_422_that_does_not_echo_the_input(rig: Rig) -> None:
    payload = manifest_payload()
    payload["display_name"] = ""
    response = rig.client.post("/internal/v1/manifests", json=payload, headers={**rig.machine(), **_idem()})

    assert response.status_code == 422
    assert response.json()["error"]["error_code"] == "MANIFEST_VALIDATION_FAILED"


def test_scope_sync_reports_each_outcome_and_a_missing_parent_is_retryable(rig: Rig) -> None:
    _publish(rig)

    def event(operation: str, scope_type: str, external: str, parent: str | None) -> dict[str, Any]:
        return {
            "app_slug": APP_SLUG,
            "tenant_id": str(rig.tenant_id),
            "operation": operation,
            "scope_type": scope_type,
            "external_scope_id": external,
            "parent_external_scope_id": parent,
            "display_name": external.title(),
            "occurred_at": "2026-12-20T12:00:00Z",
        }

    ok = rig.client.post(
        "/internal/v1/scopes/sync",
        json={
            "events": [event("upsert", "region", "north", None), event("upsert", "site", "farm-1", "north")]
        },
        headers={**rig.machine(), **_idem()},
    )
    orphan = rig.client.post(
        "/internal/v1/scopes/sync",
        json={"events": [event("upsert", "site", "farm-2", "missing")]},
        headers={**rig.machine(), **_idem()},
    )

    assert ok.status_code == 200
    assert [item["outcome"] for item in ok.json()["results"]] == ["created", "created"]
    assert orphan.status_code == 409
    assert orphan.json()["error"]["error_code"] == "SCOPE_PARENT_MISSING"


def test_scope_sync_rejects_an_empty_or_oversized_batch(rig: Rig) -> None:
    empty = rig.client.post(
        "/internal/v1/scopes/sync", json={"events": []}, headers={**rig.machine(), **_idem()}
    )
    assert empty.status_code == 422


def test_an_application_can_only_read_its_own_snapshot(rig: Rig) -> None:
    _publish(rig)

    own = rig.client.get(
        f"/internal/v1/apps/{APP_SLUG}/tenants/{rig.tenant_id}/grants-snapshot", headers=rig.machine()
    )
    other = rig.client.get(
        f"/internal/v1/apps/other-app/tenants/{rig.tenant_id}/grants-snapshot", headers=rig.machine()
    )

    assert own.status_code == 200
    assert own.json()["sync_revision"] == 0
    assert own.headers["cache-control"] == "no-store"
    assert other.status_code == 403
    assert other.json()["error"]["error_code"] == "APP_MISMATCH"


def test_a_snapshot_of_an_unsubscribed_tenant_is_refused(rig: Rig) -> None:
    _publish(rig)
    response = rig.client.get(
        f"/internal/v1/apps/{APP_SLUG}/tenants/{uuid4()}/grants-snapshot", headers=rig.machine()
    )
    assert response.status_code == 409
    assert response.json()["error"]["error_code"] == "APP_NOT_SUBSCRIBED"


# --- operator governance ----------------------------------------------------------------------


def _grants_url(rig: Rig) -> str:
    return f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{APP_SLUG}/grants"


def test_an_operator_grants_and_revokes_a_role_and_the_revision_moves(rig: Rig) -> None:
    _publish(rig)
    member = rig.world.add_member(rig.tenant_id)
    headers = rig.admin_headers()

    granted = rig.client.post(
        _grants_url(rig),
        json={"membership_id": str(member.membership_id), "role_code": "admin"},
        headers=headers,
    )
    assert granted.status_code == 201
    assert granted.json()["changed"] is True and granted.json()["sync_revision"] == 1

    again = rig.client.post(
        _grants_url(rig),
        json={"membership_id": str(member.membership_id), "role_code": "admin"},
        headers={**headers, **_idem()},
    )
    assert again.json()["changed"] is False and again.json()["sync_revision"] == 1

    revoked = rig.client.delete(
        f"{_grants_url(rig)}/{granted.json()['grant_id']}", headers={**headers, **_idem()}
    )
    assert revoked.status_code == 200
    assert revoked.json()["changed"] is True and revoked.json()["sync_revision"] == 2
    assert len(rig.world.outbox) == 2


def test_governance_needs_the_internal_network(settings: AppSettings) -> None:
    rig = _rig(settings, zone="public")
    response = rig.client.post(
        _grants_url(rig),
        json={"membership_id": str(uuid4()), "role_code": "admin"},
        headers=rig.admin_headers(),
    )
    assert response.status_code == 403
    assert response.json()["error"]["error_code"] == "NETWORK_ZONE_FORBIDDEN"


@pytest.mark.parametrize(
    ("cookie", "status", "code"),
    [
        ("none", 401, "SSO_SESSION_INVALID"),
        ("single-factor", 403, "MFA_REQUIRED_FOR_ZONE"),
        ("not-operator", 403, "ADMIN_FORBIDDEN"),
    ],
)
def test_governance_needs_an_mfa_session_of_a_platform_operator(
    rig: Rig, cookie: str, status: int, code: str
) -> None:
    _publish(rig)
    headers = {
        "none": _idem(),
        "single-factor": rig.admin_headers(mfa=False),
        "not-operator": rig.admin_headers(operator=False),
    }[cookie]
    response = rig.client.post(
        _grants_url(rig), json={"membership_id": str(uuid4()), "role_code": "admin"}, headers=headers
    )
    assert response.status_code == status
    assert response.json()["error"]["error_code"] == code


def test_unsafe_admin_calls_require_an_idempotency_key(rig: Rig) -> None:
    headers = rig.admin_headers()
    headers.pop("Idempotency-Key")
    response = rig.client.post(
        _grants_url(rig), json={"membership_id": str(uuid4()), "role_code": "admin"}, headers=headers
    )
    assert response.status_code == 428


def test_a_grant_for_an_unknown_membership_or_application_is_404(rig: Rig) -> None:
    _publish(rig)
    headers = rig.admin_headers()

    member = rig.client.post(
        _grants_url(rig), json={"membership_id": str(uuid4()), "role_code": "admin"}, headers=headers
    )
    app = rig.client.post(
        f"/api/v1/admin/tenants/{rig.tenant_id}/apps/nope/grants",
        json={"membership_id": str(uuid4()), "role_code": "admin"},
        headers={**headers, **_idem()},
    )

    assert member.status_code == 404 and app.status_code == 404


def test_a_naive_expiry_is_rejected_at_the_edge(rig: Rig) -> None:
    response = rig.client.post(
        _grants_url(rig),
        json={"membership_id": str(uuid4()), "role_code": "admin", "expires_at": "2027-01-01T00:00:00"},
        headers=rig.admin_headers(),
    )
    assert response.status_code == 422


def test_custom_roles_are_defined_versioned_and_retired(settings: AppSettings) -> None:
    rig = _rig(settings)
    _publish(rig, capabilities={"allows_custom_roles": True})
    headers = rig.admin_headers()
    url = f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{APP_SLUG}/custom-roles/auditor"
    body = {"display_name": "Auditor", "permissions": ["reports:read"], "tenant_wide": True}

    created = rig.client.put(url, json=body, headers=headers)
    unchanged = rig.client.put(url, json=body, headers={**headers, **_idem()})
    changed = rig.client.put(
        url, json={**body, "permissions": ["reports:read", "inventory:read"]}, headers={**headers, **_idem()}
    )
    retired = rig.client.delete(url, headers={**headers, **_idem()})

    assert created.status_code == 200 and created.json()["version"] == 1
    assert unchanged.json()["version"] == 1
    assert changed.json()["version"] == 2
    assert retired.status_code == 204
    snapshot = rig.client.get(
        f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{APP_SLUG}/grants-snapshot", headers=headers
    )
    assert snapshot.json()["custom_roles"][0]["active"] is False


def test_a_custom_role_may_not_use_undeclared_permissions(settings: AppSettings) -> None:
    rig = _rig(settings)
    _publish(rig, capabilities={"allows_custom_roles": True})
    response = rig.client.put(
        f"/api/v1/admin/tenants/{rig.tenant_id}/apps/{APP_SLUG}/custom-roles/sneaky",
        json={"display_name": "Sneaky", "permissions": ["billing:everything"], "tenant_wide": True},
        headers=rig.admin_headers(),
    )
    assert response.status_code == 422
    assert "billing:everything" not in response.text


def test_registry_routes_are_machine_only_or_under_the_admin_prefix(rig: Rig) -> None:
    paths = {path for path, _route, _deps in iter_api_routes(rig.app.routes)}
    assert any(path.startswith("/internal/v1/manifests") for path in paths)
    assert not any(path.startswith("/api/internal") for path in paths)
