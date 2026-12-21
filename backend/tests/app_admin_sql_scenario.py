"""Application registration over the SQL adapters, shared by the SQLite and PostgreSQL tests.

Registers an application, authenticates it with its real credential digest through the broker
repository, rotates the credential, disables the app and checks the platform audit trail, the
stored digest and the manifest history.
"""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from papita.auth import api_tokens
from sqlalchemy import select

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
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.domain.errors import (
    AlreadyExistsError,
    InvalidAppError,
    RegistryEntityNotFoundError,
)
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.credentials import ApiTokenMinter
from papita_unified_auth.infrastructure.sql_app_admin import SqlAppAdminStore
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from papita_unified_auth.infrastructure.sql_registry import SqlManifestStore
from registry_fakes import APP_SLUG, manifest_payload
from registry_sql_scenario import Seeded

ACTOR = Actor(principal_id=None, actor_type="platform_operator")


def _platform_audit(sessions: Any) -> list[models.AuditEventModel]:
    with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as s, s.begin():
        rows = s.scalars(
            select(models.AuditEventModel)
            .where(models.AuditEventModel.tenant_id == SYSTEM_AUDIT_TENANT_ID)
            .order_by(models.AuditEventModel.occurred_at, models.AuditEventModel.id)
        ).all()
        s.expunge_all()
        return list(rows)


def _stored(sessions: Any, slug: str) -> models.AppRegistrationModel:
    with sessions.unscoped_session(reason="test_read_app") as s, s.begin():
        row = s.scalars(
            select(models.AppRegistrationModel).where(models.AppRegistrationModel.slug == slug)
        ).one()
        s.expunge_all()
        return row


def _check_manifests(context: AppAdminContext, sessions: Any, ids: Seeded) -> None:
    # -- manifests of the seeded application ---------------------------------------------------------
    manifests = SqlManifestStore(sessions)
    manifests.publish(
        ids.app_id, manifest_sha256="a" * 64, schema_version="1.0", manifest_json=manifest_payload()
    )
    manifests.publish(
        ids.app_id,
        manifest_sha256="b" * 64,
        schema_version="1.0",
        manifest_json=manifest_payload(display_name="Piggies 2"),
    )
    history = ReadManifests(context).history(APP_SLUG)
    assert [(item.version_number, item.active) for item in history] == [(1, False), (2, True)]
    assert history[0].manifest_sha256 == "a" * 64 and history[0].created_at is not None
    assert ReadApps(context).one(APP_SLUG).active_manifest_version == 2
    diff = ReadManifests(context).diff(APP_SLUG, from_version=1, to_version=2)
    assert not (diff.added_permissions or diff.removed_permissions or diff.changed_roles)
    with pytest.raises(RegistryEntityNotFoundError):
        ReadManifests(context).diff(APP_SLUG, from_version=1, to_version=3)
    with pytest.raises(RegistryEntityNotFoundError):
        ReadApps(context).one("missing")
    with pytest.raises(RegistryEntityNotFoundError):
        RotateCredential(context).execute(slug="missing", actor=ACTOR)


def run_app_admin_scenario(sessions: Any, ids: Seeded) -> None:
    """Run the scenario against ``sessions`` seeded by ``registry_sql_scenario.seed``."""
    context = AppAdminContext(store=SqlAppAdminStore(sessions), minter=ApiTokenMinter())
    broker = SqlBrokerRepository(sessions)

    # -- register: normalised, stored by digest only, usable at once -------------------------------
    issued = RegisterApp(context).execute(
        slug=" Save-Ma-Money ",
        display_name="Save ma money",
        allowed_zones=["vpn", "lan"],
        require_mfa_zones=["vpn"],
        origins={"vpn": "https://money.vpn.example.com", "lan": "https://money.lan.example.com"},
        callback_uris=["https://money.vpn.example.com/auth/callback"],
        sync_webhook_url="https://money.vpn.example.com/internal/grants",
        actor=ACTOR,
    )
    assert issued.app.slug == "save-ma-money" and issued.credential.startswith("pua_")
    row = _stored(sessions, "save-ma-money")
    assert row.m2m_token_hash == api_tokens.hash_token(issued.credential) and len(row.m2m_token_hash) == 64
    assert issued.credential not in (row.m2m_token_hash, row.m2m_token_prefix)
    assert issued.credential.startswith(row.m2m_token_prefix) and row.m2m_token_prefix != issued.credential
    assert row.status == "active" and row.callback_uris == ["https://money.vpn.example.com/auth/callback"]
    assert (row.public_origin, row.vpn_origin) == (None, "https://money.vpn.example.com")

    machine = broker.get_app_by_m2m_hash(api_tokens.hash_token(issued.credential))
    assert machine is not None and machine.slug == "save-ma-money" and machine.active
    assert machine.callback_uris == frozenset({"https://money.vpn.example.com/auth/callback"})

    # -- duplicates and invalid settings change nothing ---------------------------------------------
    with pytest.raises(AlreadyExistsError):
        RegisterApp(context).execute(
            slug="SAVE-MA-MONEY",
            display_name="Again",
            allowed_zones=["vpn"],
            require_mfa_zones=[],
            origins={},
            callback_uris=[],
            sync_webhook_url=None,
            actor=ACTOR,
        )
    with pytest.raises(InvalidAppError):
        UpdateApp(context).execute(slug="save-ma-money", changes={"vpn_origin": None}, actor=ACTOR)
    assert [app.slug for app in ReadApps(context).all()] == [APP_SLUG, "save-ma-money"]
    assert ReadApps(context).one("save-ma-money").config == issued.app.config

    # -- update: partial change, validated as a whole -----------------------------------------------
    updated = UpdateApp(context).execute(
        slug="save-ma-money",
        changes={"display_name": "Save Ma Money", "lan_origin": None, "sync_webhook_url": None},
        actor=ACTOR,
    )
    assert updated.config.display_name == "Save Ma Money" and dict(updated.config.origins) == {
        "vpn": "https://money.vpn.example.com"
    }
    stored = _stored(sessions, "save-ma-money")
    assert (stored.lan_origin, stored.sync_webhook_url) == (None, None)
    assert stored.m2m_token_hash == row.m2m_token_hash  # settings never touch the credential

    # -- rotation: the old credential stops authenticating, the new one starts ----------------------
    rotated = RotateCredential(context).execute(slug="save-ma-money", actor=ACTOR)
    assert rotated.credential != issued.credential
    assert broker.get_app_by_m2m_hash(api_tokens.hash_token(issued.credential)) is None
    new_app = broker.get_app_by_m2m_hash(api_tokens.hash_token(rotated.credential))
    assert new_app is not None and new_app.slug == "save-ma-money"
    assert _stored(sessions, "save-ma-money").m2m_token_prefix == rotated.app.credential_prefix

    # -- disable: the registration reads as inactive to the broker; enabling restores it -------------
    status = SetAppStatus(context)
    assert status.execute(slug="save-ma-money", status="disabled", actor=ACTOR).status == "disabled"
    disabled = broker.get_app_by_m2m_hash(api_tokens.hash_token(rotated.credential))
    assert disabled is not None and disabled.active is False
    status.execute(slug="save-ma-money", status="disabled", actor=ACTOR)  # repeat: no event
    status.execute(slug="save-ma-money", status="active", actor=ACTOR)
    restored = broker.get_app_by_m2m_hash(api_tokens.hash_token(rotated.credential))
    assert restored is not None and restored.active

    _check_manifests(context, sessions, ids)

    # -- the platform audit trail: one event per real change, no secrets ----------------------------
    events = _platform_audit(sessions)
    assert Counter(event.action for event in events) == Counter(
        {
            "app.registered": 1,
            "app.updated": 1,
            "app.credential_rotated": 1,
            "app.disabled": 1,
            "app.enabled": 1,
        }
    )
    assert {event.target_type for event in events} == {"app_registration"}
    assert {event.target_id for event in events} == {"save-ma-money"}
    dump = repr([event.metadata_json for event in events])
    for secret in (issued.credential, rotated.credential, row.m2m_token_hash, "https://money"):
        assert secret not in dump
