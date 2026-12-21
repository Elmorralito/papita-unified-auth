"""SQL broker adapter against a migrated PostgreSQL (CI only; needs the ``postgres_url`` fixture)."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import uuid4

import pytest
from papita.data import TenantSessionFactory, build_engine
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from papita_unified_auth.domain.apps import M2M_CREDENTIAL_PREFIX
from papita_unified_auth.domain.errors import MfaRequiredForZoneError, PrincipalInactiveError
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.database import TENANCY
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from postgres_support import migrate_fresh_database

ISSUER = "https://cognito.example.com/pool"
REDIRECT = "https://app.example.com/callback"
NOW = datetime(2026, 12, 19, 12, 0, tzinfo=UTC)


@pytest.mark.postgres
def test_sql_broker_resolves_policy_fails_closed_and_isolates_audit(postgres_url: str) -> None:
    engine = build_engine(postgres_url, application_name="pua-broker-test")
    try:
        migrate_fresh_database(engine)
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
        tenant_id, principal_id, app_id, membership_id = uuid4(), uuid4(), uuid4(), uuid4()

        with sessions.unscoped_session(reason="test_seed_broker") as s, s.begin():
            s.add(models.TenantModel(id=tenant_id, slug="acme", display_name="Acme"))
            s.add(
                models.PrincipalModel(
                    id=principal_id,
                    primary_email="person@example.com",
                    email_verified=True,
                    display_name="Person",
                    status="active",
                    platform_operator=True,
                )
            )
            # No ORM relationship links the two, so inserts are not ordered by foreign key.
            s.flush()
            s.add(models.ExternalIdentityModel(principal_id=principal_id, issuer=ISSUER, subject="sub-1"))
            s.add(
                models.AppRegistrationModel(
                    id=app_id,
                    slug="piggies",
                    display_name="Piggies",
                    status="active",
                    allowed_zones=["public", "vpn"],
                    require_mfa_zones=["vpn"],
                    callback_uris=[REDIRECT],
                    m2m_token_prefix=M2M_CREDENTIAL_PREFIX,
                    m2m_token_hash="0" * 64,
                )
            )

        with sessions.tenant_session(tenant_id) as s, s.begin():
            s.add(
                models.TenantMembershipModel(
                    tenant_id=tenant_id,
                    id=membership_id,
                    principal_id=principal_id,
                    membership_kind="internal",
                    status="active",
                )
            )
            s.add(
                models.TenantAppSubscriptionModel(
                    tenant_id=tenant_id,
                    app_id=app_id,
                    enabled=True,
                    zone_ceiling=["public", "vpn"],
                )
            )
            s.flush()  # membership and subscription must exist before the policy that references them
            s.add(
                models.ChannelAccessPolicyModel(
                    tenant_id=tenant_id,
                    membership_id=membership_id,
                    app_id=app_id,
                    allowed_zones=["public", "vpn"],
                    require_mfa=True,
                    max_ticket_ttl_seconds=300,
                )
            )

        repo = SqlBrokerRepository(sessions)
        app = repo.get_app_by_slug("piggies")
        assert app is not None
        assert app.active is True
        assert app.require_mfa_zones == frozenset({"vpn"})

        linked = repo.find_principal_by_identity(ISSUER, "sub-1")
        assert linked is not None
        assert linked.principal_id == principal_id
        assert linked.platform_operator is True

        policy = repo.load_policy(tenant_id=tenant_id, principal_id=principal_id, app=app)
        # The member requires MFA on every zone, so the public check must present a second factor too.
        assert policy.evaluate_channel_access(zone="public", mfa_satisfied=True, now=NOW) == 300
        with pytest.raises(MfaRequiredForZoneError):
            policy.evaluate_channel_access(zone="vpn", mfa_satisfied=False, now=NOW)

        # Fail closed: a principal with no membership or policy rows is denied, never granted.
        stranger = repo.load_policy(tenant_id=tenant_id, principal_id=uuid4(), app=app)
        with pytest.raises(PrincipalInactiveError):
            stranger.evaluate_channel_access(zone="public", mfa_satisfied=True, now=NOW)

        repo.record_audit(
            tenant_id=tenant_id,
            principal_id=principal_id,
            action="channel.denied",
            target_type="app",
            target_id="piggies",
            zone="vpn",
        )
        with sessions.tenant_session(tenant_id) as s, s.begin():
            assert len(s.scalars(select(models.AuditEventModel.id)).all()) == 1
        with sessions.tenant_session(uuid4()) as s, s.begin():
            assert s.scalars(select(models.AuditEventModel.id)).all() == []
    finally:
        engine.dispose()
