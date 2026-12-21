"""The first-operator bootstrap, against a migrated PostgreSQL, plus its command-line guard."""

from __future__ import annotations

import pytest
from papita.data import TenantSessionFactory, build_engine
from sqlalchemy import select
from sqlalchemy.orm import sessionmaker

from papita_unified_auth.__main__ import main
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.bootstrap import bootstrap_operator
from papita_unified_auth.infrastructure.database import TENANCY
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from papita_unified_auth.infrastructure.sql_registry import SqlAdminDirectory
from postgres_support import migrate_fresh_database

ISSUER = "https://cognito.example.com/pool"


def test_the_command_needs_an_email_and_a_subject(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exit_info:
        main(["bootstrap-operator", "--email", "ops@example.com"])

    assert exit_info.value.code == 2
    assert "--subject" in capsys.readouterr().err


@pytest.mark.postgres
def test_bootstrap_creates_an_operator_the_broker_and_the_gate_recognise(postgres_url: str) -> None:
    engine = build_engine(postgres_url, application_name="pua-bootstrap-test")
    try:
        migrate_fresh_database(engine)
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)

        first = bootstrap_operator(
            sessions, email=" Ops@Example.com ", display_name="Ops", issuer=ISSUER, subject="sub-ops"
        )
        again = bootstrap_operator(
            sessions, email="ops@example.com", display_name="Ops", issuer=ISSUER, subject="sub-ops"
        )

        assert first == again
        linked = SqlBrokerRepository(sessions).find_principal_by_identity(ISSUER, "sub-ops")
        assert linked is not None
        assert linked.principal_id == first
        assert linked.active and linked.platform_operator
        assert SqlAdminDirectory(sessions).is_platform_operator(first) is True
        with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session:
            actions = session.scalars(select(models.AuditEventModel.action)).all()
        assert actions == ["operator.bootstrapped", "operator.bootstrapped"]
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_bootstrap_refuses_an_identity_linked_to_someone_else(postgres_url: str) -> None:
    engine = build_engine(postgres_url, application_name="pua-bootstrap-test")
    try:
        migrate_fresh_database(engine)
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
        bootstrap_operator(sessions, email="a@example.com", display_name="A", issuer=ISSUER, subject="sub-a")

        with pytest.raises(ValueError, match="already linked"):
            bootstrap_operator(
                sessions, email="b@example.com", display_name="B", issuer=ISSUER, subject="sub-a"
            )

        with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session:
            assert session.scalars(select(models.PrincipalModel.primary_email)).all() == ["a@example.com"]
    finally:
        engine.dispose()
