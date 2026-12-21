"""The first-operator bootstrap, against a migrated PostgreSQL, plus its command-line guard."""

from __future__ import annotations

from uuid import uuid4

import pytest
from papita.data import TenantSessionFactory, build_engine
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import sessionmaker

from papita_unified_auth.__main__ import main
from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.infrastructure import models
from papita_unified_auth.infrastructure.bootstrap import bootstrap_operator
from papita_unified_auth.infrastructure.database import TENANCY
from papita_unified_auth.infrastructure.sql_broker import SqlBrokerRepository
from papita_unified_auth.infrastructure.sql_registry import SqlAdminDirectory
from papita_unified_auth.settings import AppSettings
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


@pytest.mark.postgres
def test_bootstrap_promotes_an_existing_principal_whatever_the_stored_email_case(postgres_url: str) -> None:
    engine = build_engine(postgres_url, application_name="pua-bootstrap-test")
    try:
        migrate_fresh_database(engine)
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
        with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session, session.begin():
            existing = models.PrincipalModel(
                primary_email="Ops@Example.com", display_name="Ops", status="invited"
            )
            session.add(existing)
            session.flush()
            existing_id = existing.id

        promoted = bootstrap_operator(
            sessions, email="ops@example.com", display_name="Ops", issuer=ISSUER, subject="sub-ops"
        )

        assert promoted == existing_id
        with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session:
            assert session.scalars(select(models.PrincipalModel.primary_email)).all() == ["Ops@Example.com"]
    finally:
        engine.dispose()


@pytest.mark.postgres
def test_reactivating_a_suspended_principal_is_recorded_in_the_audit_metadata(postgres_url: str) -> None:
    engine = build_engine(postgres_url, application_name="pua-bootstrap-test")
    try:
        migrate_fresh_database(engine)
        sessions = TenantSessionFactory(sessionmaker(engine, expire_on_commit=False), TENANCY)
        with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session, session.begin():
            session.add(
                models.PrincipalModel(primary_email="ops@example.com", display_name="Ops", status="suspended")
            )

        principal_id = bootstrap_operator(
            sessions, email="ops@example.com", display_name="Ops", issuer=ISSUER, subject="sub-ops"
        )

        with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session:
            principal = session.get(models.PrincipalModel, principal_id)
            audit = session.scalars(select(models.AuditEventModel)).one()
            assert principal is not None
            assert principal.status == "active" and principal.platform_operator is True
            assert audit.metadata_json == {
                "created": False,
                "previous_status": "suspended",
                "identity_linked": True,
            }
    finally:
        engine.dispose()


def _cli_settings(monkeypatch: pytest.MonkeyPatch, settings: AppSettings, **updates: str | None) -> None:
    configured = settings.model_copy(
        update=updates or {"cognito_region": "eu-west-1", "cognito_user_pool_id": "pool"}
    )
    monkeypatch.setattr("papita_unified_auth.settings.get_settings", lambda: configured)


_BOOTSTRAP_ARGS = ["bootstrap-operator", "--email", "ops@example.com", "--subject", "sub-ops"]
_BOOTSTRAP_FN = "papita_unified_auth.infrastructure.bootstrap.bootstrap_operator"


def test_the_command_prints_the_operator_it_prepared(
    monkeypatch: pytest.MonkeyPatch, settings: AppSettings, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli_settings(monkeypatch, settings)
    principal_id = uuid4()
    monkeypatch.setattr(_BOOTSTRAP_FN, lambda *_args, **_kwargs: principal_id)

    assert main(_BOOTSTRAP_ARGS) == 0
    assert f"platform operator ready: {principal_id}" in capsys.readouterr().out


def test_the_command_refuses_without_the_cognito_pool_settings(
    monkeypatch: pytest.MonkeyPatch, settings: AppSettings, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli_settings(monkeypatch, settings, cognito_region=None, cognito_user_pool_id=None)

    assert main(_BOOTSTRAP_ARGS) == 2
    assert "PUA_COGNITO_REGION" in capsys.readouterr().err


def test_a_refused_bootstrap_is_reported_without_a_traceback(
    monkeypatch: pytest.MonkeyPatch, settings: AppSettings, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli_settings(monkeypatch, settings)

    def refuse(*_args: object, **_kwargs: object) -> None:
        raise ValueError("the upstream identity is already linked to another principal")

    monkeypatch.setattr(_BOOTSTRAP_FN, refuse)

    assert main(_BOOTSTRAP_ARGS) == 2
    assert "already linked" in capsys.readouterr().err


def test_a_concurrent_first_bootstrap_is_reported_without_leaking_sql_or_the_email(
    monkeypatch: pytest.MonkeyPatch, settings: AppSettings, capsys: pytest.CaptureFixture[str]
) -> None:
    _cli_settings(monkeypatch, settings)

    def race(*_args: object, **_kwargs: object) -> None:
        raise IntegrityError(
            "INSERT INTO principals", {"primary_email": "ops@example.com"}, Exception("duplicate")
        )

    monkeypatch.setattr(_BOOTSTRAP_FN, race)

    assert main(_BOOTSTRAP_ARGS) == 2
    err = capsys.readouterr().err
    assert "re-run" in err
    assert "INSERT" not in err and "ops@example.com" not in err
