"""Seed the first platform operator.

Nobody can be invited into the console before one operator exists, so the first one is created
from the command line by whoever holds the database credentials (``papita-unified-auth
bootstrap-operator``). The operator signs in through the same Cognito flow and MFA gate as every
later one; this only creates the principal, links its upstream identity and records the audit
event. Running it again for the same person re-asserts the flag and writes another
``operator.bootstrapped`` audit event, so the audit trail shows every run.
"""

from __future__ import annotations

from uuid import UUID

from papita.data import TenantSessionFactory
from sqlalchemy import func, select

from papita_unified_auth.domain.apps import SYSTEM_AUDIT_TENANT_ID
from papita_unified_auth.infrastructure.models import AuditEventModel, ExternalIdentityModel, PrincipalModel

_COGNITO_PROVIDER = "cognito"


def bootstrap_operator(
    sessions: TenantSessionFactory,
    *,
    email: str,
    display_name: str,
    issuer: str,
    subject: str,
) -> UUID:
    """Create or promote the principal ``email``, link ``(issuer, subject)`` and audit it.

    Everything happens in one transaction pinned to the platform audit scope, so the change and
    its audit event commit or fail together. The audit metadata records whether the principal was
    created, its previous status (a suspended or disabled person is reactivated and that is shown
    here) and whether the identity was newly linked.

    Raises:
        ValueError: when the identity is already linked to a different principal.
    """
    normalised = email.strip().lower()
    with sessions.tenant_session(SYSTEM_AUDIT_TENANT_ID) as session, session.begin():
        principal = session.scalars(
            select(PrincipalModel).where(func.lower(PrincipalModel.primary_email) == normalised)
        ).one_or_none()
        previous_status = None if principal is None else principal.status
        if principal is None:
            principal = PrincipalModel(
                primary_email=normalised,
                email_verified=True,
                display_name=display_name,
                status="active",
                platform_operator=True,
            )
            session.add(principal)
            session.flush()
        else:
            principal.status = "active"
            principal.platform_operator = True
        existing = session.scalars(
            select(ExternalIdentityModel).where(
                ExternalIdentityModel.issuer == issuer, ExternalIdentityModel.subject == subject
            )
        ).one_or_none()
        identity_linked = existing is None
        if existing is None:
            session.add(
                ExternalIdentityModel(
                    principal_id=principal.id, provider=_COGNITO_PROVIDER, issuer=issuer, subject=subject
                )
            )
        elif existing.principal_id != principal.id:
            raise ValueError("the upstream identity is already linked to another principal")
        session.add(
            AuditEventModel(
                tenant_id=SYSTEM_AUDIT_TENANT_ID,
                actor_principal_id=None,
                actor_type="system",
                action="operator.bootstrapped",
                target_type="principal",
                target_id=str(principal.id),
                network_zone=None,
                # What this run changed, so a reactivation of a suspended person is visible in the trail.
                metadata_json={
                    "created": previous_status is None,
                    "previous_status": previous_status,
                    "identity_linked": identity_linked,
                },
            )
        )
        return principal.id
