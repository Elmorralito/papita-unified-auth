"""Operator console session and platform-operator lifecycle use cases."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from papita_unified_auth.application.admin import AdminContext
from papita_unified_auth.application.admin_ports import PrincipalRecord
from papita_unified_auth.application.registry import Actor
from papita_unified_auth.application.registry_ports import AuditEntry
from papita_unified_auth.domain.entities import PrincipalStatus
from papita_unified_auth.domain.errors import PrincipalInactiveError, RegistryEntityNotFoundError


@dataclass(frozen=True, slots=True)
class OperatorOutcome:
    """Outcome of promoting or demoting a platform operator."""

    principal: PrincipalRecord
    changed: bool
    sessions_revoked: int


@dataclass(frozen=True, slots=True)
class ReadOperator:
    """Read the signed-in console actor so the workbench can greet them and show their scope."""

    context: AdminContext

    def execute(self, principal_id: UUID) -> PrincipalRecord:
        """The signed-in principal's record; a principal that vanished mid-session is not found."""
        record = self.context.store.get_principal(principal_id)
        if record is None:
            raise RegistryEntityNotFoundError("the operator does not exist")
        return record


@dataclass(frozen=True, slots=True)
class ListPlatformOperators:
    """List every principal flagged ``platform_operator``, ordered by email."""

    context: AdminContext

    def execute(self) -> tuple[PrincipalRecord, ...]:
        """All platform operators (active or otherwise) so operators can audit privileged accounts."""
        return self.context.store.list_platform_operators()


@dataclass(frozen=True, slots=True)
class SetPlatformOperator:
    """Promote or demote a platform operator with a last-active-operator guard."""

    context: AdminContext

    def execute(
        self,
        *,
        principal_id: UUID,
        platform_operator: bool,
        actor: Actor,
    ) -> OperatorOutcome:
        """Set ``platform_operator``, audit the change, and revoke live sessions on demotion.

        Raises:
            RegistryEntityNotFoundError: when ``principal_id`` does not exist.
            PrincipalInactiveError: when promoting a principal that is not ``active``.
            LastOperatorProtectedError: when demoting the last active platform operator.
        """
        current = self.context.store.get_principal(principal_id)
        if current is None:
            raise RegistryEntityNotFoundError("the principal does not exist")
        if platform_operator and current.status != PrincipalStatus.ACTIVE.value:
            raise PrincipalInactiveError("only an active principal can be promoted to platform operator")

        action = "operator.promoted" if platform_operator else "operator.demoted"
        updated, changed = self.context.store.set_platform_operator(
            principal_id,
            platform_operator=platform_operator,
            audit=AuditEntry(
                actor_principal_id=actor.principal_id,
                actor_type=actor.actor_type,
                action=action,
                target_type="principal",
                target_id=str(principal_id),
                metadata={
                    "previous": current.platform_operator,
                    "platform_operator": platform_operator,
                },
            ),
            require_remaining_active=True,
        )
        revoked = 0
        if not platform_operator:
            revoked = self.context.sessions.revoke_all(principal_id)
        return OperatorOutcome(principal=updated, changed=changed, sessions_revoked=revoked)
