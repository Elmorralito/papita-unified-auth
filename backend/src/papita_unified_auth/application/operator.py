"""Use case behind the operator console's "who am I": the signed-in operator's own record."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from papita_unified_auth.application.admin import AdminContext
from papita_unified_auth.application.admin_ports import PrincipalRecord
from papita_unified_auth.domain.errors import RegistryEntityNotFoundError


@dataclass(frozen=True, slots=True)
class ReadOperator:
    """Read the signed-in operator so the console can greet them and show their state."""

    context: AdminContext

    def execute(self, principal_id: UUID) -> PrincipalRecord:
        """The operator's record; a principal that vanished mid-session is reported as not found."""
        record = self.context.store.get_principal(principal_id)
        if record is None:
            raise RegistryEntityNotFoundError("the operator does not exist")
        return record
