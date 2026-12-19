"""Pure governance rules validating custom roles and scoped grant assignments."""

from __future__ import annotations

import re
from collections.abc import Iterable
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from uuid import UUID

from papita_unified_auth.domain.entities import ScopeNode
from papita_unified_auth.domain.errors import (
    CustomRolesDisabledError,
    InvalidGrantScopeError,
    ManifestValidationError,
)

_ROLE_CODE_RE = re.compile(r"^[a-z][a-z0-9_.-]{0,63}$")


@dataclass(frozen=True, slots=True)
class ManifestRolePolicy:
    """Manifest-derived constraints governing tenant custom role definitions."""

    allows_custom_roles: bool
    builtin_role_codes: AbstractSet[str]
    declared_permissions: AbstractSet[str]
    declared_scope_types: AbstractSet[str]


@dataclass(frozen=True, slots=True)
class RoleRuleSpec:
    """Minimal role shape needed by pure domain grant validation."""

    role_code: str
    assignable_scope_types: frozenset[str]
    tenant_wide: bool
    active: bool = True


def validate_custom_role_definition(
    *,
    policy: ManifestRolePolicy,
    role_code: str,
    permissions: Iterable[str],
    assignable_scope_types: Iterable[str],
    tenant_wide: bool,
) -> tuple[frozenset[str], frozenset[str]]:
    """Validate a tenant custom role against the active application manifest.

    Returns:
        ``(validated_permissions, validated_scope_types)`` as immutable sets.
    """
    if not policy.allows_custom_roles:
        raise CustomRolesDisabledError("the target application does not allow custom roles")
    if not _ROLE_CODE_RE.fullmatch(role_code):
        raise ManifestValidationError(f"invalid custom role code {role_code!r}")
    if role_code in policy.builtin_role_codes:
        raise ManifestValidationError(f"custom role {role_code!r} collides with a built-in manifest role")

    perm_set = frozenset(permissions)
    if not perm_set:
        raise ManifestValidationError("custom role must include at least one permission")
    unknown_perms = perm_set - set(policy.declared_permissions)
    if unknown_perms:
        raise ManifestValidationError(
            f"custom role references undeclared permissions: {sorted(unknown_perms)}"
        )

    scope_set = frozenset(assignable_scope_types)
    unknown_scopes = scope_set - set(policy.declared_scope_types)
    if unknown_scopes:
        raise ManifestValidationError(
            f"custom role references undeclared scope types: {sorted(unknown_scopes)}"
        )
    if not tenant_wide and not scope_set:
        raise ManifestValidationError(
            "custom role must either allow tenant_wide assignment or list assignable_scope_types"
        )
    return perm_set, scope_set


def validate_role_grant_target(
    *,
    tenant_id: UUID,
    app_id: UUID,
    role: RoleRuleSpec,
    scope: ScopeNode | None,
) -> None:
    """Ensure a role grant's target ``ScopeNode`` matches tenant, app and manifest rules."""
    if not role.active:
        raise InvalidGrantScopeError(f"role {role.role_code!r} is inactive")
    if scope is None:
        if not role.tenant_wide:
            raise InvalidGrantScopeError(
                f"role {role.role_code!r} requires a scope instance of {sorted(role.assignable_scope_types)}"
            )
        return
    if scope.tenant_id != tenant_id or scope.app_id != app_id:
        raise InvalidGrantScopeError("scope instance does not belong to the target tenant and application")
    if not scope.active:
        raise InvalidGrantScopeError("cannot assign a grant to an inactive scope instance")
    if scope.scope_type not in role.assignable_scope_types:
        raise InvalidGrantScopeError(
            f"role {role.role_code!r} cannot be anchored at scope type {scope.scope_type!r}"
        )
