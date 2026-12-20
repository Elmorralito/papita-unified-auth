from __future__ import annotations

from datetime import UTC, datetime, timedelta
from uuid import uuid4

import pytest

from papita_unified_auth.domain import (
    ADMIN_WORKBENCH_ZONES,
    AppStatus,
    ChannelZoneDeniedError,
    CustomRolesDisabledError,
    EffectiveZonePolicy,
    InvalidGrantScopeError,
    ManifestRolePolicy,
    ManifestValidationError,
    MembershipExpiredError,
    MembershipKind,
    MembershipStatus,
    MfaRequiredForZoneError,
    PrincipalInactiveError,
    PrincipalStatus,
    RoleRuleSpec,
    RoleSource,
    ScopeNode,
    StaleSyncRevisionError,
    SyncRevision,
    TenantStatus,
    parse_zone,
    parse_zone_set,
    validate_custom_role_definition,
    validate_role_grant_target,
)


def make_policy(**overrides: object) -> EffectiveZonePolicy:
    defaults: dict[str, object] = {
        "principal_active": True,
        "membership_active": True,
        "app_active": True,
        "tenant_subscription_enabled": True,
        "app_allowed_zones": frozenset({"public", "vpn", "lan"}),
        "tenant_zone_ceiling": frozenset({"public", "vpn", "lan"}),
        "member_allowed_zones": frozenset({"vpn", "lan"}),
        "app_mfa_zones": frozenset({"public"}),
        "member_require_mfa": False,
        "max_ticket_ttl_seconds": 900,
        "membership_expires_at": None,
    }
    defaults.update(overrides)
    return EffectiveZonePolicy(**defaults)  # type: ignore[arg-type]


class TestZoneGovernance:
    def test_zone_parsing_and_admin_workbench_zones(self) -> None:
        assert parse_zone(" PUBLIC ") == "public"
        assert parse_zone_set(["vpn", "LAN"]) == ADMIN_WORKBENCH_ZONES
        with pytest.raises(ValueError, match="unsupported network zone"):
            parse_zone("dmz")

    def test_three_layer_intersection_allows_permitted_zone(self) -> None:
        now = datetime.now(UTC)
        policy = make_policy(max_ticket_ttl_seconds=600)
        assert policy.effective_zones(now=now) == frozenset({"vpn", "lan"})
        assert policy.evaluate_channel_access(zone="vpn", mfa_satisfied=False, now=now) == 600

    def test_denies_zone_outside_intersection(self) -> None:
        now = datetime.now(UTC)
        policy = make_policy()
        with pytest.raises(ChannelZoneDeniedError):
            policy.evaluate_channel_access(zone="public", mfa_satisfied=True, now=now)

    def test_enforces_mfa_on_public_or_member_flag(self) -> None:
        now = datetime.now(UTC)
        policy = make_policy(member_allowed_zones=frozenset({"public", "vpn"}))
        with pytest.raises(MfaRequiredForZoneError):
            policy.evaluate_channel_access(zone="public", mfa_satisfied=False, now=now)
        assert policy.evaluate_channel_access(zone="public", mfa_satisfied=True, now=now) == 900

        strict_member = make_policy(member_require_mfa=True)
        with pytest.raises(MfaRequiredForZoneError):
            strict_member.evaluate_channel_access(zone="vpn", mfa_satisfied=False, now=now)

    @pytest.mark.parametrize(
        "flag",
        ["principal_active", "membership_active", "app_active", "tenant_subscription_enabled"],
    )
    def test_inactive_actor_or_subscription_fails_closed(self, flag: str) -> None:
        now = datetime.now(UTC)
        policy = make_policy(**{flag: False})
        assert policy.effective_zones(now=now) == frozenset()
        with pytest.raises(PrincipalInactiveError):
            policy.evaluate_channel_access(zone="vpn", mfa_satisfied=True, now=now)

    def test_expired_guest_membership_fails_closed(self) -> None:
        now = datetime.now(UTC)
        expired = make_policy(membership_expires_at=now - timedelta(seconds=1))
        assert expired.effective_zones(now=now) == frozenset()
        with pytest.raises(MembershipExpiredError):
            expired.evaluate_channel_access(zone="vpn", mfa_satisfied=True, now=now)

        naive_future = (now + timedelta(hours=1)).replace(tzinfo=None)
        valid = make_policy(membership_expires_at=naive_future)
        assert valid.evaluate_channel_access(zone="lan", mfa_satisfied=False, now=now) == 900

    @pytest.mark.parametrize("bad_ttl", [0, 59, 901])
    def test_invalid_ticket_ttl_bounds_rejected(self, bad_ttl: int) -> None:
        with pytest.raises(ValueError, match="max_ticket_ttl_seconds"):
            make_policy(max_ticket_ttl_seconds=bad_ttl)


class TestEntitiesAndSyncRevision:
    def test_enums_and_monotonic_sync_revision(self) -> None:
        assert TenantStatus.ACTIVE == "active"
        assert PrincipalStatus.ACTIVE == "active"
        assert MembershipKind.EXTERNAL_COLLABORATOR == "external_collaborator"
        assert MembershipStatus.ACTIVE == "active"
        assert AppStatus.ACTIVE == "active"
        assert RoleSource.MANIFEST_BUILTIN == "manifest_builtin"

        rev = SyncRevision(0).next_revision()
        assert rev.value == 1
        assert rev.ensure_newer(5).value == 5
        with pytest.raises(StaleSyncRevisionError):
            rev.ensure_newer(1)
        with pytest.raises(ValueError, match="non-negative"):
            SyncRevision(-1)


class TestGovernanceRules:
    def test_custom_role_validation(self) -> None:
        base_policy = ManifestRolePolicy(
            allows_custom_roles=True,
            builtin_role_codes={"tenant_admin", "inventory_manager"},
            declared_permissions={"stock:read", "stock:write", "counts:read"},
            declared_scope_types={"site"},
        )
        perms, scopes = validate_custom_role_definition(
            policy=base_policy,
            role_code="night_auditor",
            permissions=["stock:read", "counts:read"],
            assignable_scope_types=["site"],
            tenant_wide=False,
        )
        assert perms == frozenset({"stock:read", "counts:read"})
        assert scopes == frozenset({"site"})

        with pytest.raises(CustomRolesDisabledError):
            validate_custom_role_definition(
                policy=ManifestRolePolicy(
                    allows_custom_roles=False,
                    builtin_role_codes=set(),
                    declared_permissions={"stock:read"},
                    declared_scope_types={"site"},
                ),
                role_code="custom",
                permissions=["stock:read"],
                assignable_scope_types=["site"],
                tenant_wide=False,
            )

        with pytest.raises(ManifestValidationError, match="invalid custom role code"):
            validate_custom_role_definition(
                policy=base_policy,
                role_code="99-BAD",
                permissions=["stock:read"],
                assignable_scope_types=["site"],
                tenant_wide=False,
            )

        with pytest.raises(ManifestValidationError, match="collides"):
            validate_custom_role_definition(
                policy=base_policy,
                role_code="tenant_admin",
                permissions=["stock:read"],
                assignable_scope_types=[],
                tenant_wide=True,
            )

        with pytest.raises(ManifestValidationError, match="at least one permission"):
            validate_custom_role_definition(
                policy=base_policy,
                role_code="empty_role",
                permissions=[],
                assignable_scope_types=["site"],
                tenant_wide=False,
            )

        with pytest.raises(ManifestValidationError, match="undeclared permissions"):
            validate_custom_role_definition(
                policy=base_policy,
                role_code="bad_perm",
                permissions=["stock:delete"],
                assignable_scope_types=["site"],
                tenant_wide=False,
            )

        with pytest.raises(ManifestValidationError, match="undeclared scope types"):
            validate_custom_role_definition(
                policy=base_policy,
                role_code="bad_scope",
                permissions=["stock:read"],
                assignable_scope_types=["ledger"],
                tenant_wide=False,
            )

        with pytest.raises(ManifestValidationError, match="tenant_wide"):
            validate_custom_role_definition(
                policy=base_policy,
                role_code="unscoped",
                permissions=["stock:read"],
                assignable_scope_types=[],
                tenant_wide=False,
            )

    def test_role_grant_target_validation(self) -> None:
        tid = uuid4()
        aid = uuid4()
        site_node = ScopeNode(
            id=uuid4(),
            tenant_id=tid,
            app_id=aid,
            scope_type="site",
            external_scope_id="site-north",
            parent_scope_instance_id=None,
            display_name="North Farm",
        )
        scoped_role = RoleRuleSpec(
            role_code="inventory_manager",
            assignable_scope_types=frozenset({"site"}),
            tenant_wide=False,
        )
        wide_role = RoleRuleSpec(
            role_code="tenant_admin",
            assignable_scope_types=frozenset(),
            tenant_wide=True,
        )

        validate_role_grant_target(tenant_id=tid, app_id=aid, role=scoped_role, scope=site_node)
        validate_role_grant_target(tenant_id=tid, app_id=aid, role=wide_role, scope=None)

        with pytest.raises(InvalidGrantScopeError, match="requires a scope"):
            validate_role_grant_target(tenant_id=tid, app_id=aid, role=scoped_role, scope=None)

        with pytest.raises(InvalidGrantScopeError, match="inactive"):
            validate_role_grant_target(
                tenant_id=tid,
                app_id=aid,
                role=RoleRuleSpec("r", frozenset({"site"}), tenant_wide=False, active=False),
                scope=site_node,
            )

        foreign_node = ScopeNode(
            id=uuid4(),
            tenant_id=uuid4(),
            app_id=aid,
            scope_type="site",
            external_scope_id="site-other",
            parent_scope_instance_id=None,
            display_name="Foreign Site",
        )
        with pytest.raises(InvalidGrantScopeError, match="does not belong"):
            validate_role_grant_target(tenant_id=tid, app_id=aid, role=scoped_role, scope=foreign_node)

        inactive_node = ScopeNode(
            id=uuid4(),
            tenant_id=tid,
            app_id=aid,
            scope_type="site",
            external_scope_id="site-archived",
            parent_scope_instance_id=None,
            display_name="Archived Site",
            active=False,
        )
        with pytest.raises(InvalidGrantScopeError, match="inactive scope"):
            validate_role_grant_target(tenant_id=tid, app_id=aid, role=scoped_role, scope=inactive_node)

        wrong_type_node = ScopeNode(
            id=uuid4(),
            tenant_id=tid,
            app_id=aid,
            scope_type="ledger",
            external_scope_id="ledger-1",
            parent_scope_instance_id=None,
            display_name="Ledger 1",
        )
        with pytest.raises(InvalidGrantScopeError, match="cannot be anchored"):
            validate_role_grant_target(tenant_id=tid, app_id=aid, role=scoped_role, scope=wrong_type_node)
