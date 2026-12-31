# ADR-0004: Platform-owned `tenant_admin` delegated administration and LAN break-glass recovery

**Status:** Accepted  
**Date:** 2026-12-30

## Context

Prior to this decision, only global `platform_operator` principals (`principal.platform_operator = true`) could authenticate to the private governance plane (`/api/v1/admin/*`) and administer tenants, memberships, applications, roles, grants, and channel policies (`PUA-014`). In practice, individual tenant/domain owners need delegated authority to manage users, allowed applications, custom roles, scoped grants, and network-zone policies strictly inside their own tenant without holding cross-tenant or platform-wide privileges.

Two structural questions must be settled:

1. **Governance boundary:** Is `tenant_admin` a platform-level membership attribute on `tenant_membership`, or a downstream application-contributed manifest role?
2. **Continuity during WAN / AWS Cognito outages:** Because authentication relies on AWS Cognito ([ADR-0001](0001-cognito-authn-native-authz-split.md)), a regional Cognito or WAN outage prevents operators from opening a new `/api/v1/admin/session/login` session even from the management LAN.

## Decision

1. **Platform-Owned Membership Attribute (`tenant_membership.tenant_admin`):**
   - `tenant_admin` is stored on the Ring 2 RLS-enforced `tenant_membership` table (`tenant_admin BOOLEAN NOT NULL DEFAULT FALSE`), **not** derived from any downstream `AppAccessManifest`. Keeping hub governance independent of downstream manifests preserves [ADR-0003](0003-contract-driven-app-manifests.md) (zero hardcoded application roles) and prevents a compromised or misconfigured application manifest from escalating privileges in `papita-unified-auth`.
   - **Mandatory perimeter & MFA:** Like `platform_operator`, a `tenant_admin` may sign in to and call `/api/v1/admin/*` **only** from `vpn` or `lan` (`require_zones("vpn", "lan")`) using a live, MFA-verified console session (`admin_session_idle_seconds`, `admin_session_absolute_seconds`) separated from end-user application SSO lifetimes and rate limiters.
   - **Strict tenant boundary (API + PostgreSQL `FORCE ROW LEVEL SECURITY`):**
     - A `tenant_admin` of tenant `T` (`active` principal, `active` and non-expired membership in `T` with `tenant_admin = true`) may read `T` (`GET /tenants` filtered to their own administered tenants; `GET /tenants/{T}`), toggle `enabled` on existing `tenant_app_subscription` rows for `T` **without** creating unsubscribed rows or widening `zone_ceiling` beyond the platform-assigned ceiling, invite/suspend/reinstate/revoke members in `T`, manage `tenant_admin` flags for other members in `T` (or `platform_operator` across any tenant; self-demotion by a non-operator `tenant_admin` is refused to prevent accidental tenant lockout), define/deactivate custom roles, assign/revoke grants, set `channel_access_policy` rows within `app_allowed_zones ∩ tenant_zone_ceiling`, and inspect `T`'s sync-status and audit events.
     - Every action targeting another tenant `T' != T` or any platform-wide resource (`POST|PATCH /tenants`, `/apps/*` mutations, `/principals/*` global status/sign-out, `/operators`, `/platform/audit-events`) is rejected with `403 ADMIN_FORBIDDEN`. All tenant mutations execute inside `sessions.tenant_session(T)` under `NOBYPASSRLS`.
     - Every delegated mutation writes an immutable `audit_event` with `actor_type = "tenant_admin"` (or `"platform_operator"` when an operator acts).

2. **Operator Lifecycle & LAN-Only Break-Glass Recovery:**
   - Platform operators are listed via `GET /api/v1/admin/operators` and promoted/demoted via `PUT /api/v1/admin/principals/{id}/platform-operator`.
   - **Last-active-operator guard:** Neither `PUT /principals/{id}/platform-operator` (demote) nor `PUT /principals/{id}/status` (disable) may remove the last `active` `platform_operator` via HTTP (`409 LAST_OPERATOR_PROTECTED`). Demoting an operator or `tenant_admin` immediately revokes their live sessions.
   - **CLI emergency controls (requires direct host/pod + database credentials):**
     - `papita-unified-auth revoke-operator --email <email>` demotes an operator in a single audited transaction (bypassing the HTTP last-operator guard when rotating compromised credentials out-of-band) and revokes their Redis sessions.
     - `papita-unified-auth break-glass-ticket --email <email> [--ttl-seconds 300]` mints a single-use, short-lived (`60..900s`, default `300s`), SHA-256-hashed recovery token in Redis for an existing active `platform_operator` and writes `operator.break_glass_issued` to the platform audit trail.
     - `POST /api/v1/admin/session/break-glass` is restricted strictly to `require_zones("lan")` (refused on `public` and `vpn`), rate-limited separately, consumes the single-use token atomically (`GETDEL`), opens an MFA-equivalent operator console session, and writes `operator.break_glass_signed_in` (or `operator.break_glass_denied`).

## Consequences

- **Positive:** Tenant administrators can self-manage day-to-day onboarding, custom roles, grants, and zone policies inside their own domain while platform operators retain exclusive control over tenant creation, app registration, subscription ceilings, and global principal disables.
- **Positive:** Platform operators retain auditable, local-LAN-only emergency console access when WAN or AWS Cognito is unreachable, without storing passwords in `papita-unified-auth`.
- **Trade-off:** Console sessions track whether they are admin-scoped (`purpose="admin"`) with shorter idle/absolute caps than end-user application SSO sessions.
