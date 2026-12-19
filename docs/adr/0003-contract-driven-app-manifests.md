# ADR-0003: Zero-hardcoded-app-knowledge access contracts (`AppAccessManifest`, `ScopeInstanceEvent`, `GrantSyncBatch`)

**Status:** Accepted  
**Date:** 2026-12-19

## Context

`Piggies-VetPharma-Track` authorizes operations across 14 modules, 38 permissions, 8 built-in roles, tenant-created custom roles, and a `site -> barn -> pen -> bin` hierarchy where `site` is the grant scope. `save-ma-money` authorizes personal and collaborative financial operations across 6 modules (`accounts`, `categories`, `transactions`, `movements`, `budgets`, `reports`) scoped to a `ledger` workspace. Future applications will introduce entirely different domain resources and scope trees.

If `papita-unified-auth` hardcoded role enums (`inventory_manager`, `veterinarian`, `ledger_owner`) or scope tables (`sites`, `ledgers`), every domain change in a downstream app would require coupled code deployments and migrations in `papita-unified-auth`.

## Decision

Enforce a strict **Inversion of Control** via shared declarative schemas in `papita.auth.contract` (`papita-project-framework`):

1. **`papita-unified-auth` contains zero domain-specific role, permission, or scope identifiers.** The only built-in permissions inside `papita-unified-auth` belong to its own governance plane (`pua.tenants:*`, `pua.principals:*`, `pua.apps:*`, `pua.grants:*`, `pua.channels:*`, `pua.audit:read`).
2. **Upward Manifest Registration (`App -> Hub`):**
   - Every onboarded application publishes a versioned, SHA-256-fingerprinted `AppAccessManifest` declaring:
     - `app_slug`, `display_name`, `schema_version` (`"1.0"`)
     - `modules[]` -> `submodules[]` -> `permissions[]` (`<resource>:<action>` compatible with `papita.auth.PermissionCatalog`, including `implies` rules)
     - `scope_types[]` (ordered parent->child hierarchy, e.g. `site` or `region -> site`)
     - `builtin_roles[]` (code, label, permission set, allowed `scope_types`, `tenant_wide` flag)
     - `capabilities` (`allows_custom_roles`, `supports_external_collaborators`, `supported_zones`)
   - `papita-unified-auth` stores immutable rows in `app_manifest_version` and dynamically renders its Admin Role/Grant Matrix from the active manifest JSON.
3. **Upward Scope Instance Sync (`App -> Hub`):**
   - Whenever an application creates, renames, or archives a grantable scope node (such as a `site` in `Piggies` or a `ledger` in `save-ma-money`), its `OutboxRelay` emits an idempotent `ScopeInstanceEvent` to `POST /internal/v1/scopes/sync` (`AuthMethod.SERVICE` + `IdempotencyKey`).
   - `papita-unified-auth` stores opaque `(tenant_id, app_id, scope_type, external_scope_id, display_name, parent_scope_instance_id)` rows—enough to validate grants and populate admin pickers without knowing business attributes of a farm or bank account.
4. **Downward Grant & Revocation Sync (`Hub -> App`):**
   - Whenever an admin mutates grants, custom roles, or principal status in `papita-unified-auth`, `OutboxWriter` records a transactional `GrantSyncBatch` carrying a monotonic per-`(tenant_id, app_id)` `sync_revision`.
   - `OutboxRelay` delivers the batch to the target app's `POST /internal/v1/auth-contract/grants-sync` (`IdempotencyKey` + HMAC/M2M bearer), updating the app's local PostgreSQL RLS `GrantRepository` (`user_role` / `workspace_grants`).
   - Target apps discard stale deliveries where `incoming.sync_revision <= applied_sync_revision` and provide a pull reconciliation endpoint (`GET /internal/v1/apps/{app_slug}/tenants/{tenant_id}/grants-snapshot`) for cold bootstrap or disaster recovery.

## Consequences

- **Positive:** Adding a 3rd or 4th application requires **zero Python, SQL, or React code changes** in `papita-unified-auth`—only publishing its `AppAccessManifest` and wiring the two `papita.auth.contract` endpoints.
- **Positive:** Safe manifest evolution: `papita-unified-auth` rejects breaking manifest removals while active grants still reference a removed role/scope unless an explicit migration mapping is supplied in the manifest.
- **Trade-off:** Scope display labels and grant rows are eventually consistent across the outbox boundary (typically `<200 ms` in-cluster), mitigated by synchronous `sync_revision` checks and pull-snapshot fallback.
