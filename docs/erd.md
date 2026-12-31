# Papita Unified Auth — Physical ERD & Data Stores

Physical PostgreSQL 18 schema and Redis key layout for `papita-unified-auth` (Track B). Conceptual definitions live in [`context.md`](context.md); runtime flows live in [`architecture.md`](architecture.md).

---

## 1. Entity-Relationship Diagram

```mermaid
erDiagram
    tenant ||--o{ tenant_membership : has
    tenant ||--o{ tenant_app_subscription : subscribes
    tenant ||--o{ channel_access_policy : governs
    tenant ||--o{ scope_instance : owns
    tenant ||--o{ custom_role_definition : defines
    tenant ||--o{ principal_role_grant : grants
    tenant ||--o{ audit_event : records

    principal ||--o{ external_identity : linked_to
    principal ||--o{ tenant_membership : joins

    app_registration ||--o{ app_manifest_version : versions
    app_registration ||--o{ tenant_app_subscription : enabled_for
    app_registration ||--o{ channel_access_policy : targets
    app_registration ||--o{ scope_instance : scopes
    app_registration ||--o{ custom_role_definition : extends
    app_registration ||--o{ principal_role_grant : authorizes

    tenant_membership ||--o{ channel_access_policy : bound_to
    tenant_membership ||--o{ principal_role_grant : receives

    scope_instance ||--o{ scope_instance : parent_of
    scope_instance ||--o{ principal_role_grant : narrows

    tenant {
        uuid id PK
        varchar slug UK
        varchar display_name
        varchar status
        timestamptz created_at
        timestamptz updated_at
    }

    principal {
        uuid id PK
        varchar primary_email
        boolean email_verified
        varchar display_name
        varchar status
        boolean platform_operator
        boolean mfa_enrolled
        timestamptz created_at
        timestamptz updated_at
    }

    external_identity {
        uuid id PK
        uuid principal_id FK
        varchar provider
        varchar issuer
        varchar subject
        timestamptz linked_at
    }

    app_registration {
        uuid id PK
        varchar slug UK
        varchar display_name
        varchar status
        text_array allowed_zones
        text_array require_mfa_zones
        varchar public_origin
        varchar vpn_origin
        varchar lan_origin
        text_array callback_uris
        varchar sync_webhook_url
        varchar m2m_token_prefix
        char64 m2m_token_hash
        uuid active_manifest_version_id FK
        timestamptz created_at
        timestamptz updated_at
    }

    app_manifest_version {
        uuid id PK
        uuid app_id FK
        int version_number
        varchar schema_version
        char64 manifest_sha256
        jsonb manifest_json
        timestamptz created_at
    }

    tenant_membership {
        uuid tenant_id PK
        uuid id PK
        uuid principal_id FK
        varchar membership_kind
        varchar status
        boolean tenant_admin
        uuid invited_by
        timestamptz expires_at
        timestamptz created_at
        timestamptz updated_at
    }

    tenant_app_subscription {
        uuid tenant_id PK
        uuid id PK
        uuid app_id FK
        boolean enabled
        text_array zone_ceiling
        bigint last_sync_revision
        timestamptz created_at
        timestamptz updated_at
    }

    channel_access_policy {
        uuid tenant_id PK
        uuid id PK
        uuid membership_id FK
        uuid app_id FK
        text_array allowed_zones
        boolean require_mfa
        int max_ticket_ttl_seconds
        timestamptz created_at
        timestamptz updated_at
    }

    scope_instance {
        uuid tenant_id PK
        uuid id PK
        uuid app_id FK
        varchar scope_type
        varchar external_scope_id
        uuid parent_scope_instance_id FK
        varchar display_name
        boolean active
        timestamptz synced_at
    }

    custom_role_definition {
        uuid tenant_id PK
        uuid id PK
        uuid app_id FK
        varchar role_code
        varchar display_name
        text_array permissions
        text_array assignable_scope_types
        int version
        boolean active
        timestamptz created_at
        timestamptz updated_at
    }

    principal_role_grant {
        uuid tenant_id PK
        uuid id PK
        uuid membership_id FK
        uuid app_id FK
        varchar role_source
        varchar role_code
        uuid scope_instance_id FK
        uuid granted_by
        timestamptz expires_at
        timestamptz revoked_at
        bigint sync_revision
        timestamptz created_at
    }

    audit_event {
        uuid tenant_id PK
        uuid id PK
        timestamptz occurred_at
        uuid actor_principal_id
        varchar actor_type
        varchar action
        varchar target_type
        varchar target_id
        varchar network_zone
        varchar correlation_id
        jsonb metadata_json
    }
```

---

## 2. RLS, Ownership & Immutability Classification

Runtime DB role: `papita_auth_app` (`NOBYPASSRLS`, created via `papita.data.migrations.create_app_role`). Every table with `tenant_id` enables `FORCE ROW LEVEL SECURITY` via `enable_tenant_rls` so `papita.testing.assert_rls_coverage` passes without exemptions.

### 2.1 Ring 1 — Global Control-Plane Tables (No `tenant_id` Column)

Accessed only via `TenantSessionFactory.unscoped_session(reason=...)` inside broker authentication, manifest publication, and platform-operator handlers:

- **`tenant`:** Root tenant registry (`status` in `{'active', 'suspended'}`). Unique `lower(slug)`.
- **`principal`:** Global person record (`status` in `{'invited', 'active', 'suspended', 'disabled'}`). Unique functional index on `lower(primary_email)`. `platform_operator` defaults to `false`.
- **`external_identity`:** Upstream OIDC link. Unique `(issuer, subject)` and index on `(principal_id)`. Rejects whitespace-padded subjects.
- **`app_registration`:** Onboarded application registry (`status` in `{'active', 'disabled'}`). Stores `m2m_token_prefix` + SHA-256 `m2m_token_hash` (`papita.auth.api_tokens`); plaintext is never persisted. Check constraint enforces `allowed_zones <@ ARRAY['public','vpn','lan']::text[]`.
- **`app_manifest_version`:** Immutable (`make_append_only("app_manifest_version", "papita_auth_app")`). Unique `(app_id, version_number)` and `(app_id, manifest_sha256)`.
- **`idempotency_record` & `outbox_event`:** Standard `papita.data.idempotency` and `papita.data.outbox` tables (`FOR UPDATE SKIP LOCKED` relay).

### 2.2 Ring 2 — Tenant-Owned Governance Tables (`(tenant_id, id)` Composite PK + `FORCE ROW LEVEL SECURITY`)

Accessed strictly through `TenantSessionFactory.tenant_session(tenant_id)`. Every intra-tenant relationship uses `papita.data.composite_fk` including `tenant_id` so cross-tenant references are physically impossible at the database constraint layer:

- **`tenant_membership`:** Links `(tenant_id, principal_id)` (unique). `membership_kind` in `{'internal', 'external_collaborator', 'external_client'}`. Optional `expires_at` enforces automatic time-boxed guest cutoffs.
- **`tenant_app_subscription`:** Enables an app for a tenant (`UK (tenant_id, app_id)`), caps allowed zones via `zone_ceiling`, and holds the atomic `last_sync_revision` counter (`UPDATE ... SET last_sync_revision = last_sync_revision + 1 RETURNING last_sync_revision`) used to stamp outbound `GrantSyncBatch` payloads.
- **`channel_access_policy`:** Per-member, per-app network-zone policy (`UK (tenant_id, membership_id, app_id)`). Composite FK `(tenant_id, membership_id) -> tenant_membership(tenant_id, id)`. Check constraint `max_ticket_ttl_seconds BETWEEN 60 AND 900` and `allowed_zones <@ ARRAY['public','vpn','lan']::text[]`.
- **`scope_instance`:** Synced scope tree (`UK (tenant_id, app_id, scope_type, external_scope_id)`). Self-referencing composite FK `(tenant_id, parent_scope_instance_id) -> scope_instance(tenant_id, id)` prevents a child scope from attaching to a parent in another tenant. Index on `(tenant_id, app_id, parent_scope_instance_id)`.
- **`custom_role_definition`:** Tenant-defined roles (`UK (tenant_id, app_id, role_code)`), optimistic lock `version`, `permissions` validated at write time against the app's active `AppAccessManifest`.
- **`principal_role_grant`:** Active and historical role assignments. Composite FKs to `tenant_membership(tenant_id, id)` and `scope_instance(tenant_id, id)`. Partial unique index `ON (tenant_id, membership_id, app_id, role_code, COALESCE(scope_instance_id, '00000000-0000-0000-0000-000000000000'::uuid)) WHERE revoked_at IS NULL` prevents duplicate active grants while preserving full revocation history.
- **`audit_event`:** Tenant-scoped governance audit log with **both** `enable_tenant_rls("audit_event")` **and** `make_append_only("audit_event", "papita_auth_app")` (`SELECT, INSERT` only; `UPDATE, DELETE` revoked). Platform-level events without a tenant write to a reserved sentinel system tenant `00000000-0000-0000-0000-000000000001` readable only by `platform_operator` sessions.

---

## 3. Redis Key Namespaces (`papita.redis.KeyBuilder`)

Redis is configured with `maxmemory-policy noeviction`. All keys are built through `KeyBuilder(service="papita-unified-auth", env=settings.environment)`:

- **Broker SSO Sessions (`RedisSessionStore`):** `pua:<env>:sess:<session_id>` — stores `principal_id`, `cognito_sub`, `amr` (MFA methods), `auth_time`, idle timeout `8h`, absolute cap `24h`, max concurrent sessions per principal `5` (fails closed on Redis error).
- **Principal Session Index (`RedisSessionStore`):** `pua:<env>:psess:<principal_id>` — tracks active broker session IDs so `SuspendPrincipal` / `LogoutEverywhere` revokes every session in `O(1)`.
- **Single-Use SSO Authorization Codes:** `pua:<env>:acode:<sha256(code)>` — `60s` TTL, consumed exclusively with Redis `GETDEL`, binds `(principal_id, broker_session_id, app_slug, tenant_id, redirect_uri, code_challenge_s256, nonce, verified_zone)`.
- **Auth Route Rate Limits (`SlidingWindowRateLimiter`, `FailurePolicy.CLOSED`):**
  - `pua:<env>:rl:authorize:<client_ip>`
  - `pua:<env>:rl:callback:<client_ip>`
  - `pua:<env>:rl:token:<app_slug>`

---

## 4. Downstream Application Local Tables (Sync Targets)

- **`Piggies-VetPharma-Track`:** Existing `tenant`, `app_user`, `external_identity`, `role`, `role_permission`, and `user_role` (`SiteRoleGrant`) tables already match the contract model; adds `applied_auth_sync_revision bigint NOT NULL DEFAULT 0` on `tenant` to enforce monotonic `GrantSyncBatch` application.
- **`save-ma-money`:** Adds `external_subject varchar(255) UNIQUE` on `papita_transactions.users` plus `papita_transactions.workspace_grants` (`(tenant_id/ledger_id, user_id, role_code, sync_revision)` with RLS) implementing `papita.auth.GrantRepository` while keeping existing `owner_id` columns intact for personal records.
