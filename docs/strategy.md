# Papita Unified Auth — Track B Delivery Strategy

Phased, risk-ordered execution plan for delivering `papita-unified-auth` on **Track B** ([ADR-0001](adr/0001-cognito-authn-native-authz-split.md), [ADR-0002](adr/0002-envoy-zone-bound-channel-tickets.md), [ADR-0003](adr/0003-contract-driven-app-manifests.md)).

---

## Milestone Order

### M0 — Shared Framework Primitives (`papita-project-framework`)

Deliver the minimal reusable contracts upstream so `papita-unified-auth` and all onboarded apps import a single versioned tag:

1. **`papita.auth.tokens`:** Deterministic `kid` header on asymmetric JWTs (`RS256`, `ES256`) + `TokenService.public_jwks(*purposes)` supporting `previous_public_keys` zero-downtime key rotation.
2. **`papita.web`:** `AccessZone` (`Literal["public", "vpn", "lan"]`) + `require_zones(*zones)` backed by `TrustedProxies`.
3. **`papita.auth.contract`:** `AppAccessManifest`, `ModuleSpec`, `ScopeTypeSpec`, `RoleTemplateSpec`, `ScopeInstanceEvent`, `GrantSyncBatch`, and pure manifest validation helpers.
4. **Release Gate:** Cut framework tag and verify `poetry run pytest`, `papita doctor secrets`, and `papita doctor project`.

### M1 — Repository Scaffold & PostgreSQL 18 RLS Data Model (`papita-unified-auth`)

Bootstrap `papita-unified-auth` from the Copier template (`TenancyMode.MULTI`, `frontend_profile="next-bff"`) and land the complete physical schema ([`erd.md`](erd.md)):

1. Run `copier copy` + `papita agents init` + `papita agents verify`.
2. Reversible Alembic revisions for Ring 1 global tables (`tenant`, `principal`, `external_identity`, `app_registration`, `app_manifest_version` append-only, `idempotency_record`, `outbox_event`) and Ring 2 tenant RLS tables (`tenant_membership`, `tenant_app_subscription`, `channel_access_policy`, `scope_instance`, `custom_role_definition`, `principal_role_grant`, `audit_event` RLS + append-only).
3. Pure `domain/` entities, `EffectiveAllowedZones` intersection logic, `ManifestValidator`, and domain errors.
4. **Verification Gate:** `assert_layer_imports`, `assert_rls_coverage`, append-only privilege tests, cross-tenant composite FK rejection tests, and Alembic upgrade/downgrade round-trip tests pass against PostgreSQL 18.

### M2 — Cognito OIDC Broker & `ES256` Envoy Channel Tickets (`papita-unified-auth` + Lab Edge)

Deliver the Slow-Path SSO broker and Fast-Path edge ticket minting:

1. Upstream Cognito adapter (`OidcProviderConfig` + `OidcIdTokenVerifier` + `CognitoIdentityDirectoryAdapter` for `AdminCreateUser` / `AdminDisableUser` / `AdminUserGlobalSignOut`).
2. `RedisSessionStore` (`__Host-pua_sso`) + single-use `GETDEL` authorization code store + `SlidingWindowRateLimiter` (`FailurePolicy.CLOSED`).
3. Broker endpoints (`/api/.well-known/jwks.json`, `/api/v1/sso/*`, `/internal/v1/sso/token`, `/internal/v1/channel/renew`) and minimal Next.js `(public-sso)` UI (`/sso/login`, `/sso/select-tenant`, `/sso/denied`).
4. Lab edge configuration (in the infrastructure GitOps repo, subject to plan -> human approval -> apply):
   - Listener `X-Papita-Zone` header stamping (`public`, `vpn`, `lan`) with client header stripping.
   - Envoy `SecurityPolicy` verifying `__Host-papita_ch` (`ES256`, `pur=="channel"`, `app==<slug>`, `zone==<listener>`) from in-cluster JWKS.
5. **Verification Gate:** Security tests proving:
   - Spoofed `X-Papita-Zone` from an untrusted peer fails closed (`403`),
   - A `vpn` `__Host-papita_ch` cookie replayed on `public` fails at Envoy (`403`),
   - A `piggies-vetpharma` `__Host-papita_ch` cookie replayed on `save-ma-money` fails at Envoy (`403`),
   - Reused authorization code fails (`401`),
   - Missing MFA on a `require_mfa=True` zone fails (`403 MFA_REQUIRED_FOR_ZONE`).

### M3 — Contract Registry, Scoped Grants & Transactional Outbox Sync (`papita-unified-auth`)

Deliver the zero-hardcoded-role governance core:

1. M2M endpoints (`POST /internal/v1/manifests`, `POST /internal/v1/scopes/sync`, `GET .../grants-snapshot`) authenticated with `pua_`-prefixed SHA-256 hashed tokens (`AuthMethod.SERVICE`).
2. Breaking-change detector on `PublishAppManifest` (blocks removing roles/scopes referenced by active grants unless `role_migrations` maps them).
3. Governance use cases & `/api/v1/admin/*` endpoints (`vpn`/`lan` locked): invites, channel policies, custom roles, scoped grants, and audit log queries.
4. `OutboxWriter` + `OutboxRelay` worker (`HttpGrantSyncPublisher`) with monotonic `sync_revision` per `(tenant_id, app_id)`.
5. **Verification Gate:** Out-of-order `GrantSyncBatch` delivery tests, idempotency replay tests (`assert_unsafe_routes_use_dependency`), and guest `expires_at` auto-cutoff tests.

### M4 — Dynamic Manifest-Driven Admin Workbench (`papita-unified-auth/frontend`)

Build the private (`vpn`/`lan` only) `@papita/next-bff` + `@papita/ui` governance console:

1. `proxy.ts` enforcing `__Host-session`, `'strict-dynamic'` nonce CSP, and `vpn`/`lan` zone check.
2. Principal directory, Cognito invite/suspend/global-sign-out actions, and interactive `public`/`vpn`/`lan` channel matrix.
3. Schema-driven Manifest Explorer, Custom Role Permission Matrix, Cascading Scope Grant Drawer, and Cursor-Paginated Audit Stream.
4. **Verification Gate:** Frontend `lint`, `typecheck`, unit tests, and Playwright E2E verifying that onboarding a synthetic mock app manifest renders its custom modules, roles, and scope pickers with zero frontend code edits.

### M5 — Downstream Application Onboarding (`Piggies-VetPharma-Track` & `save-ma-money`)

Onboard existing applications cleanly without breaking current production/preprod data:

1. **`Piggies-VetPharma-Track`:**
   - Export `PERMISSION_CATALOG` + 8 built-in roles + `site` scope type as `AppAccessManifest` v1.
   - Hook `site` create/update/deactivate outbox events to `POST /internal/v1/scopes/sync`.
   - Mount `POST /internal/v1/auth-contract/grants-sync` updating `role` / `user_role` (`SiteRoleGrant`) when `incoming.sync_revision > tenant.applied_auth_sync_revision`.
   - Switch BFF login/refresh to `papita-unified-auth` broker (`__Host-papita_ch` + `__Host-session`), retiring direct app-to-Cognito coupling.
2. **`save-ma-money`:**
   - Add `users.external_subject` + `papita_transactions.workspace_grants` (RLS-enabled) implementing `papita.auth.GrantRepository` while preserving `owner_id` on financial tables.
   - Export `ledger` scope type + 6-module `AppAccessManifest` v1; emit default personal `ledger` scope on user link.
   - Register `UnifiedOidcAuthProvider` in `_AUTH_PROVIDER_FACTORIES` (setting both `papita_access_token` and `__Host-papita_ch`) alongside local B0 dev fallback.

---

## Infrastructure Prerequisite Gates (Before Multi-App Public Exposure)

1. **CNI `NetworkPolicy` Enforcement Gate:** Verify on the Kubernetes cluster that default-deny `NetworkPolicy` blocks cross-namespace pod-to-pod traffic before exposing `/internal/v1/*` or onboarding a second public app.
2. **Redis Eviction Policy Gate:** Dedicated Redis database/instance for `papita-unified-auth` must report `maxmemory-policy noeviction`.
3. **Human Approval Gate:** All `git commit`, `git push`, Helm deploys, Envoy Gateway manifests, AWS Cognito IAM roles (`IdentityDirectoryPort`), and shared database migrations follow `plan -> show plan -> explicit human approval -> apply -> verify`.

---

## Always-On Automated Verification Suite

Every pull request across `M1`–`M5` must keep these checks green:

```bash
papita doctor secrets --root .
papita doctor project --root .
papita agents verify --root .
poetry run pytest -q
cd frontend && pnpm lint && pnpm typecheck && pnpm test
helm lint --strict deploy/chart -f deploy/chart/values.yaml -f deploy/chart/values.prod.yaml
```
