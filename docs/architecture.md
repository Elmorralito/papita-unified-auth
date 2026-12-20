# Papita Unified Auth — Track B Architecture

Structural blueprint for `papita-unified-auth` under **Track B** ([ADR-0001](adr/0001-cognito-authn-native-authz-split.md), [ADR-0002](adr/0002-envoy-zone-bound-channel-tickets.md), [ADR-0003](adr/0003-contract-driven-app-manifests.md)). Vocabulary and requirements live in [`context.md`](context.md); physical tables live in [`erd.md`](erd.md); milestone order lives in [`strategy.md`](strategy.md).

---

## 1. End-to-End Topology (Control Plane vs. Data Plane)

```text
                       ┌───────────────────────────────────────────────────────────┐
                       │                 HOP 1: ENVOY GATEWAY (EDGE)               │
Browser ──HTTPS:443───►│ • Terminates TLS + checks CloudFront X-Origin-Verify      │
(Public / VPN / LAN)   │ • Rate-limits (BackendTrafficPolicy)                      │
                       │ • Strips spoofed X-Papita-* headers                       │
                       │ • Stamps trusted X-Papita-Zone: public | vpn | lan        │
                       └─────────────┬─────────────────────────────────┬───────────┘
                                     │                                 │
          SLOW PATH (~0.1% traffic)  │                                 │ FAST PATH (~99.9% traffic)
          Login / SSO Handoff        │                                 │ Envoy jwt_authn verifies
          (auth.<LAB_DOMAIN>)        │                                 │ __Host-papita_ch in RAM (<0.2 ms):
                                     ▼                                 │ sig + pur=="channel" +
                       ┌─────────────────────────────┐                 │ app==<slug> + zone==<listener>
                       │     papita-unified-auth     │                 ▼
                       │  • Cognito OIDC+PKCE client │   ┌───────────────────────────────────┐
                       │  • Redis __Host-pua_sso     │   │      Onboarded App Channel        │
                       │  • Zone & MFA policy engine │   │ (Piggies-VetPharma / save-ma-money│
                       │  • Mints ES256 channel JWT  │   │  / future apps)                   │
                       │  • Manifest & Grant Hub     │   │ • Own BFF session (__Host-session)│
                       └──────┬──────────────┬───────┘   │ • Local papita.auth.Authorizer    │
                              │              │           │ • Local PostgreSQL RLS enforcement│
           OIDC / Admin API   │              │ ClusterIP └─────────────────▲─────────────────┘
                              ▼              │ OutboxRelay +               │
                       ┌──────────────┐      │ Backchannel Code/Renew      │
                       │ AWS Cognito  │      └─────────────────────────────┘
                       │ (AuthN Only) │
                       └──────────────┘
```

### Request Lifecycles

1. **Cold Sign-In & Channel Bootstrap (Slow Path):**
   - User visits `https://piggies.<LAB_DOMAIN>/` without `__Host-papita_ch` or `__Host-session`.
   - App's narrow public `/login` route initiates OIDC+PKCE (`S256`, sealed `state` + `nonce` cookie) and redirects browser to `https://auth.<LAB_DOMAIN>/sso/authorize?client_id=piggies-vetpharma&...`.
   - Envoy stamps `X-Papita-Zone: public` (or `vpn` / `lan` on private listeners).
   - If the user has no active `__Host-pua_sso` broker session in `RedisSessionStore`, `papita-unified-auth` redirects upstream to AWS Cognito (`PKCE S256` + `nonce`), verifies the returned Cognito ID token via `papita.auth.OidcIdTokenVerifier` (`require_email_verified=True`), resolves `(issuer, sub) -> Principal`, verifies `principal.status == "active"`, and creates `__Host-pua_sso`.
   - `papita-unified-auth` evaluates `EffectiveAllowedZones(tenant, principal, app)` against `AccessZone` and checks `require_mfa` against session `amr`. If denied, it records an `audit_event` and renders an explicit zone/MFA denial screen (`403`).
   - If permitted, `papita-unified-auth` stores a single-use authorization code (`60s` TTL in Redis) and redirects back to `https://piggies.<LAB_DOMAIN>/api/auth/sso/callback`.
   - App BFF calls `POST http://papita-unified-auth-api.papita-auth.svc:8000/internal/v1/sso/token` over ClusterIP with `code`, `code_verifier`, M2M bearer credential, and forwarded `X-Papita-Zone`.
   - `papita-unified-auth` atomically consumes the code (`GETDEL`), mints **both** `id_token` (`purpose="app_identity"`, `ES256`, `5m` TTL) and `channel_ticket` (`purpose="channel"`, `ES256`, `15m` TTL, `app="piggies-vetpharma"`, `zone="public"`), and returns them.
   - App BFF verifies `id_token`, creates its local app session (`__Host-session`), and sets `__Host-papita_ch` (`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=900`) on `piggies.<LAB_DOMAIN>`.

2. **Authorized Business Traffic (Fast Path — 99.9% of requests):**
   - Browser sends `Cookie: __Host-papita_ch=<jwt>; __Host-session=<opaque>` to `https://piggies.<LAB_DOMAIN>/api/v1/stock/...`.
   - Envoy Gateway validates `__Host-papita_ch` in C++ RAM against cached JWKS from `papita-unified-auth` (`cacheDuration: 300s`) and asserts `pur == "channel"`, `app == "piggies-vetpharma"`, and `zone == "public"`. Zero network hops to `papita-unified-auth` or AWS Cognito.
   - Inside the app, `papita.auth.Authorizer` loads live grants from the app's local PostgreSQL RLS `GrantRepository` (`SiteRoleGrant` / `workspace_grants`).

3. **Silent 15-Minute Channel Renewal (Zero Top-Level Redirects):**
   - At `T - 120s` before `__Host-papita_ch` expires, the app client calls its own BFF `POST /api/auth/channel/refresh` (CSRF-protected + authenticated by `__Host-session`).
   - App BFF calls `POST /internal/v1/channel/renew` over ClusterIP passing `principal_id`, `broker_session_id`, `tenant_id`, and Envoy-stamped `X-Papita-Zone`.
   - `papita-unified-auth` checks `RedisSessionStore` + live `EffectiveAllowedZones` and returns a fresh `15m` `channel_ticket` (or `401`/`403` if revoked, causing the BFF to clear both cookies immediately).

4. **Immediate Revocation & Grant Propagation (Async Push + Bounded Fallback):**
   - Admin revokes a grant, disables a user, or removes `public` zone permission in `papita-unified-auth` (`vpn`/`lan` Admin Workbench).
   - Within the same PostgreSQL transaction, `OutboxWriter` enqueues `grant.sync.v1` (and `principal.revoked.v1` when applicable) with monotonic `sync_revision`.
   - `OutboxRelay` pushes the payload over ClusterIP to each subscribed app (`<1s` typical latency), immediately updating local RLS grant rows and evicting revoked app sessions. Even if an app pod is temporarily unreachable, Envoy enforces hard cutoff within `<= 15m` when `__Host-papita_ch` expires.

---

## 2. Shared Framework Extensions (`papita-project-framework` Milestone `M0`)

Three small, reusable extensions are added upstream in `papita-project-framework` before scaffolding `papita-unified-auth` so every Papita service shares one typed wire contract:

### 2.1 `papita.auth.tokens` — `kid` Header & `TokenService.public_jwks()`

- Deterministic key identifier for asymmetric keys (`RS256`, `ES256`): `kid = base64url_nopad(sha256(spki_der)[:16])`.
- `TokenService.issue()` includes `"kid": material.signing_kid` in the JWT header for asymmetric purposes (`HS256` behavior unchanged).
- `TokenService.public_jwks(*purposes: str) -> dict[str, list[dict[str, Any]]]` exports RFC 7517 public JWKs (`kty`, `crv`/`n`/`e`, `alg`, `use="sig"`, `kid`) for both the active signing key and all `previous_public_keys` of the requested asymmetric purposes, rejecting `HS256` purposes with `ValueError`.

### 2.2 `papita.web` — `AccessZone` Dependency

- `NetworkZone = Literal["public", "vpn", "lan"]`.
- `access_zone(request: Request) -> NetworkZone`: reads `X-Papita-Zone` **only** when `TrustedProxies.is_trusted(peer)` is `True` and the header value is in `{"public", "vpn", "lan"}`; otherwise raises `ForbiddenError(code="UNTRUSTED_NETWORK_ZONE")` (fail-closed).
- ` require_zones(*allowed: NetworkZone)` route dependency factory used to lock `/admin/*` and `/api/v1/admin/*` to `("vpn", "lan")`.

### 2.3 `papita.auth.contract` — Declarative Multi-App Contract Models

Pure data contracts shared by `papita-unified-auth` and all onboarded apps:

```python
# Conceptual structure of papita.auth.contract (schema_version = "1.0")
AppAccessManifest:
  schema_version: Literal["1.0"]
  app_slug: str                       # e.g. "piggies-vetpharma", "save-ma-money"
  display_name: str
  modules: tuple[ModuleSpec, ...]     # module -> submodules -> permissions (<resource>:<action>)
  permission_implies: Mapping[str, tuple[str, ...]]
  scope_types: tuple[ScopeTypeSpec, ...]  # e.g. (ScopeTypeSpec(code="site", parent=None),)
  builtin_roles: tuple[RoleTemplateSpec, ...]
  capabilities: AppCapabilitiesSpec   # allows_custom_roles, supports_external_collaborators, supported_zones
  role_migrations: Mapping[str, str]  # optional old_role_code -> replacement_role_code

ScopeInstanceEvent:
  app_slug: str
  tenant_id: UUID
  operation: Literal["upsert", "deactivate"]
  scope_type: str
  external_scope_id: str
  parent_external_scope_id: str | None
  display_name: str
  occurred_at: datetime

GrantSyncBatch:
  app_slug: str
  tenant_id: UUID
  sync_revision: int                  # strictly monotonic per (tenant_id, app_id)
  custom_roles: tuple[CustomRoleSyncItem, ...]
  principal_states: tuple[PrincipalGrantSnapshot, ...]  # full replacement state for listed principals
  revoked_principal_ids: tuple[UUID, ...]
```

---

## 3. Concrete App Manifests (Proving Zero Hardcoded Roles)

`papita-unified-auth` ingests both applications below as pure `AppAccessManifest` data rows:

### 3.1 `Piggies-VetPharma-Track` Manifest Summary

- **`app_slug`:** `"piggies-vetpharma"`
- **`scope_types`:** `[{"code": "site", "label": "Farm / Site", "parent": null}]` (`barn -> pen -> bin` continue to resolve upward to `site` inside `Piggies`'s local `ScopeResolver`).
- **`modules` (14 modules, 38 permissions):** `catalog`, `locations`, `feed_mill`, `procurement` (submodules: `suppliers`, `purchase_orders`, `receipt_imports`, `purchase_requests`), `lots`, `stock`, `ledger`, `transfers`, `counts`, `replenishment`, `compliance` (`vfd`, `animal_groups`), `insights` (`view`, `cost.view`), `tenant_settings`, `authorization`.
- **`builtin_roles` (8):** `tenant_admin` (`tenant_wide=True`), `director` (`tenant_wide=True` or `site`-scoped), `inventory_manager` (`site`), `approver` (`site`), `veterinarian` (`site`), `barn_staff` (`site`), `procurement_specialist` (`site`), `procurement_viewer` (`site`).
- **`capabilities`:** `allows_custom_roles=True`, `supports_external_collaborators=True` (external veterinarians / auditors), `supported_zones=("public", "vpn", "lan")`.

### 3.2 `save-ma-money` Manifest Summary

- **`app_slug`:** `"save-ma-money"`
- **`scope_types`:** `[{"code": "ledger", "label": "Financial Ledger / Workspace", "parent": null}]` (a personal user's default workspace is a single `ledger` scope instance `external_scope_id=str(owner_user_id)`).
- **`modules` (6 modules, 13 permissions):**
  - `accounts` (`accounts:read`, `accounts:write`)
  - `categories` (`categories:read`, `categories:write`)
  - `transactions` (`transactions:read`, `transactions:write`, `transactions:reconcile`)
  - `movements` (`movements:read`, `movements:write`)
  - `budgets` (`budgets:read`, `budgets:write`)
  - `reports` (`reports:read`, `reports:export`)
- **`builtin_roles` (4):**
  - `ledger_owner` (all 13 permissions on `ledger`)
  - `bookkeeper` (`accounts:read`, `categories:*`, `transactions:*`, `movements:*`, `reports:read`)
  - `budget_planner` (`accounts:read`, `categories:read`, `budgets:*`, `reports:read`)
  - `auditor` (`*:read`, `reports:export` — ideal for external accountant / collaborator)
- **`capabilities`:** `allows_custom_roles=True`, `supports_external_collaborators=True`, `supported_zones=("public", "vpn", "lan")`.

---

## 4. Deployable Processes & Hexagonal Backend Layout

Built from the `papita-project-framework` Copier template (`TenancyMode.MULTI`, `frontend_profile="next-bff"`):

- **`api` (`backend/src/papita_unified_auth`):** Hexagonal FastAPI service (`papita.web.create_app`).
- **`worker` (`backend` image, `args: [worker]`):** Runs `papita.jobs.run_outbox_relay` (`FOR UPDATE SKIP LOCKED`) delivering `GrantSyncBatch` webhooks and Cognito directory reconciliation jobs, plus scheduled `purge_expired` on idempotency and expired guest memberships.
- **`web` (`frontend/`):** Next.js App Router (`@papita/next-bff` + `@papita/ui`) serving two distinct route groups:
  - `(public-sso)`: minimal `/sso/*` login/tenant-picker/zone-denied screens safe for `auth.<LAB_DOMAIN>` on all zones.
  - `(admin-workbench)`: `/admin/*` governance console strictly gated at both Gateway/Ingress and `proxy.ts` to `vpn` and `lan`.

### Layer Responsibilities (Enforced by `assert_layer_imports`)

- **`domain/` (imports only Python stdlib + `papita.core`):**
  - Entities & value objects: `Principal`, `TenantMembership`, `NetworkZone`, `EffectiveZoneSet`, `ManifestValidator`, `RoleGrantRule`, `SyncRevision`.
  - Domain errors (registered in `ErrorRegistry`): `ChannelZoneDeniedError` (`403`), `MfaRequiredForZoneError` (`403`), `ManifestValidationError` (`422`), `ManifestBreakingChangeError` (`409`), `UnknownManifestPermissionError` (`422`), `InvalidGrantScopeError` (`422`), `MembershipExpiredError` (`403`).
- **`application/` (imports `domain/` only):**
  - Ports (`Protocol`s): `IdentityDirectoryPort` (Cognito admin lifecycle), `UpstreamOidcPort`, `BrokerSessionPort`, `AuthzCodeStorePort`, `ManifestRepositoryPort`, `ScopeInstanceRepositoryPort`, `GrantRepositoryPort`, `ChannelPolicyRepositoryPort`, `AuditTrailPort`, `OutboxPort`.
  - Use cases (one command/query per handler, one `UnitOfWork` per write):
    - `StartSsoAuthorize`, `CompleteCognitoCallback`, `ExchangeSsoCode`, `RenewChannelTicket`, `LogoutEverywhere`
    - `InvitePrincipal`, `SuspendPrincipal`, `RevokeMembership`
    - `RegisterApp`, `PublishAppManifest`, `SyncScopeInstances`
    - `UpsertChannelAccessPolicy`, `CreateCustomRole`, `AssignPrincipalGrant`, `RevokePrincipalGrant`, `BuildTenantGrantsSnapshot`
- **`infrastructure/` (imports `application/`, `domain/`, `papita.*`, `boto3`, `httpx`):**
  - SQLAlchemy 2.0 ORM models + RLS repositories (`TenantSessionFactory`, `unscoped_session(reason=...)` strictly for pre-tenant broker lookups and outbox relay).
  - `CognitoIdentityDirectoryAdapter` (`AdminCreateUser`, `AdminDisableUser`, `AdminUserGlobalSignOut` via IAM role / IRSA, zero static AWS keys in code).
  - `PapitaTokenBrokerAdapter` (`TokenService` with `sso_session`, `channel`, `app_identity` `KeySpec`s + `public_jwks("channel", "app_identity")`).
  - `RedisBrokerSessionAdapter` (`RedisSessionStore`) + `RedisAuthzCodeStore` (`GETDEL` atomic single-use codes).
  - `HttpGrantSyncPublisher` (signs outbound `GrantSyncBatch` deliveries to onboarded apps).
- **`presentation/` (imports `application/`, `papita.web`):**
  - FastAPI routers, Pydantic v2 request/response schemas, `AccessZone` guards, `IdempotencyKey`, `SlidingWindowRateLimiter`, and DI providers.

---

## 5. HTTP & M2M Surface

### 5.1 Public + Private Broker Surface (`https://auth.<LAB_DOMAIN>`)

- `GET /api/health/live`, `GET /api/health/ready` — Liveness and critical Postgres/Redis readiness (no tenant counts).
- `GET /api/.well-known/openid-configuration`, `GET /api/.well-known/jwks.json` — Public `ES256` verification keys for `channel` and `app_identity` purposes (consumed in-cluster by Envoy Gateway and onboarded apps).
- `GET /api/v1/sso/authorize` — Validates `client_id`, `redirect_uri`, `code_challenge` (`S256`), `state`, `nonce`, and `AccessZone`.
- `GET /api/v1/sso/cognito/callback` — Completes upstream Cognito code exchange (`SlidingWindowRateLimiter` `FailurePolicy.CLOSED`).
- `POST /api/v1/sso/select-tenant` — Resolves multi-tenant membership choice when an app login does not pre-specify `tenant_slug` (`IdempotencyKey` + `CsrfConfig`).
- `POST /api/v1/sso/logout` — Revokes `RedisSessionStore` broker session and broadcasts downstream session eviction (`CsrfConfig`).

### 5.2 Private Governance API (`vpn` & `lan` ONLY — Physically Unrouted on `public` + `require_zones("vpn", "lan")`)

All `POST`/`PUT`/`PATCH`/`DELETE` routes below require `IdempotencyKey` + `CsrfConfig` + live `pua.*` authorization:

- `/api/v1/admin/tenants` — List/create/update tenants and `tenant_app_subscription` zone ceilings.
- `/api/v1/admin/principals` — Invite internal/external principals, view linked identities, suspend/disable, force global sign-out.
- `/api/v1/admin/apps` — Register onboarded apps, rotate `pua_m2m_` credentials, inspect manifest versions and diff permissions.
- `/api/v1/admin/tenants/{tenant_id}/channel-policies` — Manage per-member, per-app `allowed_zones` (`public`, `vpn`, `lan`) and `require_mfa`.
- `/api/v1/admin/tenants/{tenant_id}/apps/{app_slug}/roles` — View manifest built-in roles; create/update/archive tenant custom roles.
- `/api/v1/admin/tenants/{tenant_id}/apps/{app_slug}/scopes` — Browse synced scope trees (`site`, `ledger`, etc.).
- `/api/v1/admin/tenants/{tenant_id}/grants` — Assign or revoke `(membership, app, role_code, scope_instance_id, expires_at)` grants.
- `/api/v1/admin/tenants/{tenant_id}/audit-events` — Cursor-paginated (`papita.core.cursors`) read-only audit explorer.

### 5.3 Cluster-Internal M2M Surface (`ClusterIP` + `NetworkPolicy` ONLY — Never Routed on Any Gateway/Ingress)

Authenticated via `api_tokens.verify` (`pua_m2m_` SHA-256 hashed per-app credential -> `AuthMethod.SERVICE`):

- `POST /internal/v1/sso/token` — Single-use `GETDEL` code + PKCE `code_verifier` exchange returning `{id_token, channel_ticket, expires_in}` (exempt from `IdempotencyKey` in route-policy test because `code` itself is atomic single-use replay-protected).
- `POST /internal/v1/channel/renew` — Validates active `broker_session_id` + `AccessZone` and mints a fresh `15m` `channel_ticket` (`IdempotencyKey`).
- `POST /internal/v1/manifests` — Upserts/versions caller app's `AppAccessManifest` (`IdempotencyKey`).
- `POST /internal/v1/scopes/sync` — Upserts/deactivates caller app's `ScopeInstanceEvent` batch (`IdempotencyKey`).
- `GET /internal/v1/apps/{app_slug}/tenants/{tenant_id}/grants-snapshot` — Full current `(sync_revision, custom_roles, grants)` snapshot for cold start or reconciliation.

---

## 6. Dynamic Admin Workbench (`@papita/next-bff` + `@papita/ui`)

The Workbench contains **zero app-specific TypeScript files**. Every authorization view is driven by the JSON structure of `AppAccessManifest`:

1. **Principal & Zone Matrix (`/admin/principals`):** Shows each user's status (`active`, `invited`, `suspended`), MFA enrollment badge, tenant memberships (with guest expiry countdown), and interactive `public` / `vpn` / `lan` toggle chips per subscribed app.
2. **Contract Explorer (`/admin/apps/[slug]`):** Renders the active manifest version hash, module -> submodule -> permission tree (`implies` edges shown inline), scope hierarchy diagram, and outbox sync health (`last_sync_revision`, pending events).
3. **Dynamic Role Builder (`/admin/apps/[slug]/roles`):** Enabled automatically when `manifest.capabilities.allows_custom_roles == true`; renders grouped module/submodule permission checkboxes directly from `manifest.modules`.
4. **Scoped Grant Drawer (`/admin/tenants/[tid]/grants`):** Cascading selector: `Principal -> App -> Role -> Scope Picker` (populated from `scope_instance` rows matching `role.assignable_scope_types`, or disabled automatically for `tenant_wide` roles) + optional `expires_at` date picker.
5. **Audit Stream (`/admin/audit`):** Filterable by zone (`public`/`vpn`/`lan`), action (`channel.denied`, `grant.assigned`, `principal.disabled`), principal, and correlation ID.

---

## 7. Perimeter, Helm & NetworkPolicy Architecture

Deployed via `deploy/chart` depending on `papita-app-lib`:

- **Public `HTTPRoute` (`publicRoute`):** Exposes **only** `/sso` and `/api/v1/sso` on `auth.<LAB_DOMAIN>` via Envoy Gateway `public` (requires `originVerify` header from CloudFront). `/admin`, `/api/v1/admin`, `/internal`, and `/metrics` are **not** matched on `publicRoute`.
- **Private `Ingress` / VPN `HTTPRoute`:** Exposes `/` and `/api` on `auth.example.internal` / `auth.<TAILNET>.ts.net` with `allowedSourceRanges` restricted to Tailscale VPN and management LAN CIDRs (`192.0.2.0/24`).
- **Default-Deny `NetworkPolicy` (`papita.networkpolicy.defaultDeny`):**
  - `api` allows ingress from `web`, `gateway`, `ingress`, and labeled onboarded-app namespaces (`papita.io/auth-client: "true"`) on port `8000` only; allows egress to `dns`, `database` (`misc-core-postgres`), `redis`, `https` (AWS Cognito OIDC/API), and labeled onboarded-app webhook Services.
  - **Hard Prerequisite Gate:** Cluster CNI must enforce `NetworkPolicy` (verified with a live cross-namespace deny probe before exposing a second public application).

---

## 8. Milestone M2 Implementation Notes (Broker)

- **Route placement:** Browser SSO lives under `/api/v1/sso/*` and the JWKS under `/api/.well-known/jwks.json`. The machine routes `POST /internal/v1/sso/token` and `POST /internal/v1/channel/renew` are mounted **outside** the `/api` prefix, so no `/api` route (public or VPN) matches them.
- **Machine credentials:** Applications present `Authorization: Bearer pua_…`. The framework requires a 2–6 letter prefix (`pua_`), and only the SHA-256 digest is stored in `app_registration.m2m_token_hash`.
- **Idempotency:** `POST /internal/v1/channel/renew` and `POST /api/v1/sso/logout` require `Idempotency-Key`. `POST /internal/v1/sso/token` is exempt by design: the authorization code is single-use, so a replay returns `401` and cannot mint a second bundle.
- **Cognito MFA evidence:** Cognito computes the `acr` and `amr` claims itself (for example `["pwd", "otp", "mfa"]`); a Pre Token Generation trigger cannot add or change them. The broker treats a sign-in as MFA-verified only when `amr` lists a second factor, so a token without `amr` fails closed. Two conditions decide whether `amr` is meaningful: the pool must use managed login (the classic hosted UI always reports the lowest level), and federated sign-ins carry only what the identity provider reports through `AcrMapping`, so they are not MFA-verified unless that provider proves it. Requesting a minimum level with `acr_values` (step-up) needs the Essentials or Plus feature plan and is not used yet.
- **Optional broker:** Without the SSO settings the service still starts; the SSO routes answer `503` and the rest of the API is unaffected.
- **Redis keys:** Login transactions, authorization codes and session ids appear only as digests in key names; values are never logged.

---

## 9. Milestone M3 Implementation Notes (Registry, Scope Sync, Grants)

- **Routes as built:** the machine routes in §5.3 exist as written. Governance lives under `/api/v1/admin/tenants/{tenant_id}/apps/{app_slug}/`: `POST grants`, `DELETE grants/{grant_id}`, `PUT|DELETE custom-roles/{role_code}` and `GET grants-snapshot`. Grants are addressed per application because every grant belongs to one application's manifest. Channel policies, the audit explorer and invitations are not built yet (see "Not in M3").
- **Who may govern:** `require_zones("vpn", "lan")`, then a live `__Host-pua_sso` broker session whose sign-in was MFA-verified, then `principal.platform_operator` on an active principal. A tenant admin role does not exist yet, so only platform operators govern.
- **One transaction per change:** every grant, revoke or custom-role change bumps `tenant_app_subscription.last_sync_revision` (row-locked `UPDATE … RETURNING`), writes the audit event and inserts the outbox row together. Either all three exist or none does. A snapshot read takes the same row lock, so it never pairs a revision with state from a different one.
- **Delivery:** a separate worker (`papita-unified-auth relay`) drains the outbox through the framework `OutboxRelay` (at-least-once, `FOR UPDATE SKIP LOCKED`, exponential backoff, dead-letter after the attempt limit). The API never waits on an application webhook.
  - Request: `POST` to the application's `sync_webhook_url`, `https` only, no redirects, 5 s timeout. Headers: `X-Papita-Timestamp`, `X-Papita-Signature: v1=<hex>` (HMAC-SHA256 over `<timestamp>.<body>`) and `Idempotency-Key: <outbox event id>`.
  - Key: per application, `HMAC-SHA256(master, "papita-unified-auth/grant-sync/v1/" + app_slug)`, where the master secret is `PUA_GRANT_SYNC_SIGNING_SECRET`. One application's key is useless against another's receiver, and the receiver verifies the timestamp window itself.
  - Accepted: any `2xx`, and `409` (the receiver already holds that revision or newer). Everything else is retried. Failure messages carry the status code only, never the response body or URL.
- **Receiver contract:** `decide_sync_delivery(applied, incoming)` returns `APPLY` for `applied + 1`, `STALE` for `<= applied` (acknowledge and ignore) and `GAP` otherwise. On `GAP` the receiver pulls `grants-snapshot` and adopts its `sync_revision`. A batch is a write-time delta: every custom role plus the principals the change touched, so ordering across retries is repaired by the revision rule, not by queue ordering.
- **Scope sync:** last-writer-wins by `occurred_at`; a deactivate that arrives before its create leaves a tombstone, so the late create does not resurrect the scope. Deactivating a scope deactivates its descendants and bumps the revision only when a grant was anchored there. A child whose parent has not arrived answers `409 SCOPE_PARENT_MISSING`; the sender retries it after the parent. Earlier events of the batch stay applied.
- **Grant rules:** external members need an expiry that does not outlast their membership; an expired but unrevoked grant does not block granting again; granting the same role at the same scope twice is a no-op that reports `changed: false` and does not bump the revision.
- **Manifest changes:** a new manifest is refused when it removes a role or scope type that active grants or custom roles still use, unless it declares `role_migrations` whose target accepts the old role's scope shape. Migrations rewrite grants per tenant and are idempotent. Re-publishing identical content is a no-op; re-publishing a superseded version is refused.
- **Tenant isolation:** the registry reads and writes tenant data only through `tenant_session`. Questions that span tenants (for example "which tenants still use role X") visit each tenant in turn, because forced row-level security hides every tenant row from an unscoped session. `audit_event` and `app_manifest_version` are append-only for the application role.
- **Verification boundary:** the use cases and the SQL adapters run in CI-independent tests (in-memory transactional doubles and a SQLite stand-in that checks atomic rollback). Row-level security, privileges, `FOR UPDATE` and the recursive scope query are asserted by `tests/test_sql_registry_postgres.py`, which needs a real PostgreSQL and runs in CI only.
- **Not in M3:** invitations (need a Cognito admin adapter; `boto3` is not a dependency yet), channel-policy management, the audit explorer endpoint, the workbench UI (M4), and the Piggies / save-ma-money receivers (M5).
