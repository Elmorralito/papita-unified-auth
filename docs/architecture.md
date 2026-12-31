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

- `/api/v1/admin/tenants` (`GET`, `POST`), `/api/v1/admin/tenants/{tenant_id}` (`GET`, `PATCH`), `…/subscriptions` (`GET`) and `…/apps/{app_slug}/subscription` (`PUT`) — List/create/rename/suspend tenants and manage `tenant_app_subscription` enablement and zone ceilings (built; see §9.2; `tenant_admin` may list/read their own tenant and toggle/narrow existing subscriptions within the platform ceiling).
- `/api/v1/admin/tenants/{tenant_id}/invitations`, `/api/v1/admin/tenants/{tenant_id}/memberships/{membership_id}/status`, `…/memberships/{membership_id}/tenant-admin`, `/api/v1/admin/principals/{principal_id}` (`GET`), `/api/v1/admin/principals/{principal_id}/status` and `…/sign-out` — Invite internal/external principals, suspend/reinstate/revoke members, delegate `tenant_admin` inside a tenant, inspect principal MFA status & linked identities, disable or re-enable a person, force global sign-out (built; see §9.1 & §9.4).
- `/api/v1/admin/operators` (`GET`) and `/api/v1/admin/principals/{principal_id}/platform-operator` (`PUT`) — List, promote, and demote `platform_operator` principals with a last-active-operator guard and immediate session revocation (built; see §9.4 & [ADR-0004](adr/0004-delegated-tenant-administration.md)).
- `/api/v1/admin/apps` (`GET`, `POST`), `…/apps/{app_slug}` (`GET`, `PATCH`), `…/status` (`PUT`), `…/credential/rotate` (`POST`), `…/manifests` and `…/manifests/diff` (`GET`), plus `GET /api/v1/admin/platform/audit-events` — Register onboarded apps, change their settings, disable them, rotate `pua_` credentials, inspect manifest versions and diff permissions (built; see §9.3).
- `/api/v1/admin/tenants/{tenant_id}/apps/{app_slug}/members/{membership_id}/channel-policy` and `…/channel-policies` — Manage per-member, per-app `allowed_zones` (`public`, `vpn`, `lan`), `require_mfa` and the ticket lifetime (built; see §9.1).
- `/api/v1/admin/tenants/{tenant_id}/apps/{app_slug}/roles` — View manifest built-in roles; create/update/archive tenant custom roles.
- `/api/v1/admin/tenants/{tenant_id}/apps/{app_slug}/scopes`, `…/grants` (`GET`) and `…/sync-status` (`GET`) — Browse the synced scope tree, non-revoked grants, and outbox grant-sync delivery health (built; see §9.4).
- `/api/v1/admin/tenants/{tenant_id}/grants` — Assign or revoke `(membership, app, role_code, scope_instance_id, expires_at)` grants.
- `/api/v1/admin/tenants/{tenant_id}/audit-events` — Cursor-paginated (`papita.core.pagination`) read-only audit explorer (built; see §9.1).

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

- **Routes as built:** the machine routes in §5.3 exist as written. Governance lives under `/api/v1/admin/tenants/{tenant_id}/apps/{app_slug}/`: `POST grants`, `DELETE grants/{grant_id}`, `PUT|DELETE custom-roles/{role_code}` and `GET grants-snapshot`. Grants are addressed per application because every grant belongs to one application's manifest. Channel policies, the audit explorer, invitations and the lifecycle routes are described in §9.1.
- **Who may govern:** `require_zones("vpn", "lan")`, then a live `__Host-pua_sso` console session whose sign-in was MFA-verified, then either `principal.platform_operator` (global platform authority) or an active, non-expired `tenant_membership.tenant_admin` membership on an active tenant (delegated tenant-only authority; see [ADR-0004](adr/0004-delegated-tenant-administration.md)).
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
- **Not in M3:** a tenant-admin role (only platform operators govern), a read endpoint for linked identities, the workbench UI (M4), and the Piggies / save-ma-money receivers (M5).

### 9.1 Administration (channel policies, audit explorer, invitations, lifecycle)

- **Channel policy** (`PUT|GET …/apps/{app_slug}/members/{membership_id}/channel-policy`, `GET …/channel-policies`): `allowed_zones` must be non-empty and inside *the application's allowed zones ∩ the tenant subscription ceiling*; `max_ticket_ttl_seconds` is 60–900. Withdrawing every zone is a suspension, not a policy, so an empty set is refused. A member with no policy row has no access to the application (fail closed), which the `GET` reports as `404`. The broker reads the stored row on every sign-in and renewal, so a tightened policy takes effect at the next ticket renewal (at most the ticket lifetime).
- **Audit explorer** (`GET …/tenants/{tenant_id}/audit-events`): newest first, keyset-paged on `(occurred_at, id)` through the framework cursor helpers. The cursor is HMAC-signed with a key derived from `PUA_SESSION_SECRET` under a purpose label, bound to the tenant (a cursor from another tenant is `400`) and tamper-evident. Filters: `action`, `actor_principal_id`, `target_type`, `target_id`, `zone`, `since`, `until`; `limit` 1–200. Audit metadata never carries an email address or other personal data; people are referenced by id.
- **Invitation** (`POST …/tenants/{tenant_id}/invitations`): the upstream user is created first, then one local step writes the principal, the linked identity and an `invited` membership. A directory failure therefore leaves nothing local behind, and a retry finds the upstream user again (`UsernameExistsException` is resolved with `AdminGetUser`) instead of duplicating it. Repeating an invitation, or inviting someone who already has a membership, returns the existing rows (`200`, `created_*: false`). A person who exists in another tenant joins this one without a second upstream user. External kinds need an `expires_at` that is in the future and at most 366 days away. A disabled person cannot be invited back.
- **Activation on first sign-in:** an invited principal and membership become `active` only when the broker has verified the upstream ID token for that identity, in the callback and before the session is opened (`activate_first_sign_in`: one database transaction, idempotent, audited as `principal.first_sign_in`). Verification proves the invitee controls the address the temporary password was sent to. It runs before the zone gate, so an activated invitation is still subject to the zone and MFA policy, and it only touches rows that are `invited`: a suspended, revoked or disabled state is never reactivated by signing in.
- **Membership status** (`PUT …/memberships/{membership_id}/status`): `invited → suspended|revoked`, `active → suspended|revoked`, `suspended → active|revoked`, `revoked` is terminal; `active` is only reachable from `suspended` (never from `invited`, which needs the sign-in proof). When the change flips whether the member has access, every application the tenant subscribes to receives a sync batch in the same transaction (revision bump, audit, outbox), so applications learn the member is inactive without polling. Leaving `active` also ends the person's broker sessions. Sessions are keyed by person, not tenant, so this signs them out of their other tenants too and they must sign in again; that is deliberate over-revocation. It is repeated on a no-op request so a retry converges after a failure between commit and revocation.
- **Person-wide status** (`PUT /principals/{principal_id}/status`, `POST /principals/{principal_id}/sign-out`): disabling secures local state **before** calling the directory, in this order: set `principal.status = disabled`, end every broker session, audit and sync every tenant the person belongs to (each tenant is visited in turn; forced row-level security hides other tenants from an unscoped session), then disable the user in Cognito and invalidate their tokens. A directory outage returns `502 DIRECTORY_UNAVAILABLE` after the person is already locked out locally; repeating the call finishes the upstream step. Enabling does the reverse (directory first, then local, then sync) and only a `disabled` or `suspended` person can be enabled by an operator; an `invited` one has to sign in. The fan-out costs one transaction per tenant, which is fine at homelab scale and is the first thing to revisit if tenants grow into the hundreds.
- **Identity directory** (`infrastructure/cognito_admin.py`): `botocore` only (no `boto3`), default credential chain, 3 s connect / 5 s read timeouts and standard retries. Everything is keyed on the Cognito `sub`; the username is resolved with `ListUsers` filtered on `sub` after the subject is checked against a strict pattern, so the filter cannot be injected into. Failures surface as `DirectoryUnavailableError` carrying the AWS error code only, never the request or the user's attributes. It is enabled when `PUA_COGNITO_REGION` and `PUA_COGNITO_USER_POOL_ID` are set; without them invitations answer `503 DIRECTORY_NOT_CONFIGURED` and everything else keeps working. The pool is expected to use the email address as the sign-in name.
- **IAM permissions** the service role needs on the one user pool, and nothing else: `cognito-idp:AdminCreateUser`, `AdminGetUser`, `AdminDisableUser`, `AdminEnableUser`, `AdminUserGlobalSignOut` and `ListUsers`, with the pool ARN as the resource. Grant them to the workload role, never to a long-lived access key.
- **Verification boundary:** `tests/test_admin_use_cases.py` (in-memory transactional doubles, including rollback), `tests/test_admin_routes.py` (real app), `tests/test_cognito_admin.py` (fake client raising real `botocore` errors) and `tests/admin_sql_scenario.py` run on every machine. The scenario also runs against a migrated PostgreSQL in `tests/test_sql_registry_postgres.py`, which is the only place that proves keyset paging with microsecond timestamps (SQLite stores whole seconds), forced row-level security across tenants and the application role's privileges on the global tables.

### 9.2 Tenants and subscriptions

- **Routes:** `GET|POST /tenants`, `GET|PATCH /tenants/{tenant_id}`, `GET /tenants/{tenant_id}/subscriptions` and `PUT /tenants/{tenant_id}/apps/{app_slug}/subscription`, under the same zone, MFA-session and operator gate as §9.1. Unsafe routes need an `Idempotency-Key`.
- **Creating a tenant:** the slug is trimmed, lower-cased and must be a DNS-label shape (letters, digits and hyphens, at most 63 characters); uniqueness is case-insensitive and a taken slug is `409 ALREADY_EXISTS`. The tenant row and its `tenant.created` audit event are written in one transaction scoped to the new tenant, so a tenant never exists without its first audit record. A new tenant has no applications and no members.
- **Suspending:** `PATCH {"status": "suspended"}` stops sign-ins and invitations for the tenant and, because the broker policy now reads the tenant status, also stops ticket renewals. Members lose access to every application within one ticket lifetime (at most 15 minutes). Broker sessions are per person, not per tenant, so they are deliberately not revoked: that would sign the person out of their other tenants. Resuming restores access with no other change. A request that changes nothing writes no audit event.
- **Subscriptions:** a tenant reaches an application only while a subscription row is enabled. The zone ceiling may only narrow what the application allows, is never empty, and is required for a new subscription; later calls may omit it, so disabling and re-enabling keep the ceiling that was set. Enabling is refused for a disabled application, but an existing subscription can still be switched off.
- **Narrowing is lazy and safe:** member channel policies are not rewritten. Effective zones are always the intersection of application, ceiling and member policy, so a narrower ceiling shrinks every member at their next renewal and a wider one never widens a member who was set narrower. The audit event records the previous and new ceiling.
- **No sync batch:** subscription and tenant changes do not enqueue grant sync. Applications learn through ticket expiry, and a disabled subscription answers their snapshot requests with `409 APP_NOT_SUBSCRIBED`.
- **Verification boundary:** `tests/test_tenancy_use_cases.py`, the tenancy route tests in `tests/test_admin_routes.py` and `tests/tenancy_sql_scenario.py` (SQLite and PostgreSQL). The scenario drives the broker repository to prove that the ceiling, the subscription switch and a suspended tenant each change what a member may reach.

### 9.3 Application registration and credentials

- **Routes:** `GET|POST /apps`, `GET|PATCH /apps/{app_slug}`, `PUT /apps/{app_slug}/status`, `POST /apps/{app_slug}/credential/rotate`, `GET /apps/{app_slug}/manifests` and `GET /apps/{app_slug}/manifests/diff?from_version&to_version`, under the same zone, MFA-session and operator gate as §9.1. Unsafe routes need an `Idempotency-Key`. These routes address the application directly and, unlike the tenant routes, still work for a disabled one.
- **Settings rules** (`domain/apps.py`, one validator for registration and update): the slug is lower-case letters, digits and hyphens; `allowed_zones` is non-empty and `require_mfa_zones` lies inside it; origins are bare `https://host[:port]` (the default port is dropped, as a browser serialises it), at most one per zone and only for an allowed zone; every callback is an exact https URL (no query, fragment, wildcard or credentials, at most 10) on one of the declared origins, so a mistyped host cannot become an open redirect for authorization codes; the sync webhook is an https URL without credentials or query. Callback paths are stored exactly as sent, with no trailing slash invented, because sign-in compares them verbatim.
- **Credential:** `POST /apps` and `POST …/credential/rotate` return the plaintext `pua_…` credential in that one response (`Cache-Control: no-store`, `Pragma: no-cache`). Only its SHA-256 digest and a short visible prefix are stored, so it cannot be read again. There is one credential slot: rotation invalidates the old credential immediately and the application must be redeployed with the new one at once. A lost response means rotating again; replaying the same `Idempotency-Key` rotates again too, because this service validates the key but does not store responses.
- **Update:** `PATCH` changes only the fields sent; `null` clears an origin or the webhook and is refused for every other field. The merged result is validated as a whole, so narrowing `allowed_zones` needs the origins of the removed zones cleared in the same request, and removing an origin needs the callbacks on it removed first. A request that changes nothing writes no audit event.
- **Disabling:** a disabled application cannot authenticate to the hub, start a sign-in, renew tickets or be newly enabled for a tenant. Tickets already issued live out their lifetime (at most 15 minutes). Because the tenant subscription routes resolve the application as active, subscriptions of a disabled application cannot be changed over HTTP until it is enabled again.
- **Platform audit:** these changes have no tenant, so they are recorded under the reserved sentinel tenant id (`SYSTEM_AUDIT_TENANT_ID`). The change and its event share one transaction (a session pinned to the sentinel reaches both the audit table and the global registry tables; no migration is needed). Actions: `app.registered`, `app.updated` (field names and zone sets only, never values), `app.disabled`, `app.enabled`, `app.credential_rotated` (visible prefixes only). Read them with `GET /api/v1/admin/platform/audit-events`, which takes the filters and cursor of the tenant audit explorer.
- **Manifests:** `GET …/manifests` lists stored versions (hash, schema version, creation time, which one is active). `GET …/manifests/diff` reports added and removed permissions, roles and scope types plus built-in roles whose permissions changed. Publishing stays a machine operation (§5.3).
- **Verification boundary:** `tests/test_app_admin_use_cases.py`, `tests/test_apps_routes.py` and `tests/app_admin_sql_scenario.py` (SQLite and PostgreSQL). The scenario authenticates through the broker repository with the real digest to prove that rotation revokes the old credential, a disabled application reads as inactive and nothing secret reaches the audit trail.

### 9.4 Operator & delegated tenant-admin console session, read APIs, and hardening

The workbench (§6) supports both global `platform_operator` actors and tenant-scoped `tenant_admin` actors ([ADR-0004](adr/0004-delegated-tenant-administration.md)). Every route sits behind `require_zones("vpn", "lan")`, a live MFA-verified session, and returns `Cache-Control: no-store`.

- **Sign-in & dedicated session/limiter:** `GET /api/v1/admin/session/login?return_to=/path` starts a dedicated console flow (`vpn` or `lan` only, separate `admin-session-login` rate-limiter keyspace so exhausting console sign-in never affects application `/v1/sso/authorize`). Console sessions run in a dedicated `RedisSessionStore` keyspace with shorter idle (`PUA_ADMIN_SESSION_IDLE_SECONDS`, default `900s`) and absolute (`PUA_ADMIN_SESSION_ABSOLUTE_SECONDS`, default `7200s`) lifetimes than application SSO sessions. The callback admits an active `platform_operator` or an active principal holding at least one active, non-expired `tenant_admin` membership, provided upstream sign-in proved a second factor.
- **LAN-only break-glass recovery:** During WAN or AWS Cognito outages, an operator with direct host/pod + DB access runs `papita-unified-auth break-glass-ticket --email … [--ttl-seconds 300]`, which audits `operator.break_glass_issued` and stores a SHA-256-digested single-use ticket in Redis. `POST /api/v1/admin/session/break-glass` enforces `require_zones("lan")` (refused on `public` and `vpn`), consumes the ticket atomically (`GETDEL`), opens an admin console session, and writes `operator.break_glass_signed_in`.
- **Who am I:** `GET /api/v1/admin/session/me` returns the principal's id, email, display name, status, `actor_type` (`platform_operator` or `tenant_admin`), `platform_operator` flag, and `administered_tenant_ids`.
- **Session transport:** the session id stays an opaque server-side id in `__Host-pua_sso`. The console BFF reads that httpOnly cookie server-side and forwards it as `Authorization: Bearer <id>`; the admin gate prefers the cookie over bearer and checks the id against the session store either way.
- **Operator lifecycle & last-operator guard:** `papita-unified-auth bootstrap-operator` seeds the first operator; `GET /api/v1/admin/operators` lists all operators; `PUT /api/v1/admin/principals/{id}/platform-operator` promotes or demotes operators (revoking live sessions immediately on demotion). Neither `PUT …/platform-operator` nor `PUT /principals/{id}/status` can remove the last active `platform_operator` (`409 LAST_OPERATOR_PROTECTED`). Emergency CLI demotion (`papita-unified-auth revoke-operator --email …`) revokes the flag and evicts Redis sessions out-of-band.
- **Delegated `tenant_admin`:** `PUT /api/v1/admin/tenants/{tid}/memberships/{mid}/tenant-admin` grants or revokes delegated administration within `tid` (revoking sessions on demotion). A `tenant_admin` may manage memberships, invitations, custom roles, grants, channel policies, and existing app subscriptions (within the platform `zone_ceiling`) strictly inside their own tenant (`403 ADMIN_FORBIDDEN` for any other tenant or platform-wide endpoint; enforced by PostgreSQL `FORCE ROW LEVEL SECURITY`).
- **Reads:** `GET /tenants/{tid}/members` (person, membership, `tenant_admin`, live `mfa_status` `enrolled|not_enrolled|unknown` with bounded directory fan-out and outage fallback to `unknown`, plus sanitized `linked_identities` without raw upstream subjects), `GET /principals/{id}` (platform operator detail view), `GET /tenants/{tid}/apps/{slug}/grants`, `GET /tenants/{tid}/apps/{slug}/scopes`, `GET /tenants/{tid}/apps/{slug}/sync-status` (`last_sync_revision`, `pending_outbox_count`, `oldest_pending_age_seconds`, and sanitized `last_delivery_error_class` with zero URLs, secrets, or payloads), `GET /apps/{slug}/manifest`, `GET /apps/{slug}/manifests/{version}`, and `correlation_id` filtering on audit routes.
- **Verification boundary:** `tests/test_issue_17_delegated_admin.py`, `tests/test_operator_signin.py`, `tests/test_console_reads.py`, `tests/test_admin_routes.py`, `tests/test_bootstrap_operator.py` and `tests/console_reads_sql_scenario.py` (SQLite and PostgreSQL).
