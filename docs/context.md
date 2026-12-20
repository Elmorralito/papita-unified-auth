# Papita Unified Auth — Context

## Purpose

`papita-unified-auth` is the central SSO broker, network-zone channel governor, and contract-driven authorization control plane for the Papita application ecosystem (`Piggies-VetPharma-Track`, `save-ma-money`, and future applications).

It separates **who a person is** (authenticated upstream by AWS Cognito), **from where and to which application channel they may connect** (enforced at the edge by Envoy Gateway via short-lived `ES256` channel tickets), and **what modules, submodules, and resource scopes they may act on** (declared upward by each application's `AppAccessManifest` and enforced locally via `papita.auth.Authorizer` + PostgreSQL RLS).

## Scope

In scope for v1 (Track B):

- **Canonical Principal Registry:** single cross-application human identity (`principal`) linked `1:N` to upstream external identities (AWS Cognito `sub`, federated Google/GitHub subjects) and scoped to tenants via `tenant_membership` (internal staff, external collaborators, time-boxed external clients).
- **Invite & Offboarding Orchestration:** single administrative workflow that provisions/disables users in AWS Cognito (`IdentityDirectoryPort`), revokes active broker sessions in Redis, and broadcasts immediate revocation events to subscribed applications.
- **Internal OIDC / SSO Broker:** single upstream integration with AWS Cognito (`PKCE S256`, `nonce`, `state`, `email_verified=True`), fail-closed `RedisSessionStore` broker session (`__Host-pua_sso`), and backchannel one-time code exchange for downstream application BFFs.
- **Network-Zone Conditional Access & Channel Ticket Minting:** governance over `public`, `vpn`, and `lan` zones per application, tenant, and user; issuance of `15-minute` `ES256` `__Host-papita_ch` cookies verified in memory by Envoy Gateway (`<0.2 ms`).
- **Zero-Hardcoded-Role Contract Registry:** storage and validation of versioned `AppAccessManifest` schemas, opaque `ScopeInstance` trees (`site`, `ledger`, etc.), tenant custom roles, and scoped `principal_role_grant` assignments.
- **Transactional Grant Synchronization:** `OutboxWriter` + `OutboxRelay` delivery of monotonic `GrantSyncBatch` payloads into each application's local PostgreSQL RLS `GrantRepository`, plus pull-snapshot reconciliation.
- **Private Dynamic Admin Workbench:** `@papita/next-bff` + `@papita/ui` management console reachable **exclusively** on `vpn` and `lan` listeners—never routed on `public`.
- **Append-Only Governance Audit Trail:** immutable `audit_event` table (`make_append_only`) capturing invites, logins, zone denials, manifest publications, role changes, and revocations.

Not in v1 scope (explicit non-goals):

- Replacing AWS Cognito with a custom password, TOTP, or WebAuthn credential engine.
- Proxying business API payloads through `papita-unified-auth` on the data plane.
- Hardcoding application-specific roles, permissions, or business tables (`site`, `barn`, `ledger`, `account`) inside `papita-unified-auth`.
- Multi-hop Zanzibar graph traversal (until an application requires recursive document-sharing graphs beyond hierarchical `ScopeResolver` trees).
- Automated AI approval of access requests (`papita.ai` outputs, if added later for anomaly summaries, remain strictly `AdvisoryResult`).

## Actors

- **Platform Operator:** registers applications, rotates M2M credentials, sets application-level network-zone ceilings (`public`, `vpn`, `lan`), and oversees platform audit logs from `vpn` or `lan`.
- **Tenant Administrator:** invites internal or external users into their tenant, configures per-user `channel_access_policy` zones, creates tenant custom roles (when the target app's manifest allows), and assigns role grants across synced scope instances (`vpn` / `lan` Admin Workbench).
- **Internal User:** signs in once via Cognito MFA/federation and transitions seamlessly across authorized internal and external-facing app channels according to their zone policy.
- **External User / Collaborator:** invited guest (for example an external veterinarian on a single farm `site` in `Piggies-VetPharma-Track`, or an external accountant/partner on a shared `ledger` in `save-ma-money`) restricted to explicit tenants, scopes, zones, and optional membership expiry dates.
- **Onboarded Application (`AuthMethod.SERVICE`):** publishes its `AppAccessManifest`, syncs grantable scope instances upward, exchanges SSO codes on the backchannel, and applies `GrantSyncBatch` updates to its local RLS tables.
- **Edge Gateway (`Envoy Gateway`):** terminates TLS, enforces origin verification and rate limits, stamps trusted `X-Papita-Zone`, and validates `__Host-papita_ch` in RAM on every fast-path request.

## Bounded Contexts

- **Directory (`principal`, `external_identity`, `tenant`, `tenant_membership`):** canonical identity, upstream Cognito lifecycle orchestration, and tenant affiliation.
- **Broker (`sso_session`, `authz_code`, `channel_ticket`):** OIDC login ceremony with Cognito, tenant/app handoff, `ES256` JWKS publication, and 15-minute silent channel renewal.
- **Channel Policy (`app_registration`, `tenant_app_subscription`, `channel_access_policy`):** three-layer intersection determining whether `(principal, tenant, app)` may enter over `public`, `vpn`, or `lan`, and whether MFA is mandatory.
- **Contract Catalog (`app_manifest_version`, `scope_instance`, `custom_role_definition`):** versioned app permission/role/scope schemas and synced scope trees with zero domain coupling.
- **Entitlements & Sync (`principal_role_grant`, `outbox_event`):** live role-to-scope assignments, manifest validation, monotonic `sync_revision` tracking, and `OutboxRelay` distribution.
- **Audit (`audit_event`):** append-only security and governance ledger.

## Canonical Vocabulary

- **`Principal`:** canonical human identity across all Papita applications (`principal.id` UUID). Never equated to a raw email address; email changes do not alter `principal.id`.
- **`ExternalIdentity`:** verified `(issuer, subject)` binding from AWS Cognito to one `Principal`.
- **`NetworkZone`:** closed enum `{"public", "vpn", "lan"}` stamped exclusively by trusted Envoy/Ingress listeners in `X-Papita-Zone` and validated via `papita.web.AccessZone`.
- **`ChannelTicket` (`__Host-papita_ch`):** `15-minute` `ES256` JWT (`pur="channel"`, `aud="papita.channel"`) bound to one `app` slug and one `zone`, stored in a host-only cookie on the target app's origin and verified in RAM by Envoy Gateway.
- **`BrokerSession` (`__Host-pua_sso`):** fail-closed server-side SSO session stored in `RedisSessionStore` and scoped solely to `auth.<LAB_DOMAIN>`.
- **`AppAccessManifest`:** declarative JSON contract published by an application defining its modules, submodules, `<resource>:<action>` permissions, scope hierarchy, built-in roles, and custom-role rules.
- **`ScopeInstance`:** opaque reference `(tenant_id, app_id, scope_type, external_scope_id, parent_scope_instance_id, display_name)` synced from an application so admins can grant scoped access without `papita-unified-auth` querying the app's database.
- **`EffectiveAllowedZones`:** `app_registration.allowed_zones ∩ tenant_app_subscription.zone_ceiling ∩ channel_access_policy.allowed_zones`. Empty intersection denies ticket minting (`403 CHANNEL_ZONE_DENIED`).
- **`SyncRevision`:** strictly increasing `bigint` per `(tenant_id, app_id)` attached to every `GrantSyncBatch` so out-of-order retries never overwrite newer grant state.

## Functional Requirements (Traceability to Goals 1–10)

- **FR-1 (Unified Principal & Lifecycle — Goals #1, #8):** Creating an invite provisions or links a `Principal`, calls Cognito `AdminCreateUser` when needed, and binds `tenant_membership` (with optional `expires_at` for external guests). Disabling a principal or revoking membership disables Cognito sign-in (if globally disabled), purges `RedisSessionStore` sessions, and emits `GrantSyncBatch` / revocation webhooks to all subscribed apps.
- **FR-2 (Single Exterior Entry & Edge Defense — Goals #2, #3, #9):** External users never reach application pods without passing Envoy Gateway (`X-Origin-Verify`, rate limiting, `X-Papita-Zone: public`). Unauthenticated external requests only reach `auth.<LAB_DOMAIN>` (broker) or an app's narrow `/login` handoff route.
- **FR-3 (Network-Zone Conditional Access — Goal #6):** Ticket minting and silent renewal compute `EffectiveAllowedZones`. If the caller's `AccessZone` is absent, or if `require_mfa` is true for that zone and the broker session lacks `amr` MFA proof, `papita-unified-auth` denies issuance with `403 CHANNEL_ZONE_DENIED` or `403 MFA_REQUIRED_FOR_ZONE` and writes an `audit_event`.
- **FR-4 (Fast-Path Channel Offload — Goals #3, #5):** Successful handoff sets host-only `__Host-papita_ch` (`ES256`, `<= 900s`) on the target app origin. Envoy Gateway verifies signature, `pur`, `app`, and `zone` locally from cached JWKS without calling `papita-unified-auth` or Cognito.
- **FR-5 (Contract-Driven Module, Submodule & Scope Governance — Goals #4, #7):** `papita-unified-auth` ingests `AppAccessManifest` documents, rejects undeclared permissions or invalid scope types on grant creation, enforces custom-role capability flags, and requires migration mappings before deprecating referenced roles.
- **FR-6 (Cross-App Ownership & Collaborator Mapping — Goals #7, #8):** Downstream apps map `principal.id` via `external_subject` while preserving domain ownership columns (such as `owner_id` in `save-ma-money`), enabling external collaborators (`bookkeeper`, `auditor`, `veterinarian`) to act within granted `ledger` or `site` scopes without transferring record ownership.
- **FR-7 (Private Governance Plane — Goals #6, #9):** Admin Workbench routes (`/admin/*`, `/api/v1/admin/*`) enforce both physical routing exclusion on the `public` Gateway and an application-layer `AccessZone in {"vpn", "lan"}` guard.

## Security & Platform Invariants (NFRs)

- **NFR-1 (Fail-Closed Sessions & Rate Limits):** `RedisSessionStore` runs with `noeviction` and fails closed on Redis unavailability; auth and code-exchange routes enforce `SlidingWindowRateLimiter` with `FailurePolicy.CLOSED`.
- **NFR-2 (Mandatory PostgreSQL RLS):** Every table containing `tenant_id` uses composite PK `(tenant_id, id)`, composite FKs, `NOBYPASSRLS` runtime role `papita_auth_app`, and `enable_tenant_rls` (`FORCE ROW LEVEL SECURITY`), verified in CI by `assert_rls_coverage`.
- **NFR-3 (Purpose-Isolated Cryptography):** `TokenService` uses distinct keys and audiences for `sso_session` (`HS256`), `channel` (`ES256` P-256), and `app_identity` (`ES256` P-256). Asymmetric keys rotate cleanly via `previous_public_keys` published in JWKS prior to signer cutover.
- **NFR-4 (Append-Only Audit & Manifest History):** `audit_event` and `app_manifest_version` revoke `UPDATE` and `DELETE` at the PostgreSQL role level (`make_append_only`).
- **NFR-5 (Idempotent & CSRF-Hardened Mutations):** Every unsafe route (`POST`, `PUT`, `PATCH`, `DELETE`) requires `IdempotencyKey` (unless explicitly exempted in `test_routes_policy.py` with their own replay protection, such as one-time `GETDEL` token exchange) and `CsrfConfig` on cookie-authenticated routes.
- **NFR-6 (Network Microsegmentation):** Internal M2M routes (`/internal/v1/*`) are never mounted on any Gateway `HTTPRoute` or `Ingress`; they are reachable solely over Kubernetes ClusterIP from explicitly allowlisted namespaces via enforced CNI `NetworkPolicy`.
