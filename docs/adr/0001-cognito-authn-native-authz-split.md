# ADR-0001: AWS Cognito for authentication; native `papita-project-framework` service for authorization and governance (Track B)

**Status:** Accepted  
**Date:** 2026-12-19

## Context

`papita-unified-auth` must unify identity, single sign-on (SSO), network-zone conditional access (`public`, `vpn`, `lan`), and fine-grained module/submodule/scope authorization across `Piggies-VetPharma-Track`, `save-ma-money`, and future internal or external-facing applications.

Three architectural options were evaluated:

1. **Full third-party SaaS IdP + Fine-Grained AuthZ** (Okta Workforce/CIC, Auth0 Enterprise): prohibitive per-seat / per-connection pricing once multi-tenant organizations, custom roles, and machine-to-machine sync are required, and places the authorization admin plane on the public internet.
2. **Track A — AWS Cognito (AuthN) + External Policy SaaS (`Permit.io` Free Tier + local `OPAL` / `Edge PDP`) + Thin Broker**: saves initial admin-UI code, but introduces a public-cloud authorization control plane without free-tier admin SSO, requires an outbound WebSocket sync agent inside the private cluster, splits runtime enforcement between OPA and PostgreSQL RLS, and hits hard free-tier ceilings (`20` tenants, `25` global roles) as soon as tenants define custom roles in `Piggies-VetPharma-Track`.
3. **Track B — AWS Cognito (AuthN) + 100% Native Contract-Driven `papita-unified-auth` on `papita-project-framework`**: delegates internet-facing authentication cryptography and credential lifecycle to AWS Cognito while owning principal registry, app manifest governance, network-zone policies, channel-ticket issuance, and transactional grant synchronization inside the cluster on PostgreSQL 18 RLS + Redis + `@papita/next-bff`.

## Decision

Adopt **Track B**:

1. **AWS Cognito owns Authentication (`AuthN`) only:**
   - Password verification (SRP / `InitiateAuth`), TOTP/WebAuthn MFA, account recovery, and upstream OAuth/OIDC federation (Google, GitHub).
   - Self-registration remains disabled (`AllowAdminCreateUserOnly = true`).
   - Only `papita-unified-auth` holds Cognito OIDC client credentials and the least-privilege `IdentityDirectoryPort` IAM role (`AdminCreateUser`, `AdminDisableUser`, `AdminEnableUser`, `AdminUserGlobalSignOut`). Downstream apps never call Cognito directly.
2. **`papita-unified-auth` owns SSO Brokering, Channel Governance, and Central Authorization (`AuthZ`):**
   - Built on `papita-project-framework` (`papita.core`, `papita.web`, `papita.auth`, `papita.data`, `papita.redis`, `papita.jobs`, `@papita/web-core`, `@papita/ui`, `@papita/next-bff`, and `papita-app-lib`).
   - Acts as the sole internal OIDC / Channel Broker for downstream applications: verifies Cognito ID tokens via `papita.auth.OidcIdTokenVerifier` (`PKCE S256`, constant-time `state` and `nonce`, `require_email_verified=True`), maintains a fail-closed server-side broker session (`RedisSessionStore` in `__Host-pua_sso`), and issues short-lived app identity tokens plus Envoy channel tickets.
   - Stores tenants, principals, app manifests, scope instances, network-zone rules, and role grants in PostgreSQL 18 (`FORCE ROW LEVEL SECURITY` on all tenant-owned tables; `make_append_only` on `audit_event` and `app_manifest_version`).
3. **Admin Workbench is strictly private (`vpn` and `lan` only):**
   - The `@papita/next-bff` Admin UI of `papita-unified-auth` is never exposed on the public Gateway listener. Only the minimal SSO/broker endpoints (`/sso/*`, `/api/v1/sso/*`) are reachable on `https://auth.<LAB_DOMAIN>` for external user sign-in handoff.
4. **Downstream apps enforce local runtime authorization via `papita.auth.Authorizer`:**
   - Grant mutations in `papita-unified-auth` are pushed asynchronously and idempotently via `OutboxWriter` / `OutboxRelay` into each target app's local PostgreSQL RLS `GrantRepository`, preserving single-transaction SQL + RLS consistency on hot business routes.

## Consequences

- **Positive (Security):** Zero authorization graphs, farm site IDs, or financial ledger metadata leave the cluster; admin governance is unreachable from the public internet; no custom password/MFA cryptography is maintained in-house.
- **Positive (Maintenance):** One shared stack (`papita-project-framework`, Copier template, PostgreSQL 18, `papita-app-lib` Helm chart) across `papita-unified-auth` and `Piggies-VetPharma-Track`; no OPA/OPAL sidecars or 3-way cloud state drift.
- **Positive (Flexibility):** Unlimited tenants, custom roles, scope hierarchies, and offline LAN continuity at `$0/mo` incremental license cost (within AWS Cognito's free MAU tier).
- **Trade-off:** Requires building and maintaining the dynamic manifest-driven Admin Matrix UI (`@papita/next-bff` + `@papita/ui`) in Milestone `M4`.
