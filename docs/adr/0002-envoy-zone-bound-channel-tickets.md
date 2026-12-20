# ADR-0002: Envoy Gateway `X-Papita-Zone` stamping and `ES256` `__Host-papita_ch` fast-path channel tickets

**Status:** Accepted  
**Date:** 2026-12-19

## Context

The platform serves traffic across three distinct network zones:

- `public` — External internet arriving through the Option H edge (`CloudFront` -> `X-Origin-Verify` -> Tailscale relay -> Envoy Gateway `public`).
- `vpn` — Authenticated tailnet devices (`*.<TAILNET>.ts.net` -> Envoy Gateway `vpn` / private ingress).
- `lan` — Local management/operations network (`192.0.2.0/24` -> LAN listener).

Two failure modes must be prevented simultaneously:

1. **Control-Plane Bottleneck & Blast Radius:** Routing every API/page request of every application through `papita-unified-auth` (`ext_authz` on every hop or reverse-proxying app payloads through the auth pod) would make `papita-unified-auth` a single point of latency and availability failure for all business apps.
2. **Cross-Zone / Cross-App Session Confusion:** A user permitted to open an application only from `vpn` or `lan` must not be able to replay a cookie or token on the `public` listener, and a ticket minted for `Piggies-VetPharma-Track` must never authorize edge passage to `save-ma-money`.

## Decision

Separate the **Slow Control Plane** (`~0.1%` of requests: login and 15-minute silent renewal) from the **Fast Data Plane** (`~99.9%` of requests: direct Envoy -> App traffic) using **Zone-Bound `ES256` Channel Tickets**:

1. **Envoy Gateway is always Hop #1:**
   - Terminates TLS, enforces `X-Origin-Verify` (on `public`) and `BackendTrafficPolicy` rate limits, strips any client-supplied `X-Papita-*` headers, and stamps `X-Papita-Zone: public | vpn | lan` strictly per physical listener.
2. **Purpose-Scoped Asymmetric `channel` Ticket (`__Host-papita_ch`):**
   - `papita-unified-auth` signs a `15-minute` (`900s` max) `ES256` (ECDSA P-256) JWT using `papita.auth.TokenService` (`purpose="channel"`, `aud="papita.channel"`) containing:
     - `sub`: canonical `principal.id`
     - `pur`: `"channel"`
     - `app`: `<app_slug>` (for example `"piggies-vetpharma"`, `"save-ma-money"`)
     - `zone`: `"public" | "vpn" | "lan"` (verified against `EffectiveAllowedZones(tenant, principal, app)`)
     - `sid`: broker `RedisSessionStore` session ID
     - `tid`: active `tenant_id` (when tenant-scoped)
   - `TokenService` stamps a deterministic `kid` header (`base64url(sha256(spki_der)[:16])`) and exposes public verification keys (current + `previous_public_keys`) at `/api/.well-known/jwks.json`.
   - During the backchannel SSO exchange (`POST /internal/v1/sso/token`), the target app's BFF receives `channel_ticket` and sets it on **its own origin** as `__Host-papita_ch` (`Secure; HttpOnly; SameSite=Lax; Path=/; Max-Age=900`, no `Domain` attribute).
3. **In-Memory C++ Fast Path at Envoy Gateway:**
   - Protected app `HTTPRoute`s attach an Envoy `SecurityPolicy` that extracts `__Host-papita_ch`, validates the `ES256` signature against cached in-cluster JWKS (`cacheDuration: 300s`), and enforces `pur == "channel"`, `app == "<target_app_slug>"`, and `zone == "<listener_zone>"` in `<0.2 ms` with **zero calls to AWS Cognito or `papita-unified-auth`**.
   - Auth bootstrap paths (`/login`, `/api/auth/sso/*`, `/api/auth/channel/refresh`) sit on a narrow companion `HTTPRoute` without the channel JWT requirement, protected by strict rate limits and CSRF/state guards.
4. **Silent Backchannel Renewal + Sub-Second Push Revocation:**
   - Before the 15-minute TTL elapses, the app BFF calls `POST /internal/v1/channel/renew` over ClusterIP (`NetworkPolicy`-restricted) with the live app session + Envoy-stamped `X-Papita-Zone` to rotate `__Host-papita_ch` without top-level browser redirects or third-party cookies.
   - Urgent revocations (`PrincipalRevoked`, `ChannelPolicyRevoked`) propagate in `<1s` via `OutboxRelay` webhooks to purge the app's local session store immediately; worst-case edge cutoff if an app webhook is unreachable is bounded by the `15-minute` ticket TTL.

## Consequences

- **Positive:** `99.9%` of business traffic runs directly `Browser -> Envoy -> App` at sub-millisecond edge overhead; `Piggies-VetPharma-Track` and `save-ma-money` remain operational for active 15-minute windows even during a brief `papita-unified-auth` rolling restart.
- **Positive:** `__Host-` cookie prefix + `app` claim + `zone` claim defeat subdomain injection, cross-app token replay, and VPN-to-public zone hopping at Layer 7 before packets reach app pods.
- **Trade-off:** Requires two small framework additions in `papita-project-framework` (`TokenService.public_jwks()` + `kid` header, and `papita.web.AccessZone`) tracked in Milestone `M0`.
