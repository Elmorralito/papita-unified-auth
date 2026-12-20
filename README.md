# papita-unified-auth

Unified SSO broker, network-zone channel governor (`public`, `vpn`, `lan`), and contract-driven authorization control plane for the Papita ecosystem (`Piggies-VetPharma-Track`, `save-ma-money`, and future applications).

## Design & Architecture (Track B)

- **Domain Context, Vocabulary & Requirements (`FR` / `NFR`):** [`docs/context.md`](docs/context.md)
- **System Architecture, Contract Protocol & API Surface:** [`docs/architecture.md`](docs/architecture.md)
- **Physical PostgreSQL 18 RLS Schema & Redis Layout:** [`docs/erd.md`](docs/erd.md)
- **Phased Delivery Roadmap (`M0`–`M5`) & Verification Gates:** [`docs/strategy.md`](docs/strategy.md)
- **Architecture Decision Records (`ADR-0001`..`ADR-0003`):** [`docs/adr/README.md`](docs/adr/README.md)

## Core Principles

- **Authentication (`AuthN`) by AWS Cognito; Governance & Authorization (`AuthZ`) in-cluster:** Cognito handles credentials, MFA, and external OAuth federation; `papita-unified-auth` owns canonical principals, network-zone policies, channel tickets, and grant distribution on `papita-project-framework`.
- **Fast-Path Edge Offload:** Envoy Gateway stamps `X-Papita-Zone` and verifies `15-minute` `ES256` `__Host-papita_ch` cookies in RAM (`<0.2 ms`) so `99.9%` of application traffic never touches `papita-unified-auth` or AWS Cognito.
- **Zero Hardcoded App Roles:** Applications publish declarative `AppAccessManifest` schemas and `ScopeInstanceEvent` updates upward; `papita-unified-auth` validates grants dynamically and syncs `GrantSyncBatch` updates downward via `OutboxRelay` into each app's local PostgreSQL RLS `GrantRepository`.
- **Private Governance Plane:** The `@papita/next-bff` Admin Workbench is physically restricted to `vpn` and `lan` zones and never routed on the public internet.
