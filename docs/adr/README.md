# Architecture Decision Records

Format: Context, Decision, Consequences. Status is one of `Proposed`, `Accepted` or `Superseded`. Implementation tracks delivery across milestones defined in [`../strategy.md`](../strategy.md).

| ADR | Title | Status | Implementation |
|---|---|---|---|
| [0001](0001-cognito-authn-native-authz-split.md) | AWS Cognito for authentication; native `papita-project-framework` service for authorization and governance (Track B) | Accepted | Design complete; M1–M4 scheduled |
| [0002](0002-envoy-zone-bound-channel-tickets.md) | Envoy Gateway `X-Papita-Zone` stamping and `ES256` `__Host-papita_ch` fast-path channel tickets | Accepted | Design complete; M0 & M2 scheduled |
| [0003](0003-contract-driven-app-manifests.md) | Zero-hardcoded-app-knowledge access contracts (`AppAccessManifest`, `ScopeInstanceEvent`, `GrantSyncBatch`) | Accepted | Design complete; M0, M3 & M5 scheduled |
| [0004](0004-delegated-tenant-administration.md) | Platform-owned `tenant_admin` delegated administration and LAN break-glass recovery | Accepted | Implemented in #17 (`PUA-009`..`PUA-012`, `PUA-014`) |
