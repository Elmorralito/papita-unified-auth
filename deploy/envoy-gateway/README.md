# Envoy Gateway Reference Manifests (`papita-unified-auth`)

Reference Gateway API and Envoy Gateway (`gateway.envoyproxy.io/v1alpha1`) manifests implementing [ADR-0002](../../docs/adr/0002-envoy-zone-bound-channel-tickets.md) split-zone isolation (`public`, `vpn`, `lan`).

> **Human approval gate:** Do not apply these manifests directly without owner review and cluster-specific hostname/TLS/CIDR substitution (`docs/strategy.md`).

## Files

| File | Purpose |
| --- | --- |
| `kustomization.yaml` | Kustomize base bundling all reference manifests for overlay patching and dry-run validation. |
| `gateway.yaml` | Split `Gateway` listeners (`public`, `vpn`, `lan`) with namespace-scoped `allowedRoutes`. |
| `routes-public.yaml` | Public `HTTPRoute` exposing **only** `/sso`, `/api/v1/sso`, and `/api/.well-known/jwks.json`. Strips client `X-Papita-*` headers, stamps `X-Papita-Zone: public`, and rejects `/admin/*`, `/api/v1/admin/*`, and `/internal/v1/*`. |
| `routes-private.yaml` | Private `vpn` and `lan` `HTTPRoute`s stripping client `X-Papita-*` headers, stamping `X-Papita-Zone: vpn` or `lan`, and routing the Admin Workbench (`web`) and governance API (`api`). |
| `security-policy-channel.yaml` | Reference Envoy Gateway `SecurityPolicy` enforcing `ES256` `__Host-papita_ch` verification against cached in-cluster JWKS (`/api/.well-known/jwks.json`) plus `public` fail-closed `403` on spoofed `X-Papita-Zone` and forbidden path prefixes. |

## Applying via Kustomize overlay (human-approved)

Keep real hostnames, TLS `certificateRefs`, and cluster CIDRs out of git. Create a local/GitOps overlay referencing this directory as a base:

```yaml
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - ../../deploy/envoy-gateway
patches:
  - target:
      kind: Gateway
      name: papita-unified-auth
    patch: |-
      - op: replace
        path: /spec/listeners/0/hostname
        value: <public-sso-hostname>
```

Validate before requesting approval to apply:

```bash
kubectl kustomize deploy/envoy-gateway
kubectl apply -k <overlay-dir> --dry-run=server
```

## Security invariants

1. **No trusted client headers:** Every listener removes client-supplied `X-Papita-Zone`, `X-Papita-User`, `X-Papita-Email`, `X-Papita-Tenant`, and `X-Papita-Roles` before stamping the listener's immutable `X-Papita-Zone`.
2. **Fail-closed public surface:** On `public`, any request carrying a client-supplied `X-Papita-Zone` header or targeting `/admin/*`, `/api/v1/admin/*`, or `/internal/v1/*` returns `403 Forbidden`.
3. **Origin verify on `public`:** The Helm `publicRoute` (`deploy/chart/values.yaml`) also requires the `X-Origin-Verify` header match (Secret `papita-unified-auth-origin-verify`); offline renders omit the route when the Secret is absent.
4. **NetworkPolicy parity:** Ensure the cluster CNI enforces default-deny `NetworkPolicy` before exposing `/internal/v1/*` or onboarding additional public apps.
