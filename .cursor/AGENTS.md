# Agent guide

<!-- Project-owned: `papita agents init` writes this once and never overwrites it. -->

This repository is built on the Papita framework. Framework rules live in
`.cursor/rules/papita/` and are managed by `papita agents sync`; put rules specific to this
project in `.cursor/rules/project/`.

## Identity

- **What this service does:** Central SSO broker (over AWS Cognito), network-zone channel ticket issuer (`public`, `vpn`, `lan` for Envoy Gateway), and zero-hardcoded-role authorization registry syncing grants to onboarded Papita applications.
- **Owners / reviewers:** `@Elmorralito`
- **Environments:** local, ci, preprod, prod

## Commands

| Task | Command |
|---|---|
| Install | `cd backend && POETRY_SYSTEM_GIT_CLIENT=true poetry install` / `cd frontend && pnpm install --frozen-lockfile` |
| Lint and types | `cd backend && poetry run ruff check . && poetry run mypy && poetry run interrogate -c pyproject.toml src` |
| Tests | `cd backend && poetry run coverage run -m pytest && poetry run coverage report` |
| Web checks | `cd frontend && pnpm typecheck && pnpm lint` |
| Platform checks | `papita doctor secrets --root . && papita doctor project --root . && papita versions check --root .` |
| Agent pack | `papita agents verify --root .` (after framework upgrades: `papita agents sync --root .`) |

## How to work here

1. Read `docs/context.md`, `docs/architecture.md`, `docs/erd.md`, and `docs/strategy.md` before changing domain, schema, or contract behavior.
2. Find the framework component involved and read its guide in `.cursor/skills/papita-framework/references/` before writing code.
3. Make the smallest change that solves the task; keep `assert_layer_imports`, `assert_rls_coverage`, and `assert_unsafe_routes_use_dependency` green.
4. Stop and ask before commits, pushes, deploys, migrations on shared databases, workflow or deploy edits, and any WRITE or DESTRUCTIVE MCP tool.

## Domain invariants

- Never hardcode downstream application role codes, permission names, or business scope tables inside `papita-unified-auth`; all app authorization shapes arrive as `AppAccessManifest` data.
- AWS Cognito owns authentication credentials and MFA; `papita-unified-auth` never stores user passwords.
- Admin Workbench routes (`/admin/*`, `/api/v1/admin/*`) must remain restricted to `vpn` and `lan` network zones and must never be routed on the `public` Gateway listener.
- Internal M2M routes (`/internal/v1/*`) must remain ClusterIP-only behind `NetworkPolicy` and must never be exposed on any `Ingress` or `HTTPRoute`.
- Every Ring 2 table with `tenant_id` uses composite `(tenant_id, id)` keys and `enable_tenant_rls`; `audit_event` and `app_manifest_version` stay `make_append_only`.

## PR checklist

- [ ] Conventional Commit title; scope matches the change
- [ ] Tests added or updated; checks run and reported
- [ ] No secrets, real hosts, IPs or emails in code, docs or fixtures
- [ ] Docs updated where behaviour changed
