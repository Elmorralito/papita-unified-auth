# Handoff: M4 operator console, slice 1 delivered (2026-12-21)

Read this first when picking the work up. Issue drafts for everything pending are in
[`issues-backlog.md`](issues-backlog.md); nothing in it has been filed yet.

## 1. Where things stand

| Item | State |
|---|---|
| PUA-001 admin governance (PR #5) | merged |
| PUA-002 tenants and subscriptions (PR #6) | merged |
| PUA-003 app registration (PR #7) | merged |
| PUA-004 operator sign-in and console read APIs (PR #8) | open, rebased on `main`, all CI checks pass, mergeable, waiting for review |
| `release` workflow on `main` | **failing** at `papita versions check` (see section 4); no release has been cut for M3 |
| M4 slices 2 to 4 (frontend) | not started |
| M5 downstream onboarding | not started |

Branches are no longer stacked: PR #8 contains only its own change.

## 2. What PR #8 delivered (backend half of M4)

- **Operator sign-in.** `GET /api/v1/admin/session/login?return_to=` and
  `GET /api/v1/admin/session/me`. It reuses the shared Cognito callback; the login transaction
  carries `purpose=operator`. A session is opened only for an active principal flagged
  `platform_operator` whose upstream sign-in proved a second factor, from `vpn` or `lan`.
  Refusals for a linked principal (inactive, not an operator, no second factor) write
  `operator.denied` and create no session. An unlinked identity is audited as `operator.denied`
  for its first five attempts per Cognito subject in a rolling 24 hours, then refused without a
  row. A changed zone or a failed upstream check creates no session and no audit row. Success
  writes `operator.signed_in`.
  `return_to` must be a plain same-site path (no open redirect).
- **Bearer transport.** The admin gate accepts the broker session id from the `__Host-pua_sso`
  cookie, or from `Authorization: Bearer <id>` so the console's BFF can forward the httpOnly
  cookie value. Either way the id is checked against the server-side session store.
- **First operator.** `papita-unified-auth bootstrap-operator --email … --subject <Cognito sub>
  [--display-name …]` creates or promotes the principal, links the Cognito identity and audits
  `operator.bootstrapped` in one transaction.
- **Read APIs** (all `no-store`, behind the existing vpn/lan + MFA + operator gate):
  `GET /tenants/{tid}/members`, `GET /tenants/{tid}/apps/{slug}/grants`,
  `GET /tenants/{tid}/apps/{slug}/scopes`, `GET /apps/{slug}/manifest`,
  `GET /apps/{slug}/manifests/{version}`, and a `correlation_id` filter on both audit routes.
- Docs: `docs/architecture.md` section 9.4 and the section 5.2 route list.

## 3. Decisions taken (do not relitigate without a reason)

1. **Dedicated operator sign-in**, not the application flow with a fake app. No tenant, no app,
   operator session pinned to `SYSTEM_AUDIT_TENANT_ID`.
2. **Four M4 slices, one branch and PR each, against `main`:** (1) backend reads and sign-in
   (done), (2) frontend shell, BFF and session, (3) the five pages, (4) Playwright E2E with a
   mock manifest.
3. **Session id is opaque and server-side.** The browser never holds a token; the BFF forwards
   the cookie value as a bearer.
4. **Custom roles and the sync revision** are read from the existing `grants-snapshot` route, so
   no separate roles endpoint was added.
5. **Idempotency keys are validated, not stored** (no response replay). This is documented
   behaviour, not an omission.

## 4. Pending, in suggested order

1. **Unblock the release workflow (PUA-005).** The failing step is
   `python3 -m papita.cli.main versions check` in the reusable release workflow. The framework
   is pinned at `v0.1.1`, whose `versions` discovery does not skip vendored manifests, so it
   reads the vendored chart `deploy/chart/vendor/papita-app-lib/Chart.yaml` (0.1.1) against the
   project's own 0.1.0 and reports `manifests disagree`. The fix is already upstream (framework
   commit "skip vendored manifests in versions discovery", in `v0.2.0`). Needs: bump the pinned
   SHA and tag comment in `.github/workflows/{ci,release,deploy}.yml`, update
   `.copier-answers.yml`, run `papita agents sync`. Workflow edits need human approval. Do not
   hand-edit versions.
2. **Merge PR #8** after review.
3. **M4 slice 2 (PUA-006)**, then **slice 3 (PUA-007)**, then **slice 4 (PUA-008)**.
4. Read-model gaps the pages need: sync health (PUA-009) and principal MFA/linked identities
   (PUA-010).
5. Hardening and hygiene: operator session lifetime and limiter (PUA-011), operator management
   and last-operator guard (PUA-012), test hygiene (PUA-013).
6. Decision needed: delegated tenant administration (PUA-014).
7. M5 onboarding of the two downstream apps (PUA-015, PUA-016).

## 5. Things to watch when starting slice 2

- **Cookie name.** `docs/strategy.md` says `__Host-session`; the broker sets `__Host-pua_sso`.
  Configure the BFF proxy with `sessionCookie: "__Host-pua_sso"` (the proxy default is
  `__Host-session`) and fix the strategy text.
- **Cookie reach.** A `__Host-` cookie is bound to the host that set it. The sign-in callback
  runs on the API path of the auth host, so the console must be served from the same host for the
  BFF to see the cookie. Verify this in the chart and gateway before building pages.
- **Proxy allow-list.** The existing BFF route handler only allows `/info`; it needs the admin
  prefixes, `requireSession: true`, and an `Idempotency-Key` on every unsafe call (the proxy
  refuses unsafe methods without one).
- **Login page.** It only needs to link to `/api/v1/admin/session/login?return_to=…`; the
  backend does the rest and redirects back to a relative path.
- **Workbench rule.** Zero app-specific TypeScript: every view is driven by the manifest
  payload. No domain rules in the frontend; no JWTs in `localStorage`.

## 6. Known gaps in what shipped

- The Contract Explorer's "pending events" figure and the principals page's MFA-enrolled badge
  have no backend source yet (PUA-009, PUA-010).
- There is no way to list, promote or demote operators after the first one (PUA-012).
- Operator sessions share the application session lifetime, and operator login shares the
  authorize rate limiter (PUA-011).
- `tests/` has pre-existing mypy errors (only `src` is type-checked in CI), a few tests read
  private attributes of fakes, and the settings-bound `bootstrap-operator` path is not covered
  (PUA-013).
- No tenant-scoped admin role exists; only platform operators can govern (PUA-014).

## 7. How to resume

Gates the repo expects (run from `backend/`; use `poetry run` or the project venv):

```bash
ruff check . && ruff format --check .
mypy src
interrogate -c pyproject.toml src        # minimum 90%
pytest                                   # plain pytest; Postgres tests skip without a database
papita doctor secrets && papita doctor project
```

To run the Postgres-marked tests, start any throwaway PostgreSQL, point
`PAPITA_TEST_DATABASE_URL` at an empty database, run `pytest`, then **unset the variable**
(a leftover value makes later runs fail). CI uses a service container instead.

Tests use in-memory doubles (`tests/sso_fakes.py`, `tests/admin_fakes.py`,
`tests/registry_fakes.py`) plus SQL scenarios shared by SQLite and PostgreSQL
(`tests/*_sql_scenario.py`). Layering is enforced by `tests/test_architecture.py`.

## 8. Working agreements in force

- Ask before every commit, push, release, workflow or `deploy/` edit, and before filing or
  closing issues and PRs. A past approval never carries over.
- Show the full PR text and get a separate confirmation before `gh pr create`; PR bodies follow
  `.cursor/skills/pr-description/SKILL.md` and report only checks that were actually run.
- One branch and one PR per slice, base `main`. Branch sync is a required check, so rebase or
  merge `main` before pushing.
- Never read `.env*`, kubeconfigs, keys or state files; no real hosts, emails or local paths in
  files, commits or PR text.
- `gh` calls need network access in the agent sandbox.
