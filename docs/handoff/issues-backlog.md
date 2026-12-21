# Issue drafts (not filed)

Drafts for the work pending after PR #8, written to the repo's `create-issue` skill: title
`{type}/{PREFIX}-{NNN}: [{domain}] Sentence case summary`, domains from `.papita/project.toml`
(`auth`, `broker`, `contract`, `web`, `infra`, `docs`).

- **Numbering.** There are no GitHub issues yet; `PUA-001` to `PUA-004` were work-package names
  used in branches and PRs #5 to #8. Numbers below continue from `PUA-005`. Renumber on filing if
  the tracker assigns different ones.
- **Labels.** Use only existing labels (`enhancement`, `bug`, `documentation`, `dependencies`).
  No new labels are proposed.
- **Filing.** Run `gh issue create` only after the exact title, body and labels are approved.

## Order and dependencies

```text
PUA-005 (release unblock)         independent, do first
PUA-006 -> PUA-007 -> PUA-008     M4 slices 2, 3, 4 (slice 1 is PR #8)
PUA-009, PUA-010                  feed PUA-007's pages; can land before or during it
PUA-011, PUA-012, PUA-013         hardening and hygiene, any time after PR #8
PUA-014                           decision; may reshape PUA-012
PUA-015, PUA-016                  M5, after M4 and a framework release containing the contract
```

---

## PUA-005

**Title:** `ci/PUA-005: [infra] Bump the framework pin to v0.2.0 so the release workflow passes`
**Labels:** `bug`

## Summary

The `release` workflow on `main` fails at `papita versions check` with
`manifests disagree: pyproject.toml=0.1.0, Chart.yaml=0.1.1`, so no release is cut.

## Context

- The reusable workflows and the checked-out CLI are pinned to framework `v0.1.1`.
- That version's `versions` discovery does not skip vendored manifests, so it reads
  `deploy/chart/vendor/papita-app-lib/Chart.yaml` (0.1.1, the upstream chart's own version)
  against the project's 0.1.0 in `backend/pyproject.toml` and `deploy/chart/Chart.yaml`.
- Framework `v0.2.0` skips `*/vendor/*` (commit "skip vendored manifests in versions
  discovery"). The backend already depends on `papita-platform` v0.2.0.
- Reproduce by re-running the latest `release` workflow run on `main`.

## Tasks / deliverables

- [ ] Look up the `v0.2.0` commit SHA and replace the pinned SHA and `# v0.1.1` comment in
      `.github/workflows/ci.yml`, `release.yml` and `deploy.yml`.
- [ ] Update `.copier-answers.yml` (`_commit`, `framework_version`) via `copier update`, not by hand.
- [ ] Run `papita agents sync` and commit the result (clears the `agents.lock.json` drift warning).
- [ ] Check the v0.2.0 reusable workflows for changed inputs or permissions.
- [ ] Re-run `release` on `main` and confirm `versions check` passes.

## Acceptance criteria

- [ ] `papita versions check` passes in CI on `main`.
- [ ] The `release` workflow completes, or fails only for a reason unrelated to versions.
- [ ] `papita agents verify` reports no drift.
- [ ] No version in `pyproject.toml`, `Chart.yaml` or `package.json` was edited by hand.

## Out of scope

Editing or re-versioning the vendored chart; changing the project's own version.

## References

`docs/handoff/2026-12-21-m4-operator-console.md` section 4, framework `docs/releasing.md`.

---

## PUA-006

**Title:** `feat/PUA-006: [web] Console shell, operator session proxy and login (M4 slice 2)`
**Labels:** `enhancement`

## Summary

Build the frontend foundation of the operator console: guarded shell, BFF proxy to the admin
API, and the sign-in entry point. Depends on PR #8.

## Context

- `frontend/` has a Next 16 / React 19 skeleton: `src/proxy.ts` (public paths only), a login
  placeholder, `src/lib/api.ts` and a BFF route that allows only `/info` with
  `requireSession: false`.
- The backend sign-in is `GET /api/v1/admin/session/login?return_to=`; the session cookie is
  `__Host-pua_sso`; the BFF forwards its value as `Authorization: Bearer` (`docs/architecture.md`
  section 9.4).
- `docs/strategy.md` M4 item 1 names `__Host-session`; the real cookie differs.

## Tasks / deliverables

- [ ] `proxy.ts`: require a session cookie for `/admin/**`, send others to `/login`, set a
      strict-dynamic nonce CSP, and keep public paths minimal.
- [ ] Configure the BFF with `sessionCookie: "__Host-pua_sso"`, `requireSession: true` and the
      admin allow-prefixes; every unsafe call carries an `Idempotency-Key`.
- [ ] Login page linking to the backend sign-in with a validated relative `return_to`.
- [ ] Session bootstrap via `GET /api/v1/admin/session/me`; sign-out via the shared
      `POST /api/v1/sso/logout`.
- [ ] Shell layout with navigation for the five routes (empty states only).
- [ ] Verify the console and API share one host so the `__Host-` cookie reaches the BFF; document
      the result.
- [ ] Correct the cookie name in `docs/strategy.md`.

## Acceptance criteria

- [ ] An unauthenticated request to any `/admin/**` route redirects to `/login`.
- [ ] After sign-in the browser lands on `return_to`, and no token is readable from JavaScript or
      stored in `localStorage`.
- [ ] A 401 or 403 from the API returns the user to `/login` or a denied screen.
- [ ] Frontend `lint`, `typecheck` and unit tests pass, with tests for the proxy and the API client.

## Out of scope

The five pages (PUA-007) and E2E (PUA-008).

## References

`docs/architecture.md` sections 6 and 9.4; `docs/strategy.md` M4.

---

## PUA-007

**Title:** `feat/PUA-007: [web] Manifest-driven principals, contract, roles, grants and audit pages (M4 slice 3)`
**Labels:** `enhancement`

## Summary

Implement the five workbench views, rendered from the manifest and API data with zero
app-specific TypeScript.

## Context

Backend reads exist in PR #8 plus earlier routes: members, channel policies, grants, scopes,
manifests (payload and diff), `grants-snapshot` (custom roles, sync revision), audit with
`correlation_id`. Views per `docs/architecture.md` section 6.

## Tasks / deliverables

- [ ] `/admin/principals`: directory, status, invite, suspend, global sign-out, interactive
      public/vpn/lan channel matrix.
- [ ] `/admin/apps/[slug]`: active manifest version and hash, module, submodule and permission
      tree with `implies`, scope hierarchy, version history and diff.
- [ ] `/admin/apps/[slug]/roles`: built-in roles from the manifest and a custom-role permission
      matrix, shown only when `capabilities.allows_custom_roles` is true.
- [ ] `/admin/tenants/[tid]/grants`: cascading Principal, App, Role, Scope picker (scope types from
      `assignable_scope_types`, disabled for tenant-wide roles) and optional expiry; revoke.
- [ ] `/admin/audit`: cursor-paginated stream filtered by zone, action, principal and correlation id.
- [ ] Error envelope handling, loading, empty and denied states; accessible forms.

## Acceptance criteria

- [ ] No file under `frontend/` names a specific application, role or scope type.
- [ ] Every unsafe action sends an `Idempotency-Key` and shows the server's error envelope.
- [ ] Domain rules (zone ceilings, role validity, expiry limits) are enforced by the API; the UI
      only reflects the API's answer.
- [ ] Unit tests cover each view's data mapping; `lint` and `typecheck` pass.

## Out of scope

Sync-health and MFA badges until PUA-009 and PUA-010 land (render them as unavailable).

## References

`docs/architecture.md` sections 5.2, 6, 9.1 to 9.4; the `ui-heuristics` skill for review.

---

## PUA-008

**Title:** `test/PUA-008: [web] Prove a synthetic app manifest renders with zero frontend edits (M4 slice 4)`
**Labels:** `enhancement`

## Summary

Add the M4 verification gate: a Playwright E2E showing that onboarding a mock application
manifest makes its modules, roles and scope pickers appear without changing frontend code.

## Tasks / deliverables

- [ ] Playwright project and CI job (needs approval to edit `.github/workflows/`).
- [ ] Seed helper: register a mock app, publish its manifest, sync scopes, create an operator
      session against a throwaway database.
- [ ] Scenario: before publishing, the app is absent; after publishing, its modules, built-in
      roles and scope pickers render; publishing a second version changes the view.
- [ ] Assert the frontend source tree is unchanged between the two states.

## Acceptance criteria

- [ ] The E2E passes in CI and locally against a throwaway stack.
- [ ] It fails if a page hard-codes an application, role or scope type.

## Out of scope

Load or cross-browser matrices.

## References

`docs/strategy.md` M4 item 4.

---

## PUA-009

**Title:** `feat/PUA-009: [auth] Expose grant sync health per tenant and application`
**Labels:** `enhancement`

## Summary

The Contract Explorer needs `last_sync_revision` and the number of pending outbox events, per
tenant and application. Today only the revision is available (inside `grants-snapshot`).

## Tasks / deliverables

- [ ] Read use case and `GET /tenants/{tid}/apps/{slug}/sync-status` returning revision, pending
      count, oldest pending age and last delivery error class (no payloads, no URLs).
- [ ] SQL for the outbox counts scoped to the tenant; tests in the SQLite and PostgreSQL scenarios.
- [ ] Architecture doc update.

## Acceptance criteria

- [ ] The numbers match the outbox after a grant, a failed delivery and a successful delivery.
- [ ] The response never contains webhook URLs, secrets or event payloads.

## Out of scope

Retrying or purging events from the console.

---

## PUA-010

**Title:** `feat/PUA-010: [auth] Add MFA enrolment and linked identities to the principal read model`
**Labels:** `enhancement`

## Summary

The principals page should show whether a person has a second factor enrolled and which upstream
identities are linked. Neither is exposed today.

## Context

Identities are stored locally (`AdminStorePort.identities`). MFA enrolment lives in Cognito, so
it needs a read on the identity directory port.

## Tasks / deliverables

- [ ] Extend the directory port with a read of MFA enrolment; implement for Cognito and the test
      double; handle directory outages without failing the whole directory page.
- [ ] Add the fields to the members response (or a per-principal route) with a bounded fan-out.
- [ ] Tests for success, outage and disabled-user cases.

## Acceptance criteria

- [ ] The response states `unknown` rather than a guess when the directory is unreachable.
- [ ] No upstream subject or token is logged.

## Out of scope

Enrolling or resetting a person's factor.

---

## PUA-011

**Title:** `security/PUA-011: [auth] Give operator sessions their own lifetime and rate limiter`
**Labels:** `enhancement`

## Summary

Operator console sessions share the application session cookie lifetime, and operator login shares
the authorize rate limiter. A privileged session should expire sooner and be limited separately.

## Tasks / deliverables

- [ ] Propose and agree an idle and absolute lifetime for operator sessions; implement it in the
      session store and the cookie.
- [ ] Separate limiter key space and thresholds for `/admin/session/login`.
- [ ] Optionally re-check operator status at session creation and on a short interval.
- [ ] Tests for expiry and limiter behaviour; update section 9.4.

## Acceptance criteria

- [ ] An operator session older than the configured limits is rejected with the existing 401.
- [ ] Exhausting the operator limiter does not affect application sign-in.

## Out of scope

Step-up re-authentication for individual actions.

---

## PUA-012

**Title:** `feat/PUA-012: [auth] Manage platform operators with a last-operator guard`
**Labels:** `enhancement`

## Summary

After `bootstrap-operator` creates the first operator there is no way to list, promote or demote
operators. Disabling a person's account is the only way to remove access.

## Tasks / deliverables

- [ ] `GET /operators`, `PUT /principals/{id}/platform-operator` (operator only, idempotency key,
      audited, MFA session).
- [ ] Refuse to demote or disable the last active operator.
- [ ] `papita-unified-auth revoke-operator` for break-glass use with database access.
- [ ] Revoke the person's live broker sessions on demotion.
- [ ] Tests (use case, route, SQL) and docs.

## Acceptance criteria

- [ ] A demoted operator's next admin request is refused.
- [ ] The last operator cannot be removed through the API.
- [ ] Every change appears in the platform audit trail with actor and target.

## Out of scope

Tenant-level administrators (see PUA-014).

---

## PUA-013

**Title:** `test/PUA-013: [auth] Tighten test hygiene around fakes, typing and the bootstrap command`
**Labels:** `enhancement`

## Summary

Small test-quality debts found while delivering PR #8.

## Tasks / deliverables

- [ ] Fix the existing mypy errors under `backend/tests` and add `tests` to the mypy gate.
- [ ] Give the in-memory transaction store a public way to inspect pending transactions so tests
      stop reading `_items`.
- [ ] Cover the settings-bound path of `bootstrap-operator` (missing Cognito settings, issuer
      derivation) with a unit test.
- [ ] Add a test proving the cookie wins over a bearer header when both are present.

## Acceptance criteria

- [ ] `mypy` passes for `src` and `tests` in CI.
- [ ] No test accesses a private attribute of a fake.

---

## PUA-014

**Title:** `docs/PUA-014: [auth] Decide on delegated tenant administration`
**Labels:** `documentation`

## Summary

Only platform operators can govern; there is no tenant-scoped administrator. Decide whether
tenant admins are needed and, if so, how they relate to the manifest-driven roles.

## Tasks / deliverables

- [ ] ADR covering who may invite, grant and set channel policy inside one tenant, whether this is
      a platform-level role or an app-contributed one, and the audit and MFA requirements.
- [ ] If accepted, create follow-up issues; adjust PUA-012 accordingly.

## Acceptance criteria

- [ ] ADR merged with a clear accepted or rejected status.

---

## PUA-015

**Title:** `feat/PUA-015: [contract] Onboard Piggies-VetPharma-Track to the unified broker (M5)`
**Labels:** `enhancement`

## Summary

Publish Piggies' access manifest, sync `site` scopes, receive grant batches and move its BFF login
to the broker. Work happens in the Piggies repository; this issue tracks the hub side and the
coordination.

## Tasks / deliverables

- [ ] Manifest v1 from `PERMISSION_CATALOG`, the 8 built-in roles and the `site` scope type.
- [ ] Outbox events for `site` create, update and deactivate posted to `/internal/v1/scopes/sync`.
- [ ] Receiver for grant batches applying only when the incoming revision is newer than the
      stored one.
- [ ] BFF login and refresh moved to the broker (`__Host-papita_ch` plus session).
- [ ] Register the app in the hub with callbacks, origins and webhook; store the credential in the
      secret manager only.

## Acceptance criteria

- [ ] Out-of-order and duplicate batches leave Piggies' roles correct.
- [ ] Existing preprod and production data is untouched.

## References

`docs/strategy.md` M5, `docs/architecture.md` section 3.1.

---

## PUA-016

**Title:** `feat/PUA-016: [contract] Onboard save-ma-money to the unified broker (M5)`
**Labels:** `enhancement`

## Summary

Add the workspace grants table and receiver, publish the `ledger` manifest and register the
unified OIDC provider in save-ma-money.

## Tasks / deliverables

- [ ] `users.external_subject` and an RLS-enabled `workspace_grants` table implementing the grant
      repository, keeping `owner_id` on financial tables.
- [ ] Manifest v1 with the `ledger` scope type and six modules; default personal `ledger` scope on
      user link.
- [ ] `UnifiedOidcAuthProvider` registered next to the local development fallback.
- [ ] Register the app in the hub; credential in the secret manager only.

## Acceptance criteria

- [ ] A user linked through the broker gets a personal `ledger` scope and the expected role.
- [ ] Local development still works without the hub.

## References

`docs/strategy.md` M5, `docs/architecture.md` section 3.2.
