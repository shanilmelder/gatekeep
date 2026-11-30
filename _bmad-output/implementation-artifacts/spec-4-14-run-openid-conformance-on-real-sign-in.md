---
title: 'Story 4.14: Run OpenID conformance on real sign-in'
type: 'feature'
created: '2026-11-27'
status: 'done'
baseline_revision: 'd83b556da21b1dd5e24f244278bc47f5df4b8c77'
review_loop_iteration: 1
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-4-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-4-13-log-out.md'
warnings: ['oversized']
deferred:
  - 'An authorize request without PKCE to the conformance Tenant writes one event each, with no limit: by design (each use recorded), one Dev Tenant only.'
  - 'Each host checks its own GATEKEEP_CONFORMANCE_TENANT: Host.Admin started without it allows Prod labels while Host.Hosted runs with it.'
  - 'A Prod Tenant stuck in creating or deleting blocks both hosts from starting with the setting on (fails closed, no way out named).'
  - 'Strip oi_tkn_id and oi_au_id from ID tokens; revoke tokens issued from a reused code; prompt=none with a reusable Session; an acr claim (deferred-work.md).'
---

<intent-contract>

## Intent

**Problem:** Nothing checks Gatekeep against the OpenID Foundation conformance suite. FR-23 and SM-4 promise the Basic OP, Config OP and RP-Initiated Logout OP plans, but there's no CI job, no seeded stack and no `GATEKEEP_CONFORMANCE_TENANT`. The suite also never sends PKCE in these plans (every module's base class, `AbstractOIDCCServerTest`, omits `code_challenge`). Gatekeep requires PKCE on every code flow (FR-13), so the suite fails almost every module unless one rule is relaxed, exactly as AD-25 foresees.

**Approach:**
- **Setting:** `GATEKEEP_CONFORMANCE_TENANT` names one Tenant by its Subdomain.
- **Relaxed rule:** for that Tenant, while it is labelled Dev and judged on each request, a code flow without PKCE is allowed. Each such request is recorded as an Audit event.
- **Guards:** with the setting on, a host refuses to start while any Prod Tenant exists, and labelling or creating a Tenant as Prod is refused.
- **CI job:** a new `conformance` job brings up the real production stack. It seeds it only through public surfaces: the bootstrap claim, the Admin API, then sign-up on Hosted Login. It then runs the three plans with the suite's own runner. Playwright does the browser steps the suite asks for, and each plan's results are stored as a CI artifact.

## Boundaries & Constraints

**Always:**
- **Setting:**
  - `GATEKEEP_CONFORMANCE_TENANT` maps to `Gatekeep__ConformanceTenant` for `hosted` and `admin`. Add it to `deploy/compose.yaml` and the identical copy in `deploy/compose.dev.yaml`, both defaulting to empty.
  - Unset or empty means off. A value that isn't a valid Tenant Subdomain is a refused setting, through `HostProfile.RefusedHostSettings` (`src/Adapters/Hosting/HostSettings.cs:23-26,244-246`).
  - Document it in `docs/install.md`'s env table: never in production, and a Prod Tenant blocks it.
- **Startup with the setting on:** after settings pass, `hosted` and `admin` read whether any non-deleted Tenant has label `prod`, before they serve.
  - If one does: log `"{Host} refuses to start: GATEKEEP_CONFORMANCE_TENANT is set and a Prod Tenant exists."` and exit 1, as `RunGatekeepAsync` does (`src/Adapters/Hosting/GatekeepHosting.cs:145-166`).
  - A database that can't be read also refuses. The check never treats an unread label as "no Prod".
  - This is a new, database-backed step. `HostSettings.cs:263` checks only settings and files.
- **Labelling with the setting on:**
  - `TenantManagement.ChangeLabelAsync` (`src/Modules/Management/Core/TenantManagement.cs:260-325`) refuses a change to `prod`, after the capability check and parse. Create Tenant (`TenantsApi.cs:286,299`) refuses `label: prod` the same way.
  - The answer is 409 RFC 9457, `code: conformance_tenant_set`, with the fixed detail "A Tenant can't be labelled Prod while GATEKEEP_CONFORMANCE_TENANT is set." Nothing is written, and no Audit event goes on the success path.
  - Add a `LabelChangeStatus` member, and the Create Tenant equivalent.
  - Labels other than `prod`, and every request with the setting off, behave exactly as today.
- **The one relaxed rule (FR-13, PKCE presence on `/connect/authorize`):**
  - Remove the global `options.RequireProofKeyForCodeExchange()` (`src/Modules/Protocol/Core/ProtocolServer.cs:134`). Enforce the same rule in a Gatekeep authorization handler.
  - Every Tenant that isn't the conformance Tenant must get byte-for-byte the response it gets today, which the existing `AuthorizationCodeTests` assert. That includes the error code, description and redirect-vs-page decision.
  - **The exception:** the request's resolved Tenant has the configured Subdomain, AND the label read for this request is `dev`. Then a missing `code_challenge` is allowed.
  - **Label read:** per request, in the same lookup or transaction that serves it. Follow the precedent at `src/Modules/Tenancy/Core/Tenants.cs:119`. Never cache it.
  - **Audit:** each allowed request writes the Protocol event `protocol.conformance.pkce_relaxed` on the Tenant's Log, in that request's transaction, recording the client_id and nothing secret. Add it to `src/Modules/Protocol/Contracts/ProtocolEvents.cs`, then regenerate `docs/audit-events.md` and `LogCatalogue.Generated.cs` with `dotnet run --project tests/Architecture/Generator`.
  - **Still enforced, even for the conformance Tenant:**
    - `code_challenge_method=plain` is rejected.
    - A present challenge must be S256.
    - Discovery stays S256-only.
    - A code issued with a challenge still needs its verifier.
- **Only that rule is relaxed.** A plan module that fails any other rule is recorded in the expected-failures file with a `comment` naming the rule and FR. Never relax the rule itself.
- **CI job `conformance`** (`.github/workflows/ci.yml`):
  - Runs `GATEKEEP_HOST_REPO=${{ github.workspace }} docker compose -f deploy/compose.dev.yaml run --rm --build --entrypoint sh stack deploy/ci/conformance/run.sh`, with timeout-minutes 60.
  - Is added to `build`'s `needs` and its echo line (`ci.yml:111-125`).
  - Uploads `deploy/ci/conformance/out/` per plan with `actions/upload-artifact`, SHA-pinned like the checkout step, `if: always()`.
  - **No new compose service:** `ComposeConfigTests.Dev_runs_the_production_stack_unchanged` pins the dev-only services (`tests/Isolation/Stack/ComposeConfigTests.cs:499-518`).
- **`deploy/ci/conformance/run.sh`:**
  - Installs the stack as `deploy/ci/stack-check.sh:117-166` does: keygen, passwords, bootstrap-dir, openbao, openbao-setup, migrate, `up -d --wait`, `cli init`.
  - Uses project `gatekeep-conformance` and secrets `./secrets-conformance`.
  - Uses `GATEKEEP_TENANT_ZONE=gatekeep.test` and `GATEKEEP_ADMIN_HOST=admin.gatekeep-admin.test`. Not `.localhost`, which Chromium pins to loopback.
  - Uses `GATEKEEP_HTTPS_PORT=443` and `GATEKEEP_CONFORMANCE_TENANT=conformance`.
  - Starts the suite. Then runs seed, then the plans, in `gatekeep/tests:local` containers started with `docker run --add-host <name>:host-gateway`, as `stack-check.sh:311` does.
  - Every name (Tenant, Admin, suite) resolves to the runner through its published port.
  - It always tears down, as `stack-check.sh` `cleanup` does, plus the suite.
- **Suite:**
  - `deploy/ci/conformance/compose.suite.yaml` runs the prebuilt `registry.gitlab.com/openid/conformance-suite:release-v5.3.5`, its `nginx` image at the same tag, and `mongo:6.0.13`, each pinned by digest.
  - The server runs with `SPRING_PROFILES_ACTIVE=dev` and `BASE_URL=https://suite.gatekeep.test:8443`, nginx publishes 8443, and `extra_hosts` maps the Tenant host and the suite name to `host-gateway`.
  - `run-test-plan.py` and `conformance.py` are fetched at the same pinned tag and run in `python:3.13-alpine` (digest-pinned) with `httpx` and `pyparsing`.
  - `CONFORMANCE_DEV_MODE=1`, `--export-dir`, and the two expected-results files are passed in.
- **Plans:**
  - `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`
  - `oidcc-config-certification-test-plan`
  - `oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]`
- **Seed (`deploy/ci/conformance/seed.mjs`, Node + Playwright from the tests image):**
  1. Claim the bootstrap token from the secrets dir.
  2. Register an Admin passkey with a CDP virtual authenticator (copy `tests/browser/credential-setup.spec.ts:46-58`).
  3. Through the Admin API with that session: create Dev Tenant `conformance` and poll until it's active.
  4. Turn email verification off (Dev only).
  5. Enable the Database Connection with sign-up allowed.
  6. Create two web Applications: `client` and `client2`. Each gets redirect URI `https://suite.gatekeep.test:8443/test/a/gatekeep/callback`, logout URL `.../test/a/gatekeep/post_logout_redirect` and the Connection enabled, and its secret is captured.
  7. Sign up one User through Hosted Login's real UI.
  8. Write the suite config JSON: `alias: gatekeep`, `server.discoveryUrl`, `client`, `client2`, `scope: openid`.
  - Write secrets only under `deploy/ci/conformance/out/`, which is gitignored and never printed.
- **Browser agent (`deploy/ci/conformance/agent.mjs`):**
  - Runs beside `run-test-plan.py`. It polls the suite API for running modules in WAITING that list browser URLs, and visits each in Chromium with `ignoreHTTPSErrors`.
  - On the sign-in, it types the User's email, then password. On "Log out of conformance?" it confirms.
  - For modules waiting on an image placeholder, it uploads the page screenshot through the suite's image API. Those modules land as REVIEW.
  - Take the API calls from `conformance.py` and the suite's `src/main/resources/static` sources at the pinned tag.
- **Evidence:**
  - `--export-dir` gives one zip per plan. The agent also saves each plan's HTML export (`api/plan/exporthtml/<id>`) and a `summary.md`: per plan, counts by result, and each failure's module and condition. That summary is appended to `$GITHUB_STEP_SUMMARY`.
  - The job fails on any unexpected failure or timeout, as `run-test-plan.py` exits. `REVIEW` counts as a pass.

**Never:**
- Relax any rule for a Tenant that isn't Dev, or for any Tenant but the named one, or by any means but the per-request check.
- Relax anything when the setting is unset.
- Use the suite's HtmlUnit `browser` scripts. They can't run the React bundle reliably.
- Add a CLI command, migration-free SQL seeding or a test-only route to production code for seeding.
- Print a client secret, password, token or bootstrap token in CI logs.
- Implement Story 18.2. "All pass" is that story's; this one runs the plans, records results and gates on regressions.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Relaxed | setting `conformance`, that Tenant labelled dev, authorize with no `code_challenge` | flow proceeds to Hosted Login; `protocol.conformance.pkce_relaxed` written once | — |
| Label not dev | setting on, Tenant `conformance` relabelled staging in the DB | the next request is refused exactly as today's no-PKCE request | standard error |
| Other Tenant | setting on, another Dev Tenant, no challenge | refused as today | standard error |
| Setting off | unset, `conformance` Tenant, no challenge | refused as today; no event | standard error |
| plain | conformance Tenant, `code_challenge_method=plain` | refused as today | standard error |
| Prod exists at start | setting on, a Prod Tenant row | hosted/admin exit 1 with the refusal line | — |
| Malformed setting | `GATEKEEP_CONFORMANCE_TENANT=Bad_Name` | refused setting at startup | exit 1 |
| Label Prod | setting on, PUT label prod or Create with prod | 409 `conformance_tenant_set`, nothing written | — |
| Label staging/dev | setting on | unchanged behavior | — |

</intent-contract>

## Code Map

- `src/Modules/Protocol/Core/ProtocolServer.cs:134` -- global PKCE requirement to replace; `:146-150` S256-only (keep); handler registration style `:197,246,256-266`.
- `src/Modules/Protocol/Core/AuthorizeEndpoint.cs:185-226,295-310,383-426` -- where authorize validation and error page/redirect decisions live; the new PKCE handler mirrors these.
- `src/Modules/Protocol/Core/TokenEndpoint.cs:165-177` -- per-request Audit write pattern (`AuditEvent`, `KeepOnFailure`).
- `src/Modules/Protocol/Contracts/ProtocolEvents.cs:17` -- Protocol event catalogue; new event here. Contract comments can't say "commit"/"rollback" (`PersistenceRuleTests`).
- `src/Modules/Tenancy/Core/Tenants.cs:119` -- per-request label read precedent (`t.label = 'dev'`), used by `SignInService.cs:111`.
- `src/Adapters/Hosting/HostSettings.cs:23-26,44,52+,244-263` -- `HostSettingNames`, refused settings; `GatekeepHosting.cs:145-166` refusal logging and exit.
- `src/Gatekeep.Host.Hosted/Program.cs:24-30`, `src/Gatekeep.Host.Admin/Program.cs:14-20` -- per-host startup wiring.
- `src/Modules/Management/Core/TenantManagement.cs:260-325`, `Contracts/ITenantManagement.cs:182+` -- label change and `LabelChangeStatus`; `src/Gatekeep.Host.Admin/TenantLabelApi.cs:73-150`, `TenantsApi.cs:286,299`, `AdminResponses.cs:112,130,246` -- API mapping and error codes; `AdminApi.cs:423,1426-1440` OpenAPI descriptions (regenerate `packages/api-client/src/schema.generated.ts` if the repo's OpenAPI diff test requires).
- `tests/Isolation/Hosting/HostStartupTests.cs:30-49,177-201`, `HostProcess.cs:17` -- startup refusal tests.
- `tests/Isolation/Protocol/AuthorizationCodeTests.cs:718-729,814-870` -- PKCE tests, `CodeFlowSetup`, `Pkce.New`, `CodeFlow`; `ProtocolHost.cs:189-303` -- `ProtocolDatabase` tenant/client helpers.
- `tests/Isolation/TestTenants.cs:34` -- `InsertAsync(..., label)`.
- `deploy/ci/stack-check.sh:17-60,117-166,302-330` -- install sequence, cleanup, internal CA, `docker run --add-host` pattern; `deploy/compose.dev.yaml:501-519` -- `stack` service reused with `--entrypoint`.
- `.github/workflows/ci.yml:111-140` -- `build` aggregate and `stack` job to mirror.
- `tests/browser/credential-setup.spec.ts:46-58`, `tests/browser/signin.spec.ts:47-77` -- virtual authenticator setup; `apps/admin-dashboard/src/BootstrapPage.tsx:43-70` -- bootstrap claim; `src/Gatekeep.Host.Admin/CredentialRegistrationApi.cs` -- passkey registration.
- `tests/Architecture/AuditCatalogueTests.cs`, `tests/Architecture/InstallDocTests.cs:113-116`, `tests/Architecture/TenantRuleTests.cs:311`, `tests/Isolation/Stack/ComposeConfigTests.cs:484-540,836` -- pinned lists a change may trip.
- Suite source at the pinned tag (a shallow clone of master `41cb402` is at `C:\Users\esm\AppData\Local\Temp\claude\d3d19dda06faa975\7db93011-fa5b-4387-a002-22d20771c707\scratchpad\repo`; read `scripts/run-test-plan.py`, `scripts/conformance.py`, `docker-compose-prebuilt.yml`, `docker-compose-localtest.yml`, `.gitlab-ci/expected-failures-oidcc.json`).
- `docs/threat-model.md:259` (T-36) -- update to name the Prod-label refusal; `_bmad-output/implementation-artifacts/deferred-work.md:316` -- close this item.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Hosting/HostSettings.cs`, `GatekeepHosting.cs`, `src/Gatekeep.Host.Hosted/Program.cs`, `src/Gatekeep.Host.Admin/Program.cs` -- add the `ConformanceTenant` setting, its Subdomain validation, and the database-backed "no Prod Tenant" startup step -- AD-25 startup refusal.
- `deploy/compose.yaml`, `deploy/compose.dev.yaml` -- pass `Gatekeep__ConformanceTenant: ${GATEKEEP_CONFORMANCE_TENANT:-}` to hosted and admin identically -- both must match.
- `src/Modules/Management/**`, `src/Gatekeep.Host.Admin/TenantLabelApi.cs`, `TenantsApi.cs`, `AdminResponses.cs`, `AdminApi.cs` -- refuse Prod while set, 409 `conformance_tenant_set` -- AD-25 label refusal.
- `src/Modules/Protocol/Core/ProtocolServer.cs` + a new handler file in `src/Modules/Protocol/Core/` -- replace the global PKCE requirement with the per-request rule and its Audit event -- the one relaxed rule.
- `src/Modules/Protocol/Contracts/ProtocolEvents.cs`, `docs/audit-events.md`, `src/Gatekeep.Host.Admin/LogCatalogue.Generated.cs` -- new event, regenerated.
- `tests/Isolation/Protocol/ConformanceTenantTests.cs` (new) -- every I/O matrix row for authorize (relaxed + event, label read per request, other Tenant, setting off, plain); `tests/Isolation/Hosting/HostStartupTests.cs` -- Prod exists, unreadable DB, malformed value; `tests/Isolation/**/TenantLabel*Tests.cs` and Create Tenant tests -- 409 rows and unchanged rows.
- `deploy/ci/conformance/run.sh`, `compose.suite.yaml`, `seed.mjs`, `agent.mjs`, `expected-failures.json`, `expected-skips.json`, `.gitignore` entry for `deploy/ci/conformance/out/` and `deploy/secrets-conformance/` -- the harness.
- `.github/workflows/ci.yml` -- `conformance` job, artifact upload, add to `build` needs.
- `docs/conformance.md` (new) -- how CI runs the plans, the relaxed rule and why (AR-41), each expected failure/skip with its FR reason (the FR-23 deviation record), and how to read the artifacts; `docs/install.md` -- the setting's row; `docs/threat-model.md` -- T-36.
- `_bmad-output/implementation-artifacts/deferred-work.md` -- mark the :316 item done by Story 4.14.

**Acceptance Criteria:**
- Given a PR, when CI runs, then the `conformance` job brings up the production stack with a Dev Tenant `conformance`, runs Basic OP, Config OP and RP-Initiated Logout OP, and uploads one artifact per plan holding its export zip and HTML, with a per-plan summary in the job summary.
- Given a plan module fails or times out and isn't in the expected-failures file, when the job ends, then it fails and `build` fails.
- Given every expected failure or skip, when `docs/conformance.md` is read, then each is listed with the rule and FR it comes from.
- Given `GATEKEEP_CONFORMANCE_TENANT` set and a Prod Tenant, when hosted or admin starts, then it exits 1 with the refusal line.
- Given it set, when a Tenant is labelled or created Prod, then 409 `conformance_tenant_set` and nothing changes.
- Given a relaxed authorize request, when served, then exactly one `protocol.conformance.pkce_relaxed` event is on that Tenant's Log.

## Spec Change Log

- **Request objects answered at the client (found by the conformance run).** Basic OP's `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` hung waiting for a callback: OpenIddict refused `request` before the client was known, so Gatekeep showed its static page and the suite never heard back. OpenIddict's `ValidateRequestParameter` and `ValidateRequestUriParameter` are removed; `TakeRequestObjects` takes both parameters out of the request, and `RefuseRequestObjects`, right after `TrustRedirectTarget`, answers `request_not_supported` or `request_uri_not_supported` at the registered redirect URI with `state` and `iss` (OIDC Core §3.1.2.6, §6.1, §6.2). The module is then an expected skip. The seed also writes `client_secret_post` for the suite's module of that name, and the expected-failures and expected-skips files list the Basic OP deviations (`docs/conformance.md`).

## Review Triage Log

### 2026-11-30 — Review pass
- verdicts: 38 findings across Blind Hunter, Edge Case Hunter, Verification Gap and Intent Alignment (many duplicates) — medium 6, low 20, false 7, info 5
- findings:
  - `false` `reject` (Blind, Verification, Intent) The PKCE check moved ahead of OpenIddict's and changes error precedence and the method-only description — in OpenIddict 7.7.2 the global requirement is the first branch of `Authentication.ValidateProofKeyForCodeExchangeParameters` (ID2029, before ID2037), so `Order - 1` with ID2029 is today's answer at today's place; a literal-Location test now pins it.
  - `false` `reject` (Blind, Intent) The token-side skip is unsafe and unaudited — OpenIddict's `ValidateCodeVerifier` still refuses a missing verifier for a code issued with a challenge; a code issued without one was audited at authorize. Documented in Design Notes and `docs/conformance.md`.
  - `medium` `patch` (Blind, Edge) The agent can open two drivers for one module — the module is registered before any await.
  - `medium` `patch` (Blind, Edge) One failed `api/runner/running` poll drops every module and revisits its URLs — a failed poll skips the tick.
  - `medium` `patch` (Blind, Edge) A crashed agent stalls the job to the 60-minute limit — the runner runs detached and is stopped when the agent dies; teardown also runs if the first step fails.
  - `medium` `patch` (Blind, Intent) Uploaded artifacts hold the throwaway stack's client secrets, contrary to the comments — the comments and `docs/conformance.md` say so plainly; CI logs never print them.
  - `low` `patch` (Blind, Edge, Intent) Prod refusal precedes the Subdomain check on create, and an already-Prod Tenant set to Prod gets 409 — refused after the parse, and only for a real change; tests added.
  - `medium` `patch` (Verification) Every "as today" assertion compares the new build with itself — the missing-challenge and method-only Locations are pinned literally.
  - `low` `patch` (Verification) A relaxed request refused later keeps an event? — it rolls back with the request; `A_relaxed_request_refused_later_keeps_no_event` proves it with `prompt=none`.
  - `low` `patch` (Verification) Weak or implicit tests: the challenge-code exchange asserts only 400, the other-Tenant label is implicit, no token-side relabel, deleted Prod and empty setting at startup untested — all added.
  - `false` `reject` (Blind) `out/` written by a non-root image — the tests image has no `USER`, so it runs as root.
  - `low` `defer` (Edge) Unlimited `pkce_relaxed` events, per-host setting mismatch, Prod Tenant stuck in creating/deleting — see `deferred`.
  - `low` `reject` (Edge) The production compose file passes the variable through — required by the spec, and documented as never-in-production.
  - `low` `reject` (Intent) The install doc row sits in its own table, and the per-plan artifacts hold the agent's exports rather than the runner's zip — content equivalent; the runner's zips are in `conformance-logs`.

### 2026-11-30 — CI iterations
- Run 1: the agent read a `status` field `api/runner/{id}` doesn't have, so no module reached the browser — it reads `api/info/{id}`; two tests had a JSON-escaped apostrophe and an eagerly evaluated assert message.
- Run 2: all three plans ran; the Basic OP deviations were recorded, `client_secret_post` added to the suite config, and request objects answered at the client (Spec Change Log).
- Run 3: `conformance` passed; one new test expected `invalid_client` where an unknown client's page has always said `invalid_request` — it now compares with the same request without `request`.

## Design Notes

- **Why PKCE is the relaxed rule:** the suite's OIDCC server tests never send `code_challenge` (only `oidcc-ensure-request-with-valid-pkce-succeeds` does), and there is no config switch for it. AR-41 flagged this as unconfirmed. AD-25 is the agreed answer: relax it for one named Dev Tenant, with each use recorded.
- **Token endpoint:** the token endpoint's early `code_verifier` presence check is skipped for the same Tenant under the same per-request rule. That stays safe because OpenIddict's own check of the code still runs: a code issued with a challenge still needs its verifier.
- **Logout needs no relaxation:** Story 4.13 already logs out on no-hint, no-params and bad-hint requests without redirecting. That's what `oidcc-rp-initiated-logout-no-params` and the related tests expect.
- **RS256** is the Deployment algorithm (`TokenEndpoint.cs:206`), which the plans require.
- **Name resolution:** every party resolves the Tenant, Admin and suite names to the runner (`host-gateway`) and talks through published ports 443 and 8443. That way the issuer `https://conformance.gatekeep.test/` and the suite's redirect URIs mean the same thing to the suite server, the browser agent and Gatekeep.
- **Request objects:** unsupported, and said so to the client once its redirect target is trusted, like every other redirected error; before that, an unknown client or unregistered redirect URI gets the static page as without them. Found by the conformance run, not by the plan. No pushed authorization request or request caching is enabled, so no `request_uri` is ever Gatekeep's own.
- **Expect iteration:** the harness can only be proven in CI. Each push to CI costs about 40 minutes, so read the suite's API and runner sources at the pinned tag before writing the agent.

## Verification

**Commands:**
- None locally: CI is the only test run (`ci-is-test-source-of-truth`). Push, then read the `conformance`, `isolation`, `architecture` and `checks` jobs.

**Manual checks (if no CLI):**
- The `conformance` job's artifacts hold three plan zips plus HTML, and its summary lists the counts per plan.
- `git diff deploy/compose.yaml deploy/compose.dev.yaml` shows the same added lines in both.

## Auto Run Result

Status: done

**Summary:**
- **`GATEKEEP_CONFORMANCE_TENANT`** names one Tenant by Subdomain. While that Tenant's label, read per request in the request's transaction, is Dev, a code flow may leave out PKCE, and each such authorize request writes `protocol.conformance.pkce_relaxed`. Every other Tenant gets today's exact answers; `plain`, S256-only discovery and a challenge's verifier still hold.
- **Prod refused while set:** `Host.Hosted` and `Host.Admin` exit 1 if any Prod Tenant exists or the check can't read; creating or labelling a Tenant Prod is 409 `conformance_tenant_set`, nothing written.
- **CI `conformance` job:** installs the production stack, seeds it through the bootstrap claim, the Admin API and Hosted Login sign-up, runs Basic OP, Config OP and RP-Initiated Logout OP with the suite's runner at `release-v5.3.5`, a Chromium agent as the User, and uploads one artifact per plan plus logs and a job summary. It is in `build`'s needs.
- **Results (run 46372918822):** Config OP passed; RP-Initiated Logout 3 passed, 8 REVIEW; Basic OP 17 passed, 4 REVIEW, the rest expected failures, warnings and skips listed with rule and FR in `docs/conformance.md`.
- **Found by the run and fixed:** a `request`/`request_uri` from a known client with its registered redirect URI is answered `request_not_supported`/`request_uri_not_supported` at the client, not the static page.

**Review findings:** 38 (many duplicated across reviewers). 14 patched, 3 deferred, the rest rejected with reasons in the triage log. Both "PKCE order" findings were checked against the OpenIddict 7.7.2 source and rejected.

**Follow-up review recommended:** false. The request-object change came after review, but it is narrow, covered by tests for the redirect and both page cases, and proven by the conformance run.

**Verification:** CI only (`ci-is-test-source-of-truth`): `checks`, `architecture`, all `isolation` shards, `stack`, `release` and `conformance`.

**Residual risks:**
- The harness depends on the suite's API at the pinned tag; a tag bump needs the agent re-read.
- Expected entries that stop happening also fail the job, so a Gatekeep fix must remove its entry in the same change.

