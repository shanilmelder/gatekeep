---
title: "Story 7.6: View a User's history"
type: 'feature'
created: '2026-12-06'
status: 'done'
baseline_revision: 'c86ad5770fe76b3e15db1b5525d33d51c1fe1b32'
review_loop_iteration: 0
followup_review_recommended: false
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-7-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-7-5-open-an-event-s-raw-detail.md'
warnings:
  - oversized
deferred: []
---

<intent-contract>

## Intent

**Problem:** The User page (Story 5.2) has Details, Sessions & devices and Roles & permissions, but no History, so an Admin can't see what happened to an account without copying its internal UUID into the Logs search (FR-30, FR-40, UX `User · History`).

**Approach:**
- **Server:** the existing Tenant Log search `GET /api/v1/tenants/{tenantId}/logs` also accepts the User's `usr_` public ID as `user`, beside a UUID or an email. No new route.
- **Screen:** a fourth tab on the User page, History (`?tab=history`), lists that User's events newest first from that search, and a row opens the same event drawer as the Logs page (Story 7.5), whose raw detail the server sends only to Editors and Owners.

## Boundaries & Constraints

**Always:**
- **Search parameter:** `user` is parsed as a UUID, else a `usr_` public ID (`PublicId.TryParse(PublicIdType.User, …)`), else an email; a value that is none of them (including a malformed `usr_…`) stays 400 `invalid_request`. A `usr_` ID filters exactly as its UUID does (events whose Actor or target is that User). Update the parameter's OpenAPI description and the route description's 400 sentence to name the `usr_` ID.
- **Tab:** shown after Roles & permissions, label "History", only when the Admin holds `tenant.logs.read` (every Tenant Role does). The panel mounts only when selected (Tabs already renders only the selected panel), so the read happens then.
- **List:** a `DataTable` with Time (UTC), the type as a `CodeBadge` toned by outcome, and the Description (the catalogue summary, else the type) as the `rowHeader` + `rowLink`; plus an Application column (`referenceOf(row, 'client')`). 50 a page with Load more (the search's `nextCursor`), as the Logs page does. Empty state "No events yet". Loading `SkeletonRows`; a failure is a `Banner` with Retry and the `ErrorReference`. Each read has its own `AbortController`.
- **Drawer:** opening a row (click, or keyboard via `onRowActivate`) opens the same `EventDrawer` behaviour as the Logs page: `selectedKey`, a read of `GET …/logs/{eventId}`, skeleton while loading, failure banner with Retry (404 without Retry), Esc/Close shut it, raw JSON with Copy JSON only when the server sent `raw`, the limited note otherwise. Share this with LogsPage rather than copying it: extract the drawer's read-and-render logic from `LogsPage.tsx` into one component (e.g. `apps/admin-dashboard/src/shell/LogEventDrawer.tsx`) used by both, keeping every existing `data-testid` (`log-event`, `log-event-failed`, `log-event-not-found`) and Logs page behaviour unchanged.
- **Server decides:** the Viewer/Editor difference comes only from the server's `raw` (null without `tenant.log_detail.read`); the search rows never carry detail. The UI adds no capability check of its own for raw.

**Never:**
- No new route, migration, capability or audit event; no audit of Log reads (Story 7.4's rule).
- No change to the search response shape, the detail endpoint, or the Deployment Log.
- No filter controls on the History tab; no drawer state in the URL.
- No change to `packages/ui` exports (so the browser fixture's `HOSTED` list is untouched); new labels go in `packages/ui/src/messages.tsx` only.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Search by `usr_` | `?user=usr_…` of user1 | Same events as `?user={user1 UUID}` | N/A |
| Malformed `usr_` | `?user=usr_bad` | 400 `invalid_request` | Nothing read |
| Other Tenant's User | `usr_` of a Tenant B User, via A | Empty list (RLS) | N/A |
| Viewer opens History | Events exist | Rows with summary; a row opens the drawer with summary rows and the limited note; no `[data-event-raw]`, no IP/User-Agent/email anywhere | N/A |
| Editor opens a row | `raw` sent | Drawer shows raw JSON with Copy JSON and the detail rows | N/A |
| No events | Empty list | "No events yet" | N/A |
| Read fails | 503 | Banner with Retry; Retry reads again | N/A |
| More than 50 | `nextCursor` set | Load more appends the next page with `cursor` | Failure banner with Retry |

</intent-contract>

## Code Map

- `src/Gatekeep.Host.Admin/TenantLogsApi.cs` -- `Parse` (~L265) handles `user`: insert the `usr_` branch between `IsUuid` and `IsEmail`. Class doc comment (~L137) names "a User by UUID or email": add the `usr_` ID.
- `src/Gatekeep.Host.Admin/AdminApi.cs:577-605` -- the search route's `QueryParameter(UserQuery, …)` description and the `WithDescription` 400 sentence ("a User that is neither a UUID nor an email").
- `src/Gatekeep.Kernel/Identifiers/PublicId.cs` -- `PublicIdType.User` (`usr`), `TryParse(type, text, out Guid)`.
- `docs/api/openapi-v1.json` -- generated from the running Admin host; the Architecture suite compares it with the generator (see `tests/Architecture/AdminApiRuleTests.cs` for how; regenerate by the same route the earlier stories used, or edit the two description strings to match the C# exactly). Then `packages/api-client/src/schema.generated.ts` via `pnpm --filter @gatekeep/api-client generate` (if pnpm isn't on PATH, use `corepack pnpm` or `npx pnpm`; check `packages/api-client/package.json`).
- `tests/Isolation/Audit/TenantLogSearchTests.cs` -- `Each_filter_narrows_the_path_Tenants_Log_only_newest_first` L34 (user UUID and email cases at L61-63): add the `usr_` case (`PublicId.Format(PublicIdType.User, user1)`) expecting the same IDs; the malformed theory rows at ~L205: add `?user=usr_bad` (and e.g. a `rol_` ID, which is not a User).
- `apps/admin-dashboard/src/shell/LogsPage.tsx` -- `readLogEvent` L69, `readLogs` L89 (both exported; reuse), the drawer state (`opened`, `currentRead`, `eventAttempt`, stale-ID guard `eventRead`), summary building with `eventSummary`, `eventStatus`, and the final `EventDrawer` render. Extract into the shared drawer component; LogsPage keeps `setOpened(null)` on a new search.
- `apps/admin-dashboard/src/shell/logEvent.ts` (`eventSummary`), `logs.ts` (`referenceOf`, `utcTime`) -- reuse.
- `apps/admin-dashboard/src/shell/UserDetailPage.tsx` -- the `Tabs` list (`details`, `sessions`, `roles`); add `history` after `roles` when `has('tenant.logs.read')`. The doc comment says "no MFA or History tab": update it and add a Story 7.6 paragraph. `UserRoles.tsx` is the sub-component pattern to follow for a new `UserHistory.tsx` (props `request`, `tenantId`, `userId`).
- `packages/ui/src/messages.tsx` -- the `Messages` interface (~L1265 `userTabRoles`) and English values (~L2221): add `userTabHistory: 'History'`, `userHistoryEmpty: 'No events yet'`, `userHistoryCaption` (table caption, hidden). Reuse `logsColumn*`, `logsLoadMore`, `loadFailed`, `retry`.
- `apps/admin-dashboard/src/shell/UserDetailPage.module.css` -- tokens-only styles if a wrapper is needed; LogsPage.module.css has `.time` and `.reference`.
- `tests/browser/admin-user-detail.spec.ts` -- mocked-API User page spec (constants `TENANT`, `MAYA`, `VIEWER`, `EDITOR`, `OWNER` L40-60; `describe` blocks per story at L493, L1147, L1280, L1429). Add a `History (Story 7.6)` describe in this file (no new spec file, so no Playwright project change). Note the Editor constant lacks `tenant.log_detail.read`; the drawer's raw comes from the mocked server answer, so mock `raw` per role. `tests/browser/admin-logs.spec.ts` has the drawer mocks to mirror. The Logs specs must keep passing after the extraction.
- Pinned lists checked and untouched by this design: no new route (CanaryFlows, RouteRegistry, AdminEndpointTests deployment list, LogRouteRuleTests), no `/login/api/*` path, no `packages/ui` export, no new nav group, no new problem status, no migration or grant, no Contracts text (so the commit/rollback word rule doesn't apply), no audit summary.

## Tasks & Acceptance

**Execution:**
- [x] `src/Gatekeep.Host.Admin/TenantLogsApi.cs`, `src/Gatekeep.Host.Admin/AdminApi.cs` -- accept a `usr_` public ID for `user`, and update the doc and OpenAPI descriptions -- so the User page can search by the ID it has.
- [x] `docs/api/openapi-v1.json`, `packages/api-client/src/schema.generated.ts` -- regenerate -- the contract drift check.
- [x] `tests/Isolation/Audit/TenantLogSearchTests.cs` -- the `usr_` filter case and malformed rows -- proves the server side against a real database.
- [x] `apps/admin-dashboard/src/shell/LogEventDrawer.tsx` (new), `LogsPage.tsx` -- extract the event drawer -- one drawer for Logs and History.
- [x] `apps/admin-dashboard/src/shell/UserHistory.tsx` (new), `UserDetailPage.tsx`, `packages/ui/src/messages.tsx` -- the History tab -- the screen.
- [x] `tests/browser/admin-user-detail.spec.ts` -- History cases: Viewer sees rows and a drawer with the limited note and no raw section or planted detail; Editor's row opens raw JSON; "No events yet"; 503 then Retry; Load more sends `cursor`; the search request carries `user=<usr_ id>`; `?tab=history` survives a reload; axe on the History tab (light and dark, one width is enough).

**Acceptance Criteria:**
- Given a Viewer on a User's History tab, when it loads and a row opens, then they see each event's summary, and neither the list nor the drawer holds raw personal detail (no raw JSON section, no IP address, User-Agent or email).
- Given an Editor on a User's History tab, when a row opens, then the drawer shows the event's raw detail with Copy JSON.
- Given `GET /api/v1/tenants/{A}/logs?user=usr_…`, when the Admin holds any Tenant Role in A, then the answer equals the search by that User's UUID, and a malformed `usr_` value is 400 `invalid_request`.
- Given CI, when the Logs page specs run after the drawer extraction, then they pass unchanged.

## Spec Change Log

## Review Triage Log

### 2026-12-06 — Review pass
- verdicts: 19 findings — high 0, medium 0, low 15, false 4, maybe-false 0
- notes: the reviewed diff covered `apps`, `src`, `packages`, `tests` and `docs` since the plan commit; `_bmad-output` was left out.
- findings:
  - Verification Gap:
    - `low` `patch` The History mock's `State.eventAnswer` hook is never set by any test. Fixed: the hook, its default and its check were deleted (`eventReads` stays, two tests assert on it).
  - Intent Alignment:
    - `low` `reject` AC 1's Viewer rule is browser-tested against a mocked `raw`, not re-checked on the History path at the server. History calls the very same `GET …/logs/{eventId}` whose role decision Story 7.5's `TenantLogEventTests` proves against a real database (Viewer gets `raw: null`, no planted value); the search never returns detail (`Every_Tenant_Role_reads_the_same_envelope_view`). Mocked browser specs are the project's template.
    - `low` `reject` AC 2 likewise. Same evidence as the row above.
    - `low` `reject` History leaves out events that name the User only by email in their detail. Every User event carries the User's reference as Actor or target; an email-only match would also pull in events about another User with the same address. The Logs page still offers the email search.
    - `low` `reject` History pages the whole Log rather than a short "recent" list. Newest first, 50 a page, is "recent events" with a way to go further; a hard cut-off would hide events an investigation needs.
    - `false` `reject` The LogsPage refactor is untested. Disproved: `tests/browser/admin-logs.spec.ts` exercises the drawer (open, raw, Viewer note, Esc, 503 Retry, 404, keyboard) and was left unchanged, so CI runs it against the extracted component.
  - Edge Case Hunter:
    - `low` `reject` A 403 on the History read shows Retry. Same as the Logs page, and Story 7.5 rejected the same finding: a role removed mid-session is rare and a separate state adds a branch.
    - `low` `reject` The Load more failure banner has no error reference. Same as the Logs page's Load more banner; adding state for it is more than a direct correction.
  - Blind Hunter:
    - `low` `patch` No History test covers a failed event read. Same root cause as the Verification Gap row (the unused hook); the failure and 404 banners live in the shared `LogEventDrawer`, which `admin-logs.spec.ts` covers. Fixed by the same deletion.
    - `low` `reject` Focus return after closing the drawer from a tab panel isn't asserted. The shared `Drawer` (Story 1.17) restores focus to its opener wherever it sits, and its own tests cover that.
    - `low` `reject` The History banners use `loadFailed` ("We couldn't load this page."). The Roles & permissions tab (`UserRoles.tsx`) uses the same message for its tab-level failure; a new message only for History would be inconsistent.
    - `low` `reject` The Load more banner differs from the first-read banner (no `ErrorReference`). Same as the Edge Case row above.
    - `false` `reject` Nesting `styles.page` doubles spacing. Disproved: `.page` is `display: flex; flex-direction: column; gap; min-width: 0` with no padding, so a nested one only spaces its own children.
    - `low` `reject` There is no Actor column. The Logs page has none either; the drawer's Actor row names who did it, and the design's History list wasn't drawn with one.
    - `low` `patch` The malformed rows miss the nil `usr_` ID. Fixed: `"?user=usr_" + 26 'a'` (the nil UUID) is a 400 row.
    - `low` `patch` The "User only Tenant B's Log names … finds nothing through A" comment overstates the assertion. Fixed: it now says it is a `usr_` ID with no event in A, and names user1's `usr_` ID (events in both Tenants, only `a1` returned) as the isolation proof.
    - `false` `reject` A hidden History tab may leave a blank panel. Disproved: `Tabs` falls back to `defaultSelected` ("details") for an unknown `?tab=`, and the test asserts no Log read and no History tab.
    - `low` `reject` `usr_` isn't tested with other filters or a cursor at the server. The filters are independent SQL fragments ANDed together; the cursor path is proved by `A_filtered_search_pages_with_its_cursor_through_matching_events_only`, and `usr_` resolves to the same `UserId` as a UUID before any of it.
    - `false` `reject` The Logs page User field has no `usr_` test. Disproved as a defect: the page passes the typed value through unchanged, and the server's parsing of `usr_` is tested on the real host.


## Design Notes

- **Why widen the search, not add a route:** the User page only knows the `usr_` ID, and the search already filters a User as Actor or target on indexed columns. Accepting the public ID there gives History its data with no new route (so no route inventories, canary flow or capability wiring) and also lets an Admin paste a `usr_` ID into the Logs search.
- **Viewer drawer:** Viewers can open a row too, as on the Logs page: the drawer shows the summary rows and the limited note. "Summaries only" is enforced by the server's `raw: null`, the same rule as Story 7.5.

## Verification

**Commands:**
- `dotnet build Gatekeep.slnx` -- expected: 0 warnings, 0 errors.
- `pnpm -r build` (or the corepack equivalent) -- expected: success, including the dashboard's type check.
- Tests are NOT run locally (project rule): CI runs them after the push.

## Auto Run Result

Status: done

**Summary:**
- The Tenant Log search (`GET /api/v1/tenants/{tenantId}/logs`) also takes a User's `usr_` public ID as `user`, beside a UUID or an email, and filters exactly as the UUID does. A malformed `usr_` value is 400 `invalid_request`. No new route, migration or capability.
- The User page has a fourth tab, History (`?tab=history`), shown with `tenant.logs.read` (every Tenant Role). It lists the User's events (Actor or target) newest first, 50 a page with Load more: Time (UTC), type badge, description and Application, "No events yet" when empty, a banner with Retry on failure.
- A row opens the same event drawer as the Logs page, now one shared component (`LogEventDrawer`). Raw JSON with Copy JSON appears only when the server sends `raw` (Editor and Owner); a Viewer gets the summary rows and the limited note.

**Files changed:**
- `src/Gatekeep.Host.Admin/TenantLogsApi.cs`, `AdminApi.cs` -- the `usr_` branch of the `user` filter and its OpenAPI descriptions.
- `docs/api/openapi-v1.json`, `packages/api-client/src/schema.generated.ts` -- regenerated descriptions.
- `apps/admin-dashboard/src/shell/LogEventDrawer.tsx` (new), `LogsPage.tsx` -- the drawer extracted from the Logs page, test IDs unchanged.
- `apps/admin-dashboard/src/shell/UserHistory.tsx` (new), `UserDetailPage.tsx`, `packages/ui/src/messages.tsx` -- the History tab and its three labels.
- `tests/Isolation/Audit/TenantLogSearchTests.cs` -- `usr_` filter cases and malformed rows (bad, a `rol_` ID, upper case, nil).
- `tests/browser/admin-user-detail.spec.ts` -- the History (Story 7.6) block: Viewer, Editor, empty, 503 and Retry, Load more with cursor, reload, no tab without `tenant.logs.read`, axe.

**Review findings:** 19 findings: 4 low ones patched as 3 fixes, 11 low ones rejected and 4 disproved, each with its reason in the Review Triage Log. Nothing was deferred.
- Patched: the unused `eventAnswer` mock hook removed; the nil `usr_` 400 row added; an overstated test comment corrected.
- Rejected low: AC 1 and AC 2 not re-checked at the server on the History path (Story 7.5's tests prove the same endpoint); email-only events left out; whole Log paged rather than a short list; Retry on a 403; no error reference on the Load more banner (twice); focus return not asserted; `loadFailed` wording; no Actor column; `usr_` not combined with other filters at the server.

**Follow-up review recommended:** false. Only low entries were patched (low 4 in 3 fixes; medium 0; high 0).

**Verification:**
- The implementer built in the `gatekeep/dev:local` container: `dotnet build Gatekeep.slnx` 0 warnings, 0 errors; `pnpm -r build` passed; after the patches `dotnet build tests/Isolation` 0 warnings, 0 errors.
- No tests run locally (project rule). CI runs the full suite on PR #93, and the PR merges only on green.

**Residual risks:**
- History isn't read again after an action on the same page (Block, Revoke): its list refreshes on Retry or when the tab is opened again.
- The browser specs mock the API; the role-to-`raw` rule rests on Story 7.5's server tests of the same endpoint.

**CI:**
- The first full run on PR #93 (run 47566130708) passed every job but `checks`: one browser test, the Story 5.2 Viewer test, still pinned the User page's tab list without History. The pin now includes History. Every History, Logs and `TenantLogSearchTests` case passed in that run.
