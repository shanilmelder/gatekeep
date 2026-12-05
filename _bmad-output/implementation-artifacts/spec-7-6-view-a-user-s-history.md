---
title: "Story 7.6: View a User's history"
type: 'feature'
created: '2026-12-06'
status: 'in-progress'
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

## Design Notes

- **Why widen the search, not add a route:** the User page only knows the `usr_` ID, and the search already filters a User as Actor or target on indexed columns. Accepting the public ID there gives History its data with no new route (so no route inventories, canary flow or capability wiring) and also lets an Admin paste a `usr_` ID into the Logs search.
- **Viewer drawer:** Viewers can open a row too, as on the Logs page: the drawer shows the summary rows and the limited note. "Summaries only" is enforced by the server's `raw: null`, the same rule as Story 7.5.

## Verification

**Commands:**
- `dotnet build Gatekeep.slnx` -- expected: 0 warnings, 0 errors.
- `pnpm -r build` (or the corepack equivalent) -- expected: success, including the dashboard's type check.
- Tests are NOT run locally (project rule): CI runs them after the push.
