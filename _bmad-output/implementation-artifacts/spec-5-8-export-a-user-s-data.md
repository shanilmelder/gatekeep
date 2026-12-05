---
title: "Story 5.8: Export a User's data"
type: 'feature'
created: '2026-12-05'
baseline_revision: '7da215921a1db5ca28036b42cb59ca8f9be21e93'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-5-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-5-7-assign-roles-and-put-permissions-in-tokens.md'
warnings: ['oversized']
deferred:
  - summary: >-
      A slow or stalled client holds the export's streaming transaction and pooled gk_admin connection open with no limit.
    evidence: |-
      Step 2 keeps one TenantScope open while FlushAsync waits on the response body; no timeout or per-principal concurrency limit exists.
    location: >-
      src/Gatekeep.Host.Admin/UserExportApi.cs
    severity: medium
  - summary: >-
      A Token Family of a deleted Application exports application null, losing the Application's ID.
    evidence: |-
      IDirectory.FindApplicationAsync returns null for a deleted Application (Story 3.5); a fix needs a Directory read that still finds deleted rows, or a nullable name.
    location: >-
      src/Modules/Management/Core/UserManagement.Export.cs
    severity: medium
  - summary: >-
      No test runs an export as a machine principal, as a caller without tenant.log_detail.read, a step-2 503, or an abort after streaming began.
    evidence: |-
      Every UserExportApiTests caller is an interactive Owner; the paths exist in UserExportApi.cs and ReadExportLogAsync but are unexercised.
    location: >-
      tests/Isolation/Users/UserExportApiTests.cs
    severity: medium
  - summary: >-
      A Session's families' newest-first order and the null-Application shape are not pinned by a test.
    evidence: |-
      SeedFullUserAsync creates one family whose Application exists; no Session has two families or one with no Application.
    location: >-
      src/Modules/Sessions/Core/SessionExportReader.cs
    severity: low
---

<intent-contract>

## Intent

**Problem:** A Tenant can't answer a person's data access request (FR-49, NFR-14). No route or screen exports what Gatekeep holds about one User.

**Approach:**
- A Tenant Owner exports one User from the User page, through `POST /users/{usr_}/export`.
- `Host.Admin` writes the Log event first. Then it builds a JSON document from current state and streams it during the request, with `Cache-Control: no-store`. No copy is stored.
- A registry test holds the export to the schema. Every `tenant` table holding a User's data is either exported, or excluded with a reason.

## Boundaries & Constraints

**Always:**
- **Capability:** the existing `tenant.user_data.export` (Owners only, machine-allowed, no fresh assertion). Management re-checks it.
  - An Editor or Viewer is refused with 403.
  - A malformed, unknown, deleted (`deleted_at` set) or other-Tenant User is a uniform 404.
- **Order:**
  1. One command locks the live User and appends `identity.user.exported`, then the command ends.
     - The Admin is Actor and the User is the target. There is no detail.
     - The event is in `docs/audit-events.md` and the generated catalogue.
  2. Only then is the document read and streamed. A disclosure is never unlogged.
  3. If the User is gone at the read (a race), the answer is 404 before any body byte is written.
- **Response:**
  - Status 200, `Content-Type: application/json`, `Cache-Control: no-store`.
  - `Content-Disposition: attachment; filename="gatekeep-user-{usr_…}-{yyyyMMddTHHmmssZ}.json"`.
  - Streamed with `Utf8JsonWriter` straight to the response body. It is never buffered into a stored file, cache or table.
  - Sessions and Log events are read and written page by page, so memory stays bounded.
- **Document (format `gatekeep.user-export.v1`).** Public IDs carry their prefixes (`usr_`, `ses_`, `app_`, `rol_`, `api_`, `adm_`). Times are RFC 3339 UTC. Absent values are `null`.
  - `format`, `exportedAt`, `tenant: {id}`.
  - `user`:
    - `id`, `email`, `emailVerified` (with `emailVerifiedAt`), `status` (as the User detail shows it);
    - `createdAt`, `createdByAdminAt`, `blockedAt`;
    - `termsAccepted: {url, at} | null`.
  - `credentials`:
    - `password: {connection: "database", createdAt, updatedAt} | null`, the active credential;
    - `passwordHistoryCount`.
  - `sessions[]`, every `user_session` row (live and ended), newest first:
    - `id`, `startedAt`, `authenticatedAt`, `methods`, `connection`, `idleExpiresAt`, `absoluteExpiresAt`, `endedAt`, `endReason`;
    - `authorizations[]` of `{application: {id, name} | null, scopes, status, createdAt}`.
  - `roles[]` and `permissions[]`, shaped as Story 5.7's `GET /users/{id}/roles`.
  - `log[]`: every retained event whose Actor or target is this User, newest first. Each entry is `{id, occurredAt, type, actor: {kind, id}, target: {kind, id}, detail: {ipAddress, userAgent, email} | null}`. The `identity.user.exported` event just written is included.
- **No credential-equivalent value**: no password or hash, `id_hash`, token, `reference_id`, `payload`, `properties`, binding hash, one-time link, code or secret.
- **Registry:**
  - `ManagementContract.UserExportTables` names the exported tables:
    - `user`, `password_credential`, `password_history`, `user_session`, `authorization`, `user_role`, `audit_event` and `audit_detail`.
  - `ManagementContract.UserExportExcludedTables` maps each excluded table to its reason:
    - `token`: credential-equivalent. Its grants are covered by `authorization`.
    - `one_time_token`: a credential-equivalent link.
    - `signin_transaction`: transient, minutes, and holds request parameters only.
  - A test fails by name for any of these:
    - a `tenant` table reaching `"user"` through foreign keys (the `UserReferenceRegistryTests` query) that is in neither list;
    - an entry naming no catalogue table;
    - a table in both lists.
  - `audit_event` and `audit_detail` are listed explicitly, since they reach the User by reference, not by key.
- **Reads go through Management's edges**, not through Host.Admin straight to the adapters:
  - `IUserManagement.ExportAsync` writes the event. Directory, Identity and Sessions each get a read port for their part.
  - The Log pages go through the existing `ITenantLogSearch` (`UserId`), plus one new batch detail read: `ITenantLogEventReader.DetailsAsync(context, eventIds)`.
  - The Audit read and detail rules are unchanged: Owners hold `tenant.log_detail.read`.
- **Dashboard:**
  - The User detail Actions menu gains "Export data", only with `tenant.user_data.export`. It shows for every status, and the menu itself must show for an Owner.
  - The download needs no modal (non-destructive). The item is `aria-disabled` while pending.
  - On success: the browser saves the file (Blob and object URL, revoked after), and the toast says "Export downloaded".
  - Refusals follow Send verification (5.3): a banner with the error reference. A 404 shows "This no longer exists."
- **Viewers and Editors** see no Export item.

**Never:**
- An Operation, a job, a stored or cached copy, or a server-side temp file.
- A new capability or table.
- Logging the document or any of its values.
- A streamed body after a failed event write.
- Exporting another User's data. Log events name other Actors by public ID only, never their detail.
- Erasure (5.9).
- Configuration export (FR-41).

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| Export | An Owner; the User has a password, 2 Sessions (1 ended) with an authorization, 1 Role, and Log events with detail | 200, the headers above; the document holds all of it plus the new `identity.user.exported` event | — |
| No secrets | Same | No hash, id_hash, token, reference_id, payload or link value anywhere in the body (scan for the seeded values) | — |
| Editor | `tenant.users.manage` only | 403, no event | — |
| Viewer | `tenant.users.read` | 403 | — |
| Foreign / unknown / deleted / malformed | — | 404, no event | — |
| Minimal User | Unverified, no password, no Sessions, Roles or Log beyond the export | 200; `password: null`, empty arrays, one log entry | — |
| Many | 120 Sessions, 130 Log events | All present, newest first, across pages | — |
| Event fails | The audit append throws | 503, no body | — |
| Registry | A new table referencing `"user"` that neither list names | The registry test fails, naming it | — |

</intent-contract>

## Code Map

- **Capability:** `src/Modules/Admins/Contracts/AdminCapabilities.cs:176` (`TenantUserDataExport`) already exists. Check whether `CapabilityRuleTests` and `CapabilityMatrixTests` pin capabilities to routes, and add the route there.
- **Route patterns:**
  - `src/Gatekeep.Host.Admin/UserRolesApi.cs` (Story 5.7) shows parsing a User ID, refusals, `TenantScope` and `CommandContext` use, and a problem refusal with logging.
  - `AdminApi.cs` registers routes and their OpenAPI text. `AdminOpenApi.cs` and `AdminResponses.cs` (no-store at L433-532).
  - There is no download precedent. Declare the 200 response as `application/json` with a schema, and document `Content-Disposition`.
- **Management:** `src/Modules/Management/Contracts/IUserManagement.cs` (`GetAsync` L255, `ListRolesAsync` L386), `Core/UserManagement*.cs`, and `ManagementContract.cs` (new registry lists).
- **Identity:** `IdentityService.cs` (`LockLiveUser` ~L298, the event append pattern of block and unblock), `IdentityContract.cs` (`identity.user.*` codes), and the `user` and `password_credential`/`password_history` columns (migrations `…SendEmail`, `…SignUp`, `…SignUpTerms`, `…UserCreate`, `…UserBlock`, `…UserDelete`).
- **Sessions:** `user_session` and `authorization` (migration `…CreateOpenIddict`, `authorization.user_session_id`). Story 5.2's session read is the pattern; it reads live rows only, and the export reads all.
- **Directory:** `DirectoryService.UserRoles.cs` (`ListUserRolesAsync`, `ListUserPermissionsAsync`).
- **Audit:**
  - `src/Modules/Audit/Contracts/ITenantLogSearch.cs` (`TenantLogQuery.UserId`, `MaxLimit` 50).
  - `ITenantLogEventReader.cs` (`TenantLogDetail`, `FindAsync`). Add a batch `DetailsAsync` with the same read rules.
- **Registry test pattern:** `tests/Isolation/Users/UserReferenceRegistryTests.cs` (the recursive query and the synthetic `widget` table proof).
- **Dashboard:**
  - `apps/admin-dashboard/src/shell/UserDetailPage.tsx`: the Actions menu ~L430-445, the Send verification notice L190-200, the doc comments L110-125.
  - `packages/api-client/src/client.ts` (add an export call returning the raw body).
  - `packages/ui/src/messages.tsx`.
- **Pins to expect** (see the story-loop pitfalls):
  - `RouteRegistry.cs`, `CanaryFlows.cs` (the route needs a flow or a reviewed reason);
  - `AdminApiRuleTests` (if a POST route must answer 201/202/204, or JSON-only rules, adapt for this route);
  - the audit catalogue and `LogCatalogue.Generated.cs`;
  - the regenerated OpenAPI and `schema.generated.ts`;
  - `admin-user-detail.spec.ts` menu items per role (currently asserts `['Block user', 'Delete user']` for an Editor).

## Tasks & Acceptance

**Execution:**
- Identity, Directory, Sessions and Audit contracts and cores: the read ports for each module's export part, the batch detail read, and the `identity.user.exported` code and catalogue row.
- `src/Modules/Management/...`:
  - `ExportAsync` (capability re-check, the command writing the event);
  - the read methods Host.Admin pages through;
  - `UserExportTables` and `UserExportExcludedTables`.
- `src/Gatekeep.Host.Admin/UserExportApi.cs` (new): the route, headers and streaming writer. Register it in `AdminApi.cs` with OpenAPI text, then regenerate the contract and the api-client in Docker.
- Dashboard: the "Export data" menu item, the download, the toast and errors, plus messages and the api-client call.
- Docs:
  - `docs/audit-events.md`;
  - `docs/threat-model.md`: the export is Owner-only, no-store and logged before disclosure, and holds no secrets.
- Tests:
  - `tests/Isolation/Users/UserExportApiTests.cs` covers every matrix row. It decodes the streamed JSON and scans the raw body for seeded secret values.
  - `tests/Isolation/Users/UserExportRegistryTests.cs` covers the registry (real catalogue, plus a synthetic-table failure as in `UserReferenceRegistryTests`).
  - The browser spec in `admin-user-detail.spec.ts` covers: the Owner sees Export data and the download carries the file name and body; the toast; a refusal banner; and Editors and Viewers don't see it.
  - Update the pins listed in the Code Map.

**Acceptance Criteria:**
- Given an Owner exports a User, when the response completes, then the file holds that User's personal data and no credential-equivalent value, and `identity.user.exported` names the Owner and the User.
- Given an Editor, when they POST the export, then it is 403 and nothing is logged.
- Given any export, when it is answered, then it carries `Cache-Control: no-store` and no row, file or cache entry holds a copy afterwards.
- Given a later `tenant` table holding a User reference, when the registry test runs, then it fails until the table is exported or excluded with a reason.

## Spec Change Log

## Review Triage Log

### 2026-12-05 — Review pass
- verdicts: 28 findings — high 0, medium 9, low 12, false 7, maybe-false 0
- findings:
  - `[false]` `[reject]` Token Families with no Session are missed — `authorization.user_session_id` is `NOT NULL` with an FK to `user_session` (Migration20261102090000), so every family hangs off a Session.
  - `[medium]` `[patch]` Other Actors' audit_detail (an Admin's IP/User-Agent) went into the User's export — detail now read and attached only for events whose Actor is this User; new fact `Another_Actors_event_on_the_User_is_exported_without_its_detail`; T-68 updated.
  - `[false]` `[reject]` The User row lock does nothing — it serializes the event with a deletion inside step 1, and step 2 re-reads the live User and answers 404 if it's gone (now tested).
  - `[low]` `[reject]` No single snapshot across profile/Sessions/Log — READ COMMITTED drift during one request is rare and harmless to an access record; REPEATABLE READ adds a scope option.
  - `[medium]` `[defer]` A slow client holds the streaming transaction and pooled connection open — needs a timeout or concurrency limit; deferred.
  - `[false]` `[reject]` No fresh assertion — the intent fixes the existing capability as "no fresh assertion".
  - `[low]` `[patch]` Event text named only a Tenant Owner though machine clients may export — reworded identically in IdentityEvents, the catalogue and docs/audit-events.md.
  - `[false]` `[reject]` The event says "exported" when step 2 then fails — by design (Design Notes: log first, err toward over-logging).
  - `[medium]` `[defer]` Untested paths: machine principal, a caller without tenant.log_detail.read, abort after streaming began, step-2 503 — race and blocked cases patched below; the rest deferred.
  - `[low]` `[reject]` OpenAPI lacks enums/patterns on some export members — documentation polish with no consumer harm.
  - `[false]` `[reject]` Unmapped Actor kinds silently lose their ID — `ActorKind` has exactly System, Anonymous, Admin, User, Client; the three ID-bearing ones are mapped.
  - `[low]` `[patch]` Client download gaps — object URL revoke delayed to 1000 ms and the boolean `deepEqual` became `assert.equal`; the timestamp-less fallback name and Blob buffering rejected as rare/inherent.
  - `[low]` `[reject]` Application lookups are N+1 per page — bounded by distinct Applications per 50-row page; a batch read adds public surface.
  - `[medium]` `[defer]` A family of a deleted Application exports `application: null`, losing its ID — FindApplicationAsync hides deleted rows; a fix needs a new Directory read.
  - `[medium]` `[defer]` Slow client holds the connection (duplicate of the above) — deferred with it.
  - `[low]` `[reject]` User deleted mid-stream mixes states — same as the snapshot finding; rare and harmless.
  - `[false]` `[reject]` Password connection hard-coded to "database" — the intent fixes `connection: "database"` for v1.
  - `[low]` `[patch]` Object URL revoked on the next tick — delayed to 1000 ms (same fix as above).
  - `[low]` `[reject]` Client disconnect before the response starts logs as a server error — cosmetic log noise; event correctly kept.
  - `[low]` `[reject]` The registry only walks foreign keys, so value references escape it — the intent defines the FK query and lists the audit tables explicitly.
  - `[false]` `[reject]` Editor 403 logs nothing — the intent's "no event" means no export event; the admin.access.denied row is the standing rule.
  - `[low]` `[patch]` AdminCredentialIsolationTests summary still said gk_admin never reads end_reason — summary and RevocationGrants comment updated.
  - `[medium]` `[patch]` A blocked User's status/blockedAt untested — new fact `A_blocked_User_exports_as_blocked_with_its_block_time`.
  - `[medium]` `[patch]` Step-2 404 (User deleted after the event) untested — new fact `A_User_deleted_between_the_event_and_the_read_is_404_and_the_event_stays` (AFTER INSERT trigger).
  - `[low]` `[defer]` Family order and null-Application shape unpinned — deferred per the reviewer's disposition.
  - `[medium]` `[patch]` Intent reading D2 (other Actors' detail) diverged from the diff — same root cause and fix as the detail finding above.
  - `[medium]` `[defer]` Machine-principal export never exercised — deferred with the untested-paths entry.
  - `[low]` `[reject]` The export-only Owner menu isn't seen in the browser — the `userActions` unit test covers export without manage.

## Design Notes

- **Log first, then stream.** Writing the event inside the streaming transaction would leave a partial disclosure unlogged if the client dropped the connection. A committed event followed by a read errs toward over-logging, which suits an access record.
- **POST, not GET.** The route writes the Log, so it takes the dashboard's CSRF check and isn't fetched by link prefetchers or caches.
- **Excluded is explicit.** An exclusion list with reasons makes leaving a table out a reviewed decision, the same way the purge registry does.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker and regenerate the contract: `docker compose -f deploy/compose.dev.yaml run --rm --build -v "<repo>:/out" tests sh deploy/docker/api-contract.sh --write /out`. Expected: only the export route and its schemas are added.

## Auto Run Result

- **Summary:** `POST /api/v1/tenants/{t}/users/{usr_}/export` (Owners, `tenant.user_data.export`, machine-allowed) commits `identity.user.exported` first, then streams a `gatekeep.user-export.v1` JSON document page by page with `Utf8JsonWriter` and `Cache-Control: no-store`. Reads go through Management, with read ports in Identity and Sessions and a batch `ITenantLogEventReader.DetailsAsync`. Log detail is given only for the User's own events. A registry test holds `UserExportTables`/`UserExportExcludedTables` against the FK walk. The dashboard has an "Export data" action with a Blob download and toast.
- **Files:** `UserExportApi.cs` (route, streaming), `UserManagement.Export.cs` (capability re-checks, reads), `UserExportReader.cs` / `UserExport.cs` (Identity profile read and event), `SessionExportReader.cs` / `SessionExport.cs` (Session pages with families), `TenantLogEventReader.cs` (batch detail), `ManagementContract.cs` (registry lists, format), `Migration20261209000000UserExport.cs` (grants-only column SELECTs for gk_admin, including `end_reason`), `UserDetailPage.tsx` / `users.ts` / api-client (download), docs (audit-events, threat-model T-68, OpenAPI), tests (`UserExportApiTests`, `UserExportRegistryTests`, browser spec, pins).
- **Review:** 28 findings. 7 patched entries (3 medium: the other-Actors detail leak, blocked-User test, step-2 404 test; 4 low: event wording, revoke delay plus assert.equal, stale test summary). 4 deferred (see frontmatter). 7 false and 10 low rejected, with the reasons in the triage log.
- **Follow-up review recommended: true** (3 medium entries patched). Unverified risk: the new detail filter in `ReadExportLogAsync` and the SECURITY DEFINER trigger in the step-2 404 test haven't run until CI.
- **Verification:** Docker build of the solution (0 warnings, 0 errors) and all TypeScript workspaces; contract regenerated in Docker (adds only the export route and schemas). Tests run in CI only.
- **Residual risks:** the long-lived streaming transaction; grants widened for gk_admin (reverses Story 5.2's "never end_reason").
