---
title: 'Story 6.2: Show Recovery Codes at first enrolment'
type: 'feature'
created: '2026-12-06'
baseline_revision: '4e86f23e2a4323756b6dade0d0be6179a4bfb1dd'
status: 'done'
review_loop_iteration: 0
followup_review_recommended: true
context:
  - '{project-root}/_bmad-output/implementation-artifacts/epic-6-context.md'
  - '{project-root}/_bmad-output/implementation-artifacts/spec-6-1-create-a-passkey.md'
warnings: ['oversized']
deferred:
  - summary: >-
      A User whose sign-in transaction expires or is abandoned on "Save your recovery codes" keeps the Passkey with no confirmed codes and is never offered them again; the 8 unconfirmed recovery_code rows stay until the User is deleted.
    evidence: |-
      The codes are offered only inside PasskeyOfferService.FinishAsync; the pending ciphertext dies with the transaction, and no later sign-in re-offers (Passkey sign-in is 6.3, regeneration 16.6). Fix: at the next sign-in of a User with a Passkey and no confirmed codes, issue and offer a fresh set (6.3/6.7), and purge unconfirmed rows older than the transaction lifetime.
    location: >-
      src/Modules/Authentication/Core/PasskeyOfferService.cs FinishAsync
    severity: medium
---

<intent-contract>

## Intent

**Problem:** A User who creates their first Passkey gets no way back in if they lose the device (FR-27). No Recovery Codes are issued, stored, or shown.

**Approach:**
- When a User's first Passkey is created on the 6.1 offer, the same command issues 8 Recovery Codes.
- Each is stored as an HMAC under the Tenant's Transit `hmac` key, unconfirmed. The plaintext set is kept only as Transit ciphertext under the Tenant's `totp` key until the User confirms (AD-24).
- Hosted Login then shows a "Save your recovery codes" step. The codes are fetched from `/login/api/recovery-codes` as `RevealOnce`, never embedded in first-response JSON.
- Continue with "I've saved these codes" ticked confirms the codes, destroys the ciphertext, and redirects. After that, the codes never appear again.

## Boundaries & Constraints

**Always:**
- **Code format:** 8 Crockford base32 characters (`0123456789ABCDEFGHJKMNPQRSTVWXYZ`), shown as `XXXX-XXXX`.
  - They're drawn with a CSPRNG and unique within the set.
  - A shared contract type (`UserRecoveryCode` in Identity's contracts, like `AdminRecoveryCode`) owns generation, display and `Normalize`. `Normalize` uppercases, strips hyphens and spaces, and reads O as 0 and I/L as 1. 6.8 consumes it.
- **Storage** (`recovery_code`, Tenant table, owner Identity, RLS):
  - Columns: `tenant_id`, `id`, `user_id` (FK to `"user"`), `code_hmac bytea`, `hmac_key_version int`, `created_at`, `confirmed_at NULL`, `used_at NULL`.
  - Constraints: `UNIQUE (tenant_id, code_hmac)` and an index on `(tenant_id, user_id)`.
  - The HMAC input is a domain label (`"gatekeep-recovery-code\0"`) plus the normalized code, through `IKeyCustody.HmacAsync(KeyName.ForTenant(TenantKeyClass.Hmac, tenantId))`.
  - Grants: `gk_hosted` SELECT, INSERT, DELETE and UPDATE (`confirmed_at`, `used_at`); `gk_worker` SELECT (`tenant_id`, `user_id`) and DELETE; no `gk_admin` grant.
  - `TableRegistry` changes in the same migration.
- **Pending set:**
  - `signin_transaction.recovery_codes_ciphertext text NULL` (length-checked) holds the 8 codes as one `IKeyCustody.EncryptAsync(KeyName.ForTenant(TenantKeyClass.Totp, tenantId), tenantId, …)` ciphertext.
  - Plaintext byte buffers are zeroed after use.
  - The ciphertext dies with the transaction through the existing purges.
- **Issue** happens inside `PasskeyOfferService.FinishAsync`, after a successful `AddAsync` and in the same Tenant-scope command, only when the User has no confirmed `recovery_code` row:
  1. delete the User's unconfirmed rows;
  2. HMAC and insert the 8 rows (custody first: if any custody call fails, nothing is written and the create answers 503 as today's custody failures do);
  3. store the ciphertext;
  4. append the step marker `recovery_codes_offered` alongside the passkey's resolved step.

  "Not now" never issues codes. Existing behaviour of Finish (event, notification, `RevokeAccess`) is unchanged.
- **Current:** while `recovery_codes_offered` is passed and `recovery_codes` is not, `SignInStepResponses.Current` answers the `recovery_codes` step, with no codes in it, instead of the Redirect. The authorize resume guard treats it as pending, as it does the passkey offer.
- **Reveal:** `POST /login/api/recovery-codes` uses the standard Origin, CSRF, step version and step checks.
  - It decrypts the ciphertext at that moment and answers `{ codes: RevealOnce<string[]> }` in `XXXX-XXXX` display form, with `Cache-Control: no-store` as every Login JSON already has.
  - A reload before Continue reveals the same set again. The codes are pending until confirmed.
  - A missing ciphertext answers Current.
- **Confirm:** `POST /login/api/recovery-codes/confirm` with `{ saved: true }`, in one command:
  - set `confirmed_at` on the User's unconfirmed rows;
  - clear the ciphertext;
  - append `recovery_codes`;
  - write `identity.recovery_codes.issued` (Actor and target the User, no detail, `TenantLogClass.RecoveryCode`; the catalogue's "Recovery Code events" class stops pending on 6.8 and gets its proof in `EventClassTests`);
  - answer the Redirect.

  `saved` false or missing answers the step with error code `recovery_codes_unsaved`, and nothing is written.
- **Codes are never** logged, put in an audit event, error, export or job payload (NFR-3). The table is in `UserExportExcludedTables` with the reason "credential-equivalent HMACs".
- **Purges:** the Tenant purge and the User purge (`UserPurgeTables`, and so the erase list) delete `recovery_code`.
- **Screen** (design L205, corrected copy):
  - Title "Save your recovery codes". Body "If you lose your device, each code works once. We won't show them again."
  - The 8 codes as a real list in two columns (`recovery-code-block` tokens).
  - "Copy" (`CopyButton`, one code per line) and "Download .txt", which saves `{tenant}-recovery-codes.txt`.
  - Checkbox "I've saved these codes somewhere safe", unticked. Primary "Continue".
  - Continue while unticked shows "Confirm you've saved your codes." and sends nothing.
  - Any status icon is decorative. Codes live only in React state and are cleared on `pagehide`.
  - All copy lives in `messages.tsx`, and the bundle stays within budget.
- **Pins:**
  - `screens-props-only.test.mjs` path list;
  - `hosted-step-server.mjs` stubs;
  - `tests/browser/fixture/src/main.tsx` `HOSTED` (only if a new shared ui export);
  - `RouteRegistry` (the two HostResolved routes);
  - `RevealOnceRuleTests` `Responses`/`Builders` (use `RevealOnce<string[]>`; the rule's regex can't match nested generics);
  - `TenantSeeds`, `TenantPurgeRegistryTests` expected leftovers (in seed order), `TenantTablesTests`, `MigrateCommandTests` (57 to 58);
  - `UserDeleteApiTests.SeedEverythingAsync`, the audit catalogue, and the threat model (the L5 list and the Recovery Code row).

**Never:**
- Using codes at sign-in or the MFA step (6.8), regeneration (16.6), or a notification for first issue (FR-36 doesn't list it).
- Storing codes reversibly in `recovery_code`, or plaintext anywhere.
- Embedding codes in the step JSON or the first page response.
- Issuing codes on "Not now", or when the User already holds confirmed codes.
- A `gk_admin` grant.
- Showing codes after confirm.

## I/O & Edge-Case Matrix

| Scenario | Input / State | Expected Output / Behavior | Error Handling |
|----------|--------------|---------------------------|----------------|
| First passkey | Create on the offer, the User has no codes | 8 unconfirmed `recovery_code` rows (HMACs, key version), ciphertext stored, step `recovery_codes` answered with no codes | — |
| Reveal | POST reveal on the step | 8 distinct `XXXX-XXXX` codes; each HMAC matches a stored row | — |
| Reload before Continue | GET /login, then reveal again | Same step; the same 8 codes | — |
| Continue unticked | Client | "Confirm you've saved your codes."; no request | — |
| Confirm not saved | POST confirm `{saved:false}` | Step with `recovery_codes_unsaved`; nothing changes | — |
| Confirm | POST confirm `{saved:true}` | Rows confirmed, ciphertext null, `identity.recovery_codes.issued`, Redirect | — |
| Back after Continue | GET /login or reveal | Redirect / Current; the codes are never returned again | — |
| Not now | Skip on the offer | No rows, no ciphertext, Redirect as in 6.1 | — |
| Already has codes | The User holds confirmed codes, creates a passkey | No new codes, Redirect | — |
| Custody down | HMAC or encrypt fails at create | 503; no passkey, no rows (the whole command rolls back) | — |
| Wrong step | Reveal or confirm without a pending set | `AnswerCurrentAsync`; nothing written | — |
| Cross-Tenant | A Tenant A transaction at Tenant B | Refused like every HostResolved route | — |
| No leak | The step JSON, the first page HTML, logs, audit rows, the export | No code and no ciphertext appears | — |

</intent-contract>

## Code Map

- `src/Modules/Admins/Core/AdminRecoveryCodes.cs` and `src/Modules/Admins/Contracts/IAdminRecoveryCodes.cs:12-70` -- the template:
  - `AdminRecoveryCode` alphabet and normalize;
  - HMAC with a domain label and `ZeroMemory`;
  - custody first, then DeleteUnconfirmed, Insert, Confirm, Use.
- `src/Gatekeep.Host.Admin/RecoveryCodeApi.cs:13-19,46-86` -- the `RevealOnce` response, `KeyCustodyException` to 503, and `23505` to 503.
- `src/Gatekeep.Kernel/Secrets/IKeyCustody.cs`, `KeyName.cs:17-38` -- `HmacAsync`, `EncryptAsync`/`DecryptAsync` (Tenant ID as associated data), and `KeyName.ForTenant(TenantKeyClass.Hmac|Totp, id)`. Bound each call with `SecurityLimits.KeyCustodyCallTimeout` (see `EmailProviderStore.cs:240-242`).
- `src/Gatekeep.Host.Hosted/Program.cs:52`, `GatekeepHosting.cs:64-67`, `ProtocolServer.cs:100-104`, `TokenEndpoint.cs:30-55` -- how Hosted gets `IKeyCustody` and wires services. `deploy/openbao/policies/host-hosted.hcl` already allows `hmac-*` and `totp-*`.
- `src/Gatekeep.Kernel/Secrets/RevealOnce.cs`, `tests/Architecture/RevealOnceRuleTests.cs:24-38` -- the allowed shape, and the `Responses`/`Builders` lists.
- `src/Modules/Authentication/Contracts/IAuthentication.cs:24-95` -- `SignInSteps` (`PasskeyOffered`, `Passkey`), `SignInTransaction.PasskeyOfferPending`. Add the recovery-codes markers and the pending state.
- `src/Modules/Authentication/Core/PasskeyOfferService.cs:51-59,95-169` -- `FinishAsync`, `ResolveAsync`, the `Resolve` SQL. The issue goes here.
- `src/Modules/Protocol/Core/HostedPasskeyOffer.cs:74-125` -- `PasskeyCreateAsync` answers the Redirect on `Created`. Answer the new step when codes were issued. Endpoints are mapped at `HostedSignIn.cs:445-447`, with paths in `ProtocolContract.cs:130-142`.
- `src/Modules/Protocol/Core/HostedSignIn.cs:180-204` (`Current`), `:331-342` (resume guard), `:825-871` (`PageAsync`). Also `StepResponse.cs:177-243` (`StepNames` and factories).
- `src/Adapters/Postgres/Migrations/Migration20261211000000CreatePasskeys.cs` -- the Tenant-table RLS, guard and grant template. The new migration is `Migration20261212000000CreateRecoveryCodes.cs`.
- `src/Adapters/Postgres/Schema/TableRegistry.cs:398-411,474-485` -- the `webauthn_credential` entry to mirror. `signin_transaction` has table-level `gk_hosted` grants.
- `src/Modules/Identity/Core/IdentityPurge.cs:12-21`, `src/Modules/Operations/Core/UserPurge.cs:66-74`, `ManagementContract.cs:285-308` -- the purge and export lists.
- `src/Modules/Identity/Contracts/IdentityEvents.cs:124-128`, `tests/Architecture/Generator/AuditCatalogue.cs:60`, `tests/Isolation/Audit/EventClassTests.cs` -- the event and its class proof. Regenerate with `dotnet run --project tests/Architecture/Generator`.
- `packages/hosted-screens/src/PasskeyOfferScreen.tsx`, `index.ts`; `@gatekeep/ui/hosted` `CopyButton`, `Checkbox` (`components/Choice.tsx:14`), `Banner`.
- `apps/admin-dashboard/src/CredentialSetupPage.tsx:51-62,214-216,336-356` -- the saved checkbox and unticked banner. `apps/admin-dashboard/src/shell/UserDetailPage.tsx:224-235` -- the Blob download.
- `apps/hosted-login/src/step.ts:202,492`, `api.ts:61-92,207-219`, `App.tsx:31,82-110,287-336,384`, `StepScreen.tsx:76,143`; `packages/ui/src/messages.tsx:227-233,~1441`; `DESIGN.md:391-396` (`recovery-code-block`).
- Tests and pins:
  - `tests/Isolation/Identity/PasskeyCreateTests.cs` and `SignUpFlow` (OpenBao collection, `ControlledCustody` failure injection at `tests/Isolation/Protocol/ProtocolHost.cs:94,394-516`);
  - `packages/ui/scripts/screens-props-only.test.mjs:85-95`, `tests/browser/hosted-step-server.mjs` (~L417, 466, 512, 559), `tests/browser/hosted-passkey.spec.ts`;
  - `tests/Isolation/CrossTenant/RouteRegistry.cs:218-220`;
  - `tests/Isolation/Tenancy/TenantSeeds.cs:62-64`, `TenantPurgeRegistryTests.cs:105-108`, `TenantTablesTests.cs:668-676`, `MigrateCommandTests.cs:20,28,43,78`, `tests/Isolation/Users/UserDeleteApiTests.cs` (~L640-683);
  - `docs/threat-model.md:5,130`.

## Tasks & Acceptance

**Execution:**
- `src/Adapters/Postgres/Migrations/Migration20261212000000CreateRecoveryCodes.cs`, `TableRegistry.cs` -- the `recovery_code` table and the `signin_transaction.recovery_codes_ciphertext` column.
- `src/Modules/Identity/**` -- `UserRecoveryCode` (generate, normalize, display), and a recovery-code store: issue unconfirmed with HMACs, confirm, whether the User has confirmed codes, and purge. Includes the event.
- `src/Modules/Authentication/**` -- the issue in `FinishAsync`, the pending markers, a reveal (decrypt) and a confirm service, and custody wiring.
- `src/Modules/Protocol/**` -- the `recovery_codes` step in Current and the resume guard, the create answer, the two endpoints, and a `RevealOnce` response type.
- `src/Gatekeep.Host.Hosted/*` -- pass `IKeyCustody`.
- `packages/hosted-screens/src/RecoveryCodesScreen.tsx`, `apps/hosted-login/**`, `packages/ui/src/messages.tsx` -- the screen, reveal on show, Copy, Download, the checkbox validation, confirm, and clearing on `pagehide`.
- The purge and export lists, the audit catalogue, the threat model, and the pins listed in the Code Map.
- Tests:
  - `tests/Isolation/Identity/RecoveryCodeIssueTests.cs`: every server matrix row, including custody failure through `ControlledCustody`, the HMAC check, and the no-leak checks over the step JSON, the page HTML and the audit rows.
  - `tests/browser/hosted-recovery-codes.spec.ts`: the list, Copy, Download filename, unticked message, confirm, Back, light and dark, axe.

**Acceptance Criteria:**
- Given stored codes, when a revealed code is normalized and HMACed with the Tenant's `hmac` key, then it equals exactly one row's `code_hmac`, and no row holds plaintext.
- Given the first response of `/login` on the `recovery_codes` step, when its HTML and JSON are searched, then no code and no ciphertext appears.
- Given a deleted User with codes, when the purge runs, then their `recovery_code` rows are gone.

## Spec Change Log

## Review Triage Log

### 2026-12-06 — Review pass
- verdicts: 39 findings — high 2, medium 11, low 22, false 4, maybe-false 0
- findings:
  - `[high]` `[patch]` Blind: `string.Join('` followed by a raw line break in RecoveryCodeIssueTests won't compile (CS1010) — patched: `'\n'`.
  - `[low]` `[reject]` Blind: two tabs issuing for one new User at once can confirm the other tab's set — needs two concurrent first-Passkey creations for a just-verified User; the fix gives each set an identity, which is new schema for a rare race.
  - `[medium]` `[defer]` Blind: an expired or abandoned codes step leaves a Passkey with no codes, never offered again — deferred: the re-offer belongs at the next sign-in (6.3/6.7).
  - `[medium]` `[defer]` Blind: unconfirmed rows from abandoned flows are never cleaned up — same root cause and deferral as the previous row.
  - `[low]` `[patch]` Blind: the threat model's HMAC label shows a space, not `\0` — patched: it held a literal NUL byte, now written as the escaped `\0`.
  - `[false]` `[reject]` Blind: an `hmac` key rotation breaks the one-lookup claim and the unique guard — `rotate-transit-keys` never rotates HMAC keys (RotateTransitKeysCommand skips them), so the version stays fixed.
  - `[medium]` `[patch]` Blind: the screen lets a User confirm codes they never saw, while loading or after a bfcache restore — patched: the checkbox, Continue, Copy and Download are disabled or hidden until codes show, and the reveal is refetched whenever the step shows with no codes.
  - `[low]` `[reject]` Blind: confirm silently does nothing when the Session has ended — the sign-in can't complete with an ended Session anyway, and the codes then never count; the case needs a Session ended mid-flow.
  - `[low]` `[reject]` Blind: running out of HMAC redraws gives a 500 — 16 consecutive 40-bit collisions in one Tenant is negligible.
  - `[low]` `[patch]` Blind: the "every plaintext buffer zeroed" claims are overstated — patched: the docs now say only the byte buffers are zeroed.
  - `[medium]` `[patch]` Blind: untested resume guard, ended Session, expiry, concurrency and redraw — patched: the resume-guard test (see Verification Gap finding 1); the rest are covered by rejected or deferred rows here.
  - `[low]` `[reject]` Blind: the audit starts only at confirmation, and reveals aren't audited or counted — the event marks the codes becoming usable; a reveal needs a live transaction with its CSRF token.
  - `[low]` `[reject]` Blind: the ProtocolContract docs over-describe custody at confirm — wording only; no caller is affected.
  - `[low]` `[reject]` Blind: the downloaded file holds only 8 bare lines — the spec and design define its content; a header is a product choice.
  - `[low]` `[reject]` Intent: no test runs the real bundle against the real server — the project's browser-suite convention; the server is covered over HTTP.
  - `[low]` `[reject]` Intent: Back after Continue is tested server-side, with only a synthetic `pagehide` in the browser — the stub can't hold state; the server is what withholds the codes.
  - `[low]` `[reject]` Intent: "two columns" is checked only by item count — the layout comes from the reviewed `recovery-code-block` tokens.
  - `[false]` `[reject]` Intent: custody runs after some writes, an ordering rule versus an outcome rule — the matrix defines the outcome ("the whole command rolls back"), and the test proves nothing is kept.
  - `[low]` `[reject]` Intent: confirm adds an unstated live-Session condition — same as Blind's confirm row.
  - `[low]` `[patch]` Intent: `UserRecoveryCode` Normalize, Display and GenerateSet are untested, though 6.8 depends on them — patched: unit tests added.
  - `[low]` `[reject]` Intent: the export exclusion has no output test — an excluded table is never read by the export, and the registry test pins the exclusion.
  - `[false]` `[reject]` Intent: no evidence of the bundle budget — CI's checks job runs `check-bundle-budget.mjs` (104.9 kB measured).
  - `[low]` `[reject]` Intent: `{tenant}` in the filename is the display name, not the subdomain — either reading meets UX-DR29; unsafe characters are replaced.
  - `[low]` `[patch]` Intent: a literal NUL in the threat model makes git treat it as binary — patched with Blind finding 5.
  - `[medium]` `[patch]` Verification Gap: no test that a resume URL can't skip unconfirmed codes — patched: `A_resume_URL_cant_skip_the_recovery_codes`.
  - `[medium]` `[patch]` Verification Gap: the client's handling of a reveal answering an error step or a malformed array is never run — patched: failing and malformed fixtures with a browser test.
  - `[low]` `[reject]` Verification Gap: the ended-Session confirm branch is untested — worth adding with 6.8, when confirmed codes first become usable (the reviewer's own disposition).
  - `[medium]` `[patch]` Verification Gap (other): checkbox and Continue live while codes are null — patched with Blind finding 7.
  - `[medium]` `[patch]` Verification Gap (other): a bfcache restore never asks for the codes again — patched with Blind finding 7.
  - `[high]` `[patch]` Edge: the raw-newline char literal won't compile — same as Blind finding 1; patched.
  - `[low]` `[reject]` Edge: concurrent first-Passkey transactions mix sets — same as Blind finding 2.
  - `[medium]` `[defer]` Edge: an abandoned step leaves no usable codes and orphan rows — same as Blind finding 3; deferred.
  - `[medium]` `[patch]` Edge: a bfcache restore shows no codes but Continue confirms — patched with Blind finding 7.
  - `[medium]` `[patch]` Edge: confirm is possible while codes are null — patched with Blind finding 7.
  - `[low]` `[patch]` Edge: a reveal answer dropped by a concurrent `show()` is never refetched — patched: the reveal is refetched whenever the step shows with no codes.
  - `[false]` `[reject]` Edge: pending with a null ciphertext loops the step — unreachable: only confirm clears the ciphertext, and it records `recovery_codes` in the same command.
  - `[low]` `[reject]` Edge: redraw exhaustion gives a 500 — same as Blind finding 9.
  - `[low]` `[patch]` Edge: the threat model's label would mislead 6.8 — patched with Blind finding 5.
  - `[low]` `[reject]` Edge: codes from an ended Session never count, while the User believes otherwise — same as Blind's confirm row.
## Design Notes

- **Pending ciphertext, not generate-on-reveal.** AD-24 says "A pending value is Transit ciphertext until confirmed". HMAC rows written at create make the codes durable in the same command as the passkey, and a reload before Continue shows the same set rather than a different one the User may have half-saved.
- **Rows count only once confirmed** (`confirmed_at`), so codes the User never saw can't be used (6.8 will match `confirmed_at IS NOT NULL AND used_at IS NULL`).
- **No FR-48 trigger:** first issue rides on "Passkey added", which already revokes and notifies. Regenerated and used codes stay pending on 16-6 and 6.8.

## Verification

**Commands:**
- None locally: CI is the only test run. Build in Docker (`dotnet build` and `pnpm -r build`). Regenerate the audit catalogue with the Architecture Generator. The OpenAPI document is unchanged (Hosted isn't in it).

## Auto Run Result

**Summary:** A User's first Passkey on the 6.1 offer now issues 8 Recovery Codes in the same command.
- **Storage:** each code is an unconfirmed HMAC (Tenant `hmac` key, label `gatekeep-recovery-code\0`) in the new `recovery_code` table. The plaintext set is kept only as `totp` ciphertext on `signin_transaction`.
- **Reveal:** Hosted Login answers the new `recovery_codes` step with no codes in it. The client fetches them from `POST /login/api/recovery-codes` as `RevealOnce<string[]>` (no-store), shows a two-column list with Copy and Download (`{tenant}-recovery-codes.txt`), and requires the "saved" checkbox.
- **Confirm:** `POST /login/api/recovery-codes/confirm` confirms the rows, clears the ciphertext, writes `identity.recovery_codes.issued` and redirects. After that the codes never return.
- **Nothing issued:** "Not now", a User who already has confirmed codes, and a custody failure (503, nothing kept) issue no codes.

**Files changed:**
- **Database:** migration `Migration20261212000000CreateRecoveryCodes.cs`, plus the `TableRegistry` entries.
- **Identity:** `UserRecoveryCode`, the `IRecoveryCodes`/`RecoveryCodes` store, both purges, the export exclusion and the event.
- **Authentication:** `RecoveryCodeSets`, `RecoveryCodeOfferService`, and the issue step in `PasskeyOfferService`.
- **Protocol:** `HostedRecoveryCodes.cs`, Current and the resume guard, and the custody 503.
- **Hosted host:** custody wiring.
- **UI:** `RecoveryCodesScreen.tsx`, `RecoveryCodeList` in `@gatekeep/ui`, the Hosted Login reveal, refetch, download and pagehide handling, and the messages.
- **Docs:** threat model and audit catalogue.
- **Tests:**
  - new: `RecoveryCodeIssueTests`, `UserRecoveryCodeTests` and `hosted-recovery-codes.spec.ts`;
  - updated: `PasskeyCreateTests`, `EventClassTests`, and the route, seed, purge, table, migration-count and RevealOnce pins.

**Review:** 39 findings: 2 high, 11 medium, 22 low, 4 false.
- **Patched:**
  - the uncompilable test literal;
  - the threat model's NUL byte and the zeroing wording;
  - Continue disabled until codes show;
  - the reveal refetched on bfcache restore or after a dropped answer;
  - a resume-guard test;
  - failing and malformed reveal browser tests;
  - `UserRecoveryCode` unit tests.
- **Deferred (1):** an abandoned codes step leaves a Passkey with no codes, never offered again, plus orphan unconfirmed rows. To be handled with 6.3/6.7.
- **Rejected:** 21, with reasons in the triage log.

**Follow-up review recommended:** true. A high finding was patched (a compile error), and the client's reveal and refetch logic changed after review without a run.

**Verification:** No tests were run locally (CI is the only test run).
- **Build:** the Docker build of the whole solution, including `tests/Isolation`, passes with `-warnaserror`, 0 warnings and 0 errors.
- **Frontend:** `pnpm -r build` passes. The Hosted bundle is 105.1 kB gzip of the 150 kB limit.
- **Catalogue:** regenerated.

**Residual risks:**
- The deferred abandoned-step gap.
- Codes from an ended Session stay unconfirmed but the sign-in moves on.
- Two concurrent first-Passkey transactions for one User can confirm the other's set.