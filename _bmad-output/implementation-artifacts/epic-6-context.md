# Epic 6 Context: Passkeys, MFA and recovery

<!-- Generated from planning artifacts. Regenerate with compile-epic-context if planning docs change. -->

## Goal

Let Users secure their accounts with Passkeys and second Factors, and get back in when they lose a device, without opening any path that bypasses the second factor. A verified User creates a Passkey and from then on signs in with one prompt. Tenant Owners set MFA to Never or Always. Users enrol TOTP or a security key, pass an MFA challenge, and get single-use Recovery Codes at first enrolment. Passkey-only Users can recover by delayed email (under Never) or through an Admin-issued enrolment link. Editors can reset a locked-out User's methods. A test matrix proves every sign-in and recovery path under Always ends with a verified second factor or a Recovery Code.

## Stories

- Story 6.1: Create a Passkey
- Story 6.2: Show Recovery Codes at first enrolment
- Story 6.3: Sign in with a Passkey
- Story 6.4: Set MFA policy
- Story 6.5: Enrol an authenticator app
- Story 6.6: Enrol a security key
- Story 6.7: Pass an MFA challenge
- Story 6.8: Recover with a Recovery Code
- Story 6.9: Recover a Passkey-only account by email
- Story 6.10: Reset a User's Factors and Passkeys
- Story 6.11: Recover a Passkey-only User with an enrolment link
- Story 6.12: Prove the FR-25 matrix

## Requirements & Constraints

- **Terms:**
  - A Passkey is a WebAuthn credential. With user verification, it is both the first factor and MFA.
  - A Factor is TOTP or a WebAuthn security key.
  - A Recovery Code is a recovery method, not a Factor.
  - An email code never counts as a second factor.
- **Passkeys:**
  - Offered after email verification unless the Tenant turns the prompt off.
  - User verification is required and no attestation is requested.
  - Discovery is browser-mediated, with no account lookup first.
  - Bound to the exact Tenant Subdomain, so a Tenant A Passkey fails at Tenant B.
- **MFA policy:**
  - Never or Always, per Tenant, plus the allowed Factors. Only Owners may change it.
  - Under Always, nothing completes sign-in or issues a token until a second factor from a different category is verified. That covers every Connection, reset, lockout recovery and verification flow. A user-verified Passkey satisfies Always on its own.
  - Email flows can't remove, replace or bypass a Factor.
  - Enrolling a first Factor needs a verified email plus an email code check, so a stolen password alone stops there. The check is skipped straight after signup verification.
  - After Never changes to Always, Users with no method enrol at next sign-in before any token. Disallowing a Factor makes its Users enrol a replacement.
  - Lowering the policy needs a fresh Admin WebAuthn assertion and refuses machine principals. Every change writes to the Log.
- **Factors:** a TOTP code can't be reused within its window, and a reused code gets the same "incorrect" message. Under Always, removing the last method is refused.
- **Recovery Codes:**
  - 8 codes are issued at the first enrolment of a Passkey or Factor and shown once, with a saved-confirmation checkbox.
  - Each code works once and is stored non-reversibly. Regenerating invalidates the old set.
  - At the MFA step, a code replaces only the Factor step.
  - From Login, a code works only for a Passkey-only account. It replaces sign-in, and mandatory Passkey enrolment follows. For any other account, the response is identical to an unknown account and no code is consumed.
- **Passkey-only recovery:**
  - Under Never, the Tenant may allow email recovery. It runs a 24-hour delay with a cancel-link notification, then a single-use enrol link. Under Always it is not offered.
  - Under either policy, an Editor can issue a single-use enrolment link after checking identity outside the product. It lasts 24 hours, and no Session or token exists before enrolment completes.
- **Revocation (FR-48):** these all call `RevokeAccess` and send a notification: adding or removing a Factor or Passkey, using or regenerating Recovery Codes, and an Admin Factor reset.
  - For self-service enrolment, the acting Session continues.
  - Recovery Code use, email recovery and enrolment-link enrolment end every other Session.
- **Notifications** for Factor or Passkey changes and Recovery Code use can't be disabled.
- **Rate limits:** attempts are limited per method (password, TOTP, Recovery Code, email code, Passkey) and per source, per Tenant. Limits survive a new challenge and back off instead of locking out. A failed-attempt limit never blocks a valid Passkey.
- **Security limits:**
  - Email code: 6 digits, 10 minutes, 5 attempts.
  - Credential enrolment link: 24 hours.
  - Failed attempts before backoff: 5 in 15 minutes by default, 20 at most.
  - Recent authentication: 5 minutes.
- **No enumeration:** response content, status, next step and timing don't differ for known and unknown identifiers.
- **No secrets in responses:** User · MFA lists Factors and Passkeys with no seed or credential secret. The enrolment link never appears in a log, Audit event or job payload, and the canary scan checks this.
- **Release gates:** the cross-Tenant suite must cover the Passkey, Recovery Code and enrolment-link artifacts, which then leave the pending list. The FR-25 matrix fails the build when a new Connection or recovery path isn't covered.

## Technical Decisions

- **Credential tables** are typed, with no generic credential table. Identity owns:
  - `webauthn_credential`, with a `kind` of Passkey or security key
  - `totp_factor` and `recovery_code`
  - `email_recovery`
  - `one_time_token`, which holds credential enrolment links

  Authentication owns `email_code`, `signin_transaction` and the attempt counters. Each table needs its registry entry, RLS and grants in the same migration.
- **WebAuthn:** use the Kernel `IWebAuthnVerifier` port, whose stateless Fido2 adapter takes the RP ID and origin per call. The RP ID and origin come from the stored Tenant record, never the request. Sign-count updates are operational writes and exempt from audit.
- **Storage schemes:**
  - Recovery Codes and email codes are HMAC under the Tenant's Transit `hmac` key. One keyed lookup replaces trying each code and uses no Argon2 budget.
  - TOTP seeds and pending Recovery Codes are Transit ciphertext under the Tenant's `totp` key, with the Tenant ID as associated data. A value is decrypted only at the moment of use. TOTP last-used steps are an audit-exempt operational write.
  - Enrolment links and other high-entropy values are stored as SHA-256.
  - Credential-equivalent values use `Secret<T>`.
- **`RevealOnce<T>`** is the only way to return a secret. It covers Recovery Code display, TOTP setup and the credential enrolment link. These values are fetched from `/login/api/*` and never embedded in the first-response JSON.
- **Sign-in state:** `signin_transaction` is the only source of truth for completed steps and what may come next. A post-MFA URL requested directly is refused.
  - The Session identifier rotates at each privilege step, and the old one is refused.
  - `user_session` records `amr` and `auth_time`, which reach Protocol through `AuthenticationResult`.
- **Opaque artifacts** use the form `{tenantPublicId}.{random}` and are rejected before lookup on a Tenant mismatch.
- **Recovery Code use and Factor or Passkey removal** are replayable revocation event types.
- **Mutations:** one `CommandContext` per command writes state and its Audit event together, and authorization runs in the handler. Admin routes run in `Host.Admin`. `Host.Hosted` may encrypt and decrypt `totp` and compute `hmac`. `Host.Admin` decrypts nothing.
- **QR codes** come from one reviewed encoder that renders SVG.

## UX & Interaction Patterns

- **Sign-in flow:** first factor, then Passkey used or policy Never leads to a Session.
  - If a Factor is enrolled, the MFA challenge follows.
  - If none is enrolled, the order is enrolment email check, Factor choice, then Recovery Code display.
  - Passkey sign-in has no further step.
- **Passkey prompt** is the browser's own sheet. Cancelling returns to the card with no error, and "Not now" shows unless Always requires enrolment. A failure shows "That passkey didn't work. Try again or use another method."
- **Code inputs:**
  - `code-input` handles email and TOTP codes, with `inputmode="numeric"` and `autocomplete="one-time-code"`. Paste works, spaces are stripped and it never auto-submits.
  - `code-input-recovery` uses `XXXX-XXXX`, normalizes hyphens and spaces, and sets `autocomplete="off"`.
- **Factor choice and MFA method picker:** `method-row` makes the whole row the button. It shows only allowed (choice) or enrolled (picker) methods, with Passkey and Security key as separate rows.
- **TOTP setup:**
  - Numbered steps and a QR of dark modules on `#fff` in every theme, with `role="img"` and the label "QR code for your authenticator app. Can't scan it? Use the setup key below."
  - A labelled Setup key whose Copy returns it unspaced.
  - A wrong code shows "That code is incorrect." and keeps the seed until the screen closes.
- **Recovery Code display:**
  - A real two-column list with Copy and Download as `{tenant}-recovery-codes.txt`, plus an unchecked confirmation.
  - Continue while unticked shows "Confirm you've saved your codes." Back never shows the codes again.
  - Copy text reads: "If you lose your device, each code works once. We won't show them again."
- **Recovery Code entry:** "Use a recovery code" always shows on Login and in the picker.
  - From Login it asks for email and code, with "No codes? Recover by email". From the picker it asks for the code only.
  - The error is always "That code isn't valid."
- **Spec-only screens:**
  - Email recovery waiting: "Your recovery starts in 24 hours."
  - Credential enrolment: "Set up a new passkey". An expired or used link shows Link expired with no "Send a new link".
- **Admin screens:**
  - Multi-factor auth shows Never and Always only, with TOTP and security key and no Adaptive panel. Under Never it also holds the email recovery setting. Saving shows a `toast`, writes a Log entry and raises a Security Alert.
  - Passkeys has the prompt toggle only, with no stats or attestation and user-verification selects.
  - User · MFA shows "No Factors or Passkeys" when empty. Reset goes through a `modal` and then a `toast`. For a Passkey-only User, a one-time reveal shows the link.

## Cross-Story Dependencies

- **Within the epic:**
  - 6.1 creates `webauthn_credential`, which 6.3, 6.6 and 6.11 use.
  - 6.2's Recovery Code display follows every first enrolment (6.1, 6.5, 6.6, 6.9, 6.11), and 6.8 consumes the codes.
  - 6.4's policy drives 6.5, 6.7, 6.9 and 6.12.
  - 6.5 builds the `email_code` primitive.
  - 6.10 and 6.11 share User · MFA.
  - 6.12 runs last over every path built so far.
- **From earlier epics:**
  - Epic 1: the Fido2 adapter and `IWebAuthnVerifier`, the fresh Admin assertion, the capability table, the cross-Tenant suite and its pending list (1.31), and the canary scan.
  - Epic 2: `user_session` and `RevokeAccess` with the FR-48 trigger walk.
  - Epic 4: `signin_transaction`, Hosted Login steps, email verification, Forgot password with its neutral confirmation, notifications through jobs, and Link expired.
  - Epic 5: User detail, where User · MFA lives.
- **For later epics:**
  - Story 14.6 reuses the `email_code` primitive.
  - Story 16.5 adds self-service add and remove for Passkeys and Factors.
  - Stories 14.6 and 16.8 close the FR-25 matrix's pending entries for email code and email change.
