# OpenID conformance

Gatekeep is checked against the OpenID Foundation conformance suite on every pull request (Story 4.14, FR-23, SM-4). The
`conformance` job in `.github/workflows/ci.yml` runs three plans against the real production stack:

- **Basic OP:** `oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`
- **Config OP:** `oidcc-config-certification-test-plan`
- **RP-Initiated Logout OP:** `oidcc-rp-initiated-logout-certification-test-plan[response_type=code][client_registration=static_client]`

The job fails, and with it `build`, when any module fails, warns or is skipped without being listed below, when a listed
one doesn't happen, or when a module doesn't finish. A module that ends as `REVIEW`, because it asked for a screenshot,
counts as a pass. Making every module pass is Story 18.2's: this job runs the plans, records the results and stops
regressions.

## How CI runs them

`deploy/ci/conformance/run.sh` runs in the `stack` container of `deploy/compose.dev.yaml`, as the stack check does. CI
calls it with `GATEKEEP_HOST_REPO` set to the checkout:

```sh
docker compose -f deploy/compose.dev.yaml run --rm --build --entrypoint sh stack deploy/ci/conformance/run.sh
```

1. **The stack.** It installs the production stack exactly as `deploy/ci/stack-check.sh` does, as the Compose project
   `gatekeep-conformance` with the secrets directory `deploy/secrets-conformance`. It sets the Tenant zone
   `gatekeep.test`, the Admin hostname `admin.gatekeep-admin.test`, HTTPS on 443, and
   `GATEKEEP_CONFORMANCE_TENANT=conformance`. The names aren't under `.localhost`, which Chromium always sends to loopback.
2. **The suite.** `deploy/ci/conformance/compose.suite.yaml` runs the suite's prebuilt server and nginx images at
   `release-v5.3.5`, with MongoDB, each pinned by digest, in dev mode at `https://suite.gatekeep.test:8443`.
3. **Names.** Every party resolves the conformance Tenant's host, the Admin hostname and the suite's name to the Docker
   host (`host-gateway`). Traffic goes through Caddy's published 443 and nginx's published 8443, so the issuer
   `https://conformance.gatekeep.test/` and the suite's redirect URIs mean the same thing to the suite, the browser and
   Gatekeep.
4. **The seed** (`seed.mjs`, in the tests image with its Chromium). It uses public surfaces only:
   - It claims the bootstrap token.
   - It registers the Deployment Owner's two passkeys with virtual authenticators over CDP, then signs in.
   - Through the Admin API it creates the Dev Tenant `conformance`, turns email verification off and allows sign-up.
   - It creates the web Applications `client` and `client2`, each with the suite's callback and logout URLs, the
     database Connection enabled and a client secret.
   - It signs one User up through Hosted Login's real pages.
   - The suite's configuration and the User's credentials go to `out/seed/`, which nothing prints and CI never uploads
     as such.
5. **The plans.** The suite's own runner, `run-test-plan.py`, fetched at the same tag and checked against its SHA-256,
   runs all three plans in a `python:3.13` container. It gets `CONFORMANCE_DEV_MODE=1`, `--export-dir`, and the two
   files below.
   Its output is streamed to the job's log. If the browser agent stops while the plans run, the runner is stopped and
   the job fails at once, rather than waiting out its timeout.
6. **The browser agent** (`agent.mjs`) is the User. It drives Chromium, never the suite's HtmlUnit `browser` scripts,
   which can't run the React bundle reliably:
   - It visits every URL a waiting module shows, each module in a page of its own. One browser context serves the whole
     run, as one person's browser would, so the User's Session carries from module to module. A context per module
     would sign in for nearly every one, past the 30 password submits one source may make in 15 minutes.
   - On Hosted Login it types the User's email, then the password. On "Log out of conformance?" it confirms.
   - For a module that waits for a screenshot, it uploads the last Gatekeep page it saw.
7. **Teardown.** The stack, the suite, their volumes and the secrets directory are always removed.

## The relaxed rule

The suite's OIDCC server tests never send PKCE: every module's base class, `AbstractOIDCCServerTest`, leaves out
`code_challenge`, and only `oidcc-ensure-request-with-valid-pkce-succeeds` sends one. There is no setting to change that
(AR-41). Gatekeep requires PKCE on every code flow (FR-13), so without help the suite would fail almost every module.

AD-25 is the answer, and it relaxes exactly one rule.

- **The setting.** `GATEKEEP_CONFORMANCE_TENANT` names one Tenant by its Tenant Subdomain.
- **When it applies.** That Tenant must be labelled Dev, and the label is read on each request in the request's own
  transaction. Then an authorization request may leave out both `code_challenge` and `code_challenge_method`, and a code
  issued without a challenge is redeemed without a verifier.
- **The token endpoint.** Its early check that a code exchange names a `code_verifier` is skipped for the same Tenant
  under the same per-request rule. That stays safe because OpenIddict's own check of the code still runs: a code issued
  with a challenge still needs its verifier, and is refused without one exactly as today.
- **The record.** Each such authorization request writes `protocol.conformance.pkce_relaxed`, naming the client, to the
  Tenant's Log.
- **Still enforced, for that Tenant too:**
  - `plain` is refused, and a challenge must be S256.
  - Discovery advertises S256 only.
  - A code issued with a challenge still needs its verifier.
- **Every other Tenant, and every request with the setting unset,** gets exactly the answer it gets without it.
- **No Prod.** With it set, `Host.Hosted` and `Host.Admin` refuse to start while any Prod Tenant exists. Creating or
  labelling a Tenant Prod is `409 conformance_tenant_set`. Never set it in production (`docs/install.md`,
  `docs/threat-model.md` T-36).

## Expected failures and skips (the FR-23 deviation record)

`deploy/ci/conformance/expected-failures.json` and `deploy/ci/conformance/expected-skips.json` are the suite's own
formats, as `run-test-plan.py` reads them. Every entry's `comment` names the Gatekeep rule and the FR it comes from. A
rule is never relaxed to make a module pass: a module that fails a rule other than PKCE's presence is listed here
instead.

An entry is added only from a CI run that shows the module failing or skipped. With `--verbose`, the runner prints a
template for each unexpected one. An expected entry that doesn't happen fails the run too, so the lists hold exactly what
the Basic OP plan shows.

| Module | Condition or skip | Rule | FR |
| --- | --- | --- | --- |
| `oidcc-server` | `EnsureIdTokenDoesNotContainNonRequestedClaims` (warning) | The ID token carries OpenIddict's `oi_tkn_id` and `oi_au_id`; stripping them is deferred | FR-23 |
| `oidcc-userinfo-post-body` | `UserInfoEndpointWithAccessTokenInBodyNotSupported` (warning) | Userinfo takes the access token in the `Authorization` header only (Story 2.11); RFC 6750 §2.2 is a MAY | FR-23 |
| `oidcc-prompt-none-logged-in` | `CheckIfAuthorizationEndpointError` (failure) | `prompt=none` is always `login_required`: no sign-in completes without the User (Story 2.11) | FR-23 |
| `oidcc-id-token-hint` | `CheckIfAuthorizationEndpointError` (failure) | The same `prompt=none` rule | FR-23 |
| `oidcc-ensure-request-with-acr-values-succeeds` | `ValidateIdTokenACRClaimAgainstAcrValuesRequest` (warning) | No `acr` claim: the ID token carries `auth_time` and `amr` only | FR-23 |
| `oidcc-codereuse-30seconds` | `EnsureHttpStatusCodeIs4xx` (warning) | A reused code is refused, but the access token already issued from it isn't revoked (RFC 6749 §4.1.2 SHOULD); deferred | FR-23 |
| `oidcc-claims-essential` | `EnsureUserInfoContainsName` (warning) | Userinfo carries `sub` only: the only scopes granted are `openid` and `offline_access` (Story 2.11) | FR-23 |
| `oidcc-scope-profile`, `oidcc-scope-email`, `oidcc-scope-address`, `oidcc-scope-phone`, `oidcc-scope-all`, `oidcc-alternate-happy-flow` | skip | `scopes_supported` is `openid` and `offline_access` only (Story 2.11) | FR-23 |
| `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | skip | Request objects aren't supported, and are answered `request_not_supported` (OIDC Core §6.1) | FR-23 |

**Request objects.** The first Basic OP run hung on
`oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported`, waiting for a callback that never came:
OpenIddict refused `request` and `request_uri` before the client was known, so Gatekeep could only show its static error
page. Gatekeep now takes both out of the request and refuses them once the client and its exact registered redirect URI
are trusted, with `request_not_supported` or `request_uri_not_supported` sent back to that URI with `state` and `iss`
(OIDC Core §3.1.2.6, §6.1, §6.2). An unknown client or an unregistered redirect URI still gets the static page.
Discovery still advertises `request_parameter_supported` and `request_uri_parameter_supported` as false, and no pushed
authorization request is enabled.

## Reading the artifacts

Each run uploads:

- **`conformance-basic`, `conformance-config` and `conformance-logout`:** each plan's JSON export and its HTML export, as
  the suite's own pages render them. Open the HTML zip's `index.html` to see each module's log.
- **`conformance-logs`:** `run-test-plan.py`'s exports, `summary.md`, and the log of every Gatekeep service, the suite,
  the runner and the agent.

**They carry the throwaway stack's secrets.** The suite records its configuration and every request it makes, so the
per-plan exports, the runner's exports and `suite.log` hold the stack's client secrets and the tokens it issued. CI logs
never print them. They belong to the ephemeral stack only: its keys, clients and User are created for the run and die
with it at teardown, so nothing in an artifact works against any other Gatekeep.

The job summary holds `summary.md`. For each plan it gives the count of modules by result, and each failing or warning
module with its condition. That condition is the `condition` an expected-failures entry names.
