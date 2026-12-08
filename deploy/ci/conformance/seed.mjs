// The conformance seed (Story 4.14), run by deploy/ci/conformance/run.sh in a gatekeep/tests:local container whose
// --add-host entries send the Admin hostname, the conformance Tenant's host and the suite's name to the Docker host. It
// seeds the freshly installed stack through public surfaces only, as an Operator and a User would:
//
//   1. claims the bootstrap token from the secrets directory (mounted at /bootstrap);
//   2. registers the Deployment Owner's two passkeys with Chromium virtual authenticators over CDP, then signs in;
//   3. creates the Dev Tenant `conformance` through the Admin API, and waits until it is active;
//   4. turns email verification off (Dev only) and allows sign-up on its database Connection;
//   5. creates the web Applications `client` and `client2`, with the suite's callback and logout URLs, the database
//      Connection enabled and a client secret each;
//   6. signs one User up through Hosted Login's real pages;
//   7. writes the suite's configuration and the User's credentials under /out/seed: `client` and `client2`, and `client`'s
//      credentials again as `client_secret_post`, which the suite's client_secret_post module reads (Gatekeep accepts
//      client_secret_basic and client_secret_post from every client).
//
// Secrets are written only under /out/seed, which run.sh never prints and CI never uploads, and nothing secret is logged:
// a failure names the request and its status or problem code only.
//
// With GATEKEEP_SEED_SKIP_SIGNUP=1, as deploy/ci/restore/run.sh runs it with no conformance suite to return to (Story
// 12.2), step 6 is left out and no user.json is written: the rest is the same.

import { X509Certificate, createHash, randomBytes } from 'node:crypto';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import { createRequire } from 'node:module';

// Playwright as the browser tests pin it, from the tests image's workspace.
const require = createRequire('/src/tests/browser/package.json');
const { chromium } = require('playwright-core');

const ADMIN = 'https://admin.gatekeep-admin.test';
const TENANT = 'conformance';
const TENANT_HOST = `${TENANT}.gatekeep.test`;
const ISSUER = `https://${TENANT_HOST}/`;
const SUITE = 'https://suite.gatekeep.test:8443';
const ALIAS = 'gatekeep';
const CALLBACK = `${SUITE}/test/a/${ALIAS}/callback`;
const LOGOUT = `${SUITE}/test/a/${ALIAS}/post_logout_redirect`;
const OUT = '/out/seed';
const SKIP_SIGNUP = process.env.GATEKEEP_SEED_SKIP_SIGNUP === '1';

const say = (message) => console.log(`seed: ${message}`);

class SeedError extends Error {}

const fail = (message) => {
  throw new SeedError(message);
};

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

/** The SHA-256 of each certificate's SubjectPublicKeyInfo, base64: what Chromium's SPKI allowlist takes. */
export async function caSpkiHashes(directory = '/out/ca') {
  const hashes = [];
  for (const name of ['root.crt', 'intermediate.crt']) {
    try {
      const certificate = new X509Certificate(await readFile(`${directory}/${name}`));
      hashes.push(createHash('sha256').update(certificate.publicKey.export({ type: 'spki', format: 'der' })).digest('base64'));
    } catch {
      // A missing intermediate leaves the root; ignoreHTTPSErrors still covers navigation.
    }
  }
  return hashes;
}

/**
 * Chromium that trusts Caddy's internal CA by its keys, so the Admin origin is a secure context WebAuthn accepts, and
 * ignores the suite's self-signed certificate for navigation.
 */
async function launch() {
  const hashes = await caSpkiHashes();
  const args = hashes.length > 0 ? [`--ignore-certificate-errors-spki-list=${hashes.join(',')}`] : [];
  return chromium.launch({ args });
}

/** One Admin API request from the Admin page, with its CSRF and Tenant headers when given. */
function call(page, method, path, { csrf, tenant, body } = {}) {
  return page.evaluate(
    async ({ method, path, csrf, tenant, body }) => {
      const headers = {};
      if (body !== undefined) headers['Content-Type'] = 'application/json';
      if (csrf) headers['X-Gatekeep-CSRF'] = csrf;
      if (tenant) headers['X-Gatekeep-Tenant'] = tenant;
      const response = await fetch(path, {
        method,
        headers,
        body: body === undefined ? undefined : JSON.stringify(body),
        credentials: 'same-origin',
      });
      const text = await response.text();
      let json = null;
      try {
        json = text ? JSON.parse(text) : null;
      } catch {
        json = null;
      }
      return { status: response.status, json };
    },
    { method, path, csrf, tenant, body },
  );
}

/** Fails naming the request and its status and problem code, never a body that could hold a secret. */
function expectStatus(result, status, what) {
  if (result.status !== status) {
    fail(`${what} answered ${result.status}${result.json?.code ? ` ${result.json.code}` : ''}, not ${status}.`);
  }
  return result.json;
}

// The browser-side WebAuthn ceremonies, the Admin Dashboard's own encoding (apps/admin-dashboard/src/webauthn.ts).
const CEREMONIES = `
  const toB64 = (buffer) => {
    let binary = '';
    for (const byte of new Uint8Array(buffer)) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\\+/g, '-').replace(/\\//g, '_').replace(/=+$/, '');
  };
  const fromB64 = (value) => {
    const base64 = value.replace(/-/g, '+').replace(/_/g, '/');
    const binary = atob(base64 + '='.repeat((4 - (base64.length % 4)) % 4));
    return Uint8Array.from(binary, (c) => c.charCodeAt(0)).buffer;
  };
  const post = async (path, csrf, tenant, body) => {
    const headers = {};
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (csrf) headers['X-Gatekeep-CSRF'] = csrf;
    if (tenant) headers['X-Gatekeep-Tenant'] = tenant;
    const response = await fetch(path, { method: 'POST', headers, body: body === undefined ? undefined : JSON.stringify(body) });
    const text = await response.text();
    let json = null;
    try { json = text ? JSON.parse(text) : null; } catch { json = null; }
    return { status: response.status, json };
  };
  const assertion = async (options) => {
    const credential = await navigator.credentials.get({
      publicKey: {
        challenge: fromB64(options.challenge),
        rpId: options.rpId,
        timeout: Number(options.timeout),
        userVerification: options.userVerification,
        allowCredentials: [],
      },
    });
    const response = credential.response;
    return {
      id: credential.id,
      rawId: toB64(credential.rawId),
      type: 'public-key',
      response: {
        clientDataJSON: toB64(response.clientDataJSON),
        authenticatorData: toB64(response.authenticatorData),
        signature: toB64(response.signature),
        userHandle: response.userHandle ? toB64(response.userHandle) : null,
      },
    };
  };
`;

/** Registers a credential in the Session, with the virtual authenticator present. Returns the complete's status. */
function register(page, csrf) {
  return page.evaluate(
    new Function(
      'csrf',
      `${CEREMONIES}
      return (async () => {
        const begin = await post('/api/v1/deployment/credentials/registration', csrf);
        if (begin.status !== 200) return { what: 'registration begin', status: begin.status, code: begin.json?.code };
        const o = begin.json;
        const credential = await navigator.credentials.create({
          publicKey: {
            rp: { id: o.rp.id, name: o.rp.name },
            user: { id: fromB64(o.user.id), name: o.user.name, displayName: o.user.displayName },
            challenge: fromB64(o.challenge),
            pubKeyCredParams: o.pubKeyCredParams.map((p) => ({ type: 'public-key', alg: Number(p.alg) })),
            timeout: Number(o.timeout),
            attestation: o.attestation,
            authenticatorSelection: {
              residentKey: o.authenticatorSelection.residentKey,
              userVerification: o.authenticatorSelection.userVerification,
            },
            excludeCredentials: o.excludeCredentials.map((c) => ({ type: 'public-key', id: fromB64(c.id) })),
          },
        });
        const response = credential.response;
        const complete = await post('/api/v1/deployment/credentials/registration/complete', csrf, null, {
          id: credential.id,
          rawId: toB64(credential.rawId),
          type: 'public-key',
          response: {
            clientDataJSON: toB64(response.clientDataJSON),
            attestationObject: toB64(response.attestationObject),
            transports: typeof response.getTransports === 'function' ? response.getTransports() : [],
          },
        });
        return { what: 'registration complete', status: complete.status, code: complete.json?.code };
      })();`,
    ),
    csrf,
  );
}

/** Signs in with the discoverable credential. Returns the full Session's CSRF token, or the failure. */
function signIn(page) {
  return page.evaluate(
    new Function(
      `${CEREMONIES}
      return (async () => {
        const begin = await post('/api/v1/deployment/signin');
        if (begin.status !== 200) return { what: 'sign-in begin', status: begin.status, code: begin.json?.code };
        const complete = await post('/api/v1/deployment/signin/complete', null, null, await assertion(begin.json));
        if (complete.status !== 200) return { what: 'sign-in complete', status: complete.status, code: complete.json?.code };
        return { csrf: complete.json.csrfToken };
      })();`,
    ),
  );
}

/** A fresh assertion for `action` on `target` in the Tenant (Story 1.26): begin, the sheet, complete. */
function confirm(page, csrf, tenant, action, target) {
  return page.evaluate(
    new Function(
      'args',
      `${CEREMONIES}
      return (async () => {
        const { csrf, tenant, action, target } = args;
        const begin = await post('/api/v1/tenants/' + tenant + '/assertions', csrf, tenant, { action, target });
        if (begin.status !== 200) return { what: 'assertion begin', status: begin.status, code: begin.json?.code };
        const complete = await post('/api/v1/deployment/assertions/complete', csrf, null, await assertion(begin.json));
        return { what: 'assertion complete', status: complete.status, code: complete.json?.code };
      })();`,
    ),
    { csrf, tenant, action, target },
  );
}

const expectCeremony = (result, status) => {
  if (result.status !== status) {
    fail(`${result.what} answered ${result.status}${result.code ? ` ${result.code}` : ''}, not ${status}.`);
  }
};

/** Polls `read` every 2 seconds until it returns a value, for at most `seconds`. */
async function until(what, seconds, read) {
  const deadline = Date.now() + seconds * 1000;
  for (;;) {
    const value = await read();
    if (value) return value;
    if (Date.now() > deadline) fail(`${what} didn't happen within ${seconds} seconds.`);
    await sleep(2000);
  }
}

/** A password the default policy accepts: 3 character classes, 12 characters or more, no character three times in a row. */
function password() {
  for (;;) {
    const candidate = `Gk-${randomBytes(18).toString('base64url')}-9z`;
    if (!/(.)\1\1/.test(candidate)) return candidate;
  }
}

async function seedAdmin(browser) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await page.goto(`${ADMIN}/`);

  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const addAuthenticator = async () =>
    (
      await cdp.send('WebAuthn.addVirtualAuthenticator', {
        options: {
          protocol: 'ctap2',
          transport: 'usb',
          hasResidentKey: true,
          hasUserVerification: true,
          isUserVerified: true,
          automaticPresenceSimulation: true,
        },
      })
    ).authenticatorId;

  say('claiming the bootstrap token.');
  const token = (await readFile('/bootstrap/bootstrap-token', 'utf8')).trim();
  const claim = expectStatus(await call(page, 'POST', '/api/v1/deployment/bootstrap', { body: { token } }), 201, 'The bootstrap claim');

  say("registering the Deployment Owner's two passkeys.");
  // One credential per authenticator: the second's options exclude the first's credential.
  const first = await addAuthenticator();
  expectCeremony(await register(page, claim.csrfToken), 200);
  await cdp.send('WebAuthn.removeVirtualAuthenticator', { authenticatorId: first });
  await addAuthenticator();
  expectCeremony(await register(page, claim.csrfToken), 200);

  say('signing in.');
  const signedIn = await signIn(page);
  if (!signedIn.csrf) expectCeremony(signedIn, 200);
  const csrf = signedIn.csrf;

  say(`creating the Dev Tenant ${TENANT}.`);
  const created = expectStatus(
    await call(page, 'POST', '/api/v1/deployment/tenants', { csrf, body: { name: TENANT, subdomain: TENANT, label: 'dev' } }),
    202,
    'Create Tenant',
  );
  const tenant = created.tenant.id;
  const operation = created.operation.id;
  await until('The Tenant creation', 240, async () => {
    const read = expectStatus(await call(page, 'GET', `/api/v1/tenants/${tenant}/operations/${operation}`), 200, 'The creation Operation');
    if (read.status === 'failed') fail('The Tenant creation Operation failed.');
    return read.status === 'succeeded';
  });
  await until('The Tenant becoming active', 60, async () => {
    const label = expectStatus(await call(page, 'GET', `/api/v1/tenants/${tenant}/label`), 200, 'The Tenant label');
    if (label.label !== 'dev') fail(`The Tenant is labelled ${label.label}, not dev.`);
    return label.status === 'active';
  });

  say('turning email verification off.');
  const settings = expectStatus(await call(page, 'GET', `/api/v1/tenants/${tenant}/settings`), 200, 'The Tenant settings');
  expectStatus(
    await call(page, 'PUT', `/api/v1/tenants/${tenant}/settings`, {
      csrf,
      tenant,
      body: { termsUrl: settings.termsUrl, emailVerificationOff: true, defaultAudience: settings.defaultAudience },
    }),
    200,
    'The Tenant settings save',
  );

  say('allowing sign-up on the database Connection.');
  const connection = expectStatus(await call(page, 'GET', `/api/v1/tenants/${tenant}/connections/database`), 200, 'The database Connection');
  if (!connection.enabled) fail('The database Connection is disabled.');
  expectStatus(
    await call(page, 'PUT', `/api/v1/tenants/${tenant}/connections/database/settings`, { csrf, tenant, body: { signupEnabled: true } }),
    200,
    'The database Connection settings save',
  );

  const clients = {};
  for (const name of ['client', 'client2']) {
    say(`creating the web Application ${name}.`);
    const application = expectStatus(
      await call(page, 'POST', `/api/v1/tenants/${tenant}/applications`, { csrf, tenant, body: { name, type: 'web' } }),
      201,
      `Create Application ${name}`,
    );
    const path = `/api/v1/tenants/${tenant}/applications/${application.id}`;
    expectStatus(
      await call(page, 'PUT', `${path}/settings`, {
        csrf,
        tenant,
        body: {
          callbackUrls: [CALLBACK],
          logoutUrls: [LOGOUT],
          webOrigins: [],
          grantTypes: ['authorization_code', 'refresh_token'],
        },
      }),
      200,
      `The ${name} settings save`,
    );

    const connections = expectStatus(await call(page, 'GET', `${path}/connections`), 200, `The ${name} Connections`);
    for (const c of connections.connections.filter((c) => c.kind === 'database' && !c.enabled)) {
      expectStatus(
        await call(page, 'PUT', `${path}/connections/${c.connectionId}`, { csrf, tenant, body: { enabled: true } }),
        200,
        `Enabling the database Connection for ${name}`,
      );
    }

    expectCeremony(await confirm(page, csrf, tenant, 'tenant.client_secrets.manage', application.id), 204);
    const secret = expectStatus(await call(page, 'POST', `${path}/secrets`, { csrf, tenant }), 201, `The ${name} client secret`);
    clients[name] = { client_id: application.clientId, client_secret: secret.secret, scope: 'openid' };
  }

  await context.close();
  return clients;
}

async function signUp(browser, client) {
  const context = await browser.newContext({ ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const email = `conformance-${randomBytes(6).toString('hex')}@example.com`;
  const secret = password();

  say('signing a User up through Hosted Login.');
  // The conformance Tenant is Dev and named by GATEKEEP_CONFORMANCE_TENANT, so a request without PKCE is allowed.
  const query = new URLSearchParams({
    client_id: client.client_id,
    response_type: 'code',
    scope: 'openid',
    redirect_uri: CALLBACK,
    state: randomBytes(8).toString('hex'),
  });
  await page.goto(`${ISSUER}connect/authorize?${query}`);
  await page.getByTestId('login-signup').click({ timeout: 30000 });
  await page.getByTestId('signup-email').fill(email);
  await page.getByTestId('signup-password').fill(secret);
  await page.getByTestId('signup-create').click();
  try {
    await page.waitForURL((url) => url.origin === SUITE, { timeout: 30000 });
  } catch {
    fail(`sign-up didn't return to the suite: it stopped on ${new URL(page.url()).pathname}.`);
  }

  await context.close();
  return { email, password: secret };
}

async function main() {
  const browser = await launch();
  try {
    const clients = await seedAdmin(browser);
    const user = SKIP_SIGNUP ? null : await signUp(browser, clients.client);

    await mkdir(OUT, { recursive: true });
    const config = {
      alias: ALIAS,
      description: 'Gatekeep conformance Tenant (CI)',
      server: { discoveryUrl: `${ISSUER}.well-known/openid-configuration` },
      client: clients.client,
      client2: clients.client2,
      // The client_secret_post module authenticates with its own key; Gatekeep accepts either method from any client.
      client_secret_post: clients.client,
    };
    await writeFile(`${OUT}/suite-config.json`, JSON.stringify(config, null, 2), { mode: 0o600 });
    if (user) {
      await writeFile(`${OUT}/user.json`, JSON.stringify(user), { mode: 0o600 });
      say('wrote the suite configuration and the User under out/seed.');
    } else {
      say('wrote the suite configuration under out/seed, with no User: sign-up was skipped.');
    }
  } finally {
    await browser.close();
  }
}

main().catch((error) => {
  // A SeedError's message names only a request and a status. Anything else, such as a Playwright timeout, by its type and
  // first line, which names a locator or a URL path and never a typed value.
  const detail = error instanceof SeedError ? error.message : `${error?.name ?? 'Error'}: ${String(error?.message ?? '').split('\n')[0]}`;
  console.error(`seed: FAIL ${detail}`);
  process.exit(1);
});
