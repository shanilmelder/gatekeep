// Story 6.3: Passkey sign-in at Login, on the built Hosted Login bundle served as Host.Hosted serves it
// (hosted-step-server.mjs), its requests stubbed as Host.Hosted answers them: the "OR" divider and "Sign in with a passkey"
// below Continue, options fetched as Login shows, the button's sheet with a virtual authenticator (the assertion posted and
// the redirect followed), the conditional (autofill) request started where the browser offers it, aborted before the
// button's sheet, and a passkey picked from autofill signing in alike, options fetched again when those fetched ahead are
// stale or not yet there, a cancelled sheet back on the card with no error and no request at all, and a refused sign-in's error in a Banner, never on the email field, with options fetched again. Each
// in light and dark, with axe and the CSP watch. Served at localhost, since an IP address is never a WebAuthn RP ID.
// Expected text comes from the catalogue's defaults.

import { generateKeyPairSync, randomBytes } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { watchCsp } from './csp-watch';

watchCsp(test);

/** The catalogue's defaults (packages/ui/src/messages.tsx) Login shows. */
const text = {
  title: 'Welcome back',
  emailLabel: 'Email address',
  continue: 'Continue',
  or: 'OR',
  passkey: 'Sign in with a passkey',
  failed: "That passkey didn't work. Try again or use another method.",
};

/** The harness's values (hosted-step-server.mjs). */
const TENANT = 'Northwind';
const CSRF = 'fixture-csrf-token';
const PASSKEY_SIGNIN_CHALLENGE = Buffer.alloc(32, 9).toString('base64url');

/** How long the page keeps options fetched ahead (apps/hosted-login/src/App.tsx), inside the challenge's 5 minutes. */
const PASSKEY_OPTIONS_LIFE_MS = 4 * 60 * 1000;

/** The User handle the virtual authenticator's passkey carries. */
const USER_HANDLE = Buffer.from('fixture-user-handle-signin-01');

const OPTIONS = '/login/api/passkey-signin/options';
const SIGN_IN = '/login/api/passkey-signin';

const card = (page: Page) => page.locator('[data-hosted-card]');
const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const email = (page: Page) => page.getByLabel(text.emailLabel);
const passkeyButton = (page: Page) => card(page).getByRole('button', { name: text.passkey });
const isApi = (pathname: string) => (request: { method(): string; url(): string }) =>
  request.method() === 'POST' && new URL(request.url()).pathname === pathname;

async function expectAxe(page: Page) {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().map((animation) => animation.finished)));
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations.map((violation) => ({ id: violation.id, nodes: violation.nodes.map((node) => node.target) }))).toEqual([]);
}

/** Login opened with every POST it sends logged from the start, once its Passkey sign-in options have arrived. */
async function openPrefetched(page: Page, fixture = 'login') {
  const posted: string[] = [];
  page.on('request', (request) => {
    if (request.method() === 'POST') posted.push(new URL(request.url()).pathname);
  });
  const prefetch = page.waitForResponse((response) => isApi(OPTIONS)(response.request()));
  const response = await page.goto(`/login/?fixture=${fixture}`);
  await expect(card(page)).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  const request = (await prefetch).request();
  return { posted, request, response: response! };
}

/** The browser as one that offers no passkeys in autofill, so only the button starts a sign-in. */
async function withoutAutofill(page: Page) {
  await page.addInitScript(() => {
    Object.defineProperty(PublicKeyCredential, 'isConditionalMediationAvailable', { configurable: true, value: () => Promise.resolve(false) });
  });
}

/**
 * A virtual CTAP2 authenticator that verifies the user and presents automatically, holding one discoverable passkey for RP
 * localhost with USER_HANDLE, as a User's created one would be.
 */
async function addPasskey(page: Page) {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  await cdp.send('WebAuthn.addCredential', {
    authenticatorId,
    credential: {
      credentialId: randomBytes(16).toString('base64'),
      isResidentCredential: true,
      rpId: 'localhost',
      privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      userHandle: USER_HANDLE.toString('base64'),
      signCount: 0,
    },
  });
}

/** The browser's modal sheet ending as `name` does, before the page's scripts run, so the outcome doesn't wait on a person. */
async function sheetEndsWith(page: Page, name: string) {
  await page.addInitScript((errorName) => {
    Object.defineProperty(navigator.credentials, 'get', {
      configurable: true,
      value: () => Promise.reject(new DOMException('The sheet ended.', errorName)),
    });
  }, name);
}

/**
 * The browser as one that offers passkeys in autofill, with every navigator.credentials.get recorded in window.__gets: its
 * mediation and whether its signal was aborted. A conditional request waits, as autofill does, until it is aborted; or,
 * with `pick`, is answered at once by the authenticator, as a passkey the User picked from autofill would be.
 */
async function withAutofill(page: Page, pick: boolean) {
  await page.addInitScript((picked) => {
    const original = navigator.credentials.get.bind(navigator.credentials);
    const gets: { mediation: string | null; aborted: boolean }[] = [];
    Object.assign(window, { __gets: gets });
    Object.defineProperty(PublicKeyCredential, 'isConditionalMediationAvailable', { configurable: true, value: () => Promise.resolve(true) });
    Object.defineProperty(navigator.credentials, 'get', {
      configurable: true,
      value: (options: CredentialRequestOptions) => {
        const entry = { mediation: options.mediation ?? null, aborted: false };
        gets.push(entry);
        options.signal?.addEventListener('abort', () => (entry.aborted = true));
        if (options.mediation !== 'conditional') return original(options);
        if (picked) {
          const { mediation: _conditional, ...modal } = options;
          return original(modal);
        }
        return new Promise((_resolve, reject) =>
          options.signal?.addEventListener('abort', () => reject(new DOMException('The request was aborted.', 'AbortError'))),
        );
      },
    });
  }, pick);
}

const gets = (page: Page) => page.evaluate(() => (window as unknown as { __gets: { mediation: string | null; aborted: boolean }[] }).__gets);

/** The assertion a sign-in request posted, checked as the server reads it: a webauthn.get for the stubbed challenge. */
function expectAssertion(body: { stepVersion: number; credential: Record<string, unknown> & { response: Record<string, string | null> } }) {
  expect(body.stepVersion).toBe(1);
  expect(body.credential.type).toBe('public-key');
  expect(body.credential.id).toBe(body.credential.rawId);
  const client = JSON.parse(Buffer.from(String(body.credential.response.clientDataJSON), 'base64url').toString('utf8'));
  expect(client).toMatchObject({ type: 'webauthn.get', challenge: PASSKEY_SIGNIN_CHALLENGE });
  expect(body.credential.response.authenticatorData).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(body.credential.response.signature).toMatch(/^[A-Za-z0-9_-]+$/);
  expect(body.credential.response.userHandle).toBe(USER_HANDLE.toString('base64url'));
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`Passkey sign-in at Login in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('Login shows the OR divider and "Sign in with a passkey" below Continue, fetching options ahead alike for every caller', async ({ page }) => {
      await withoutAutofill(page);
      const { request, response } = await openPrefetched(page);
      expect(response.status()).toBe(200);

      expect(request.postDataJSON()).toEqual({ stepVersion: 1 });
      expect(request.headers()['x-gatekeep-csrf']).toBe(CSRF);
      await expect(heading(page)).toHaveText(text.title);
      // Story 6.8b: "Use a recovery code" follows, wherever the passkey button shows.
      await expect(card(page).getByRole('button')).toHaveText([text.continue, text.passkey, 'Use a recovery code']);
      await expect(card(page).getByRole('separator')).toHaveAccessibleName(text.or);
      await expect(card(page).getByTestId('login-or')).toHaveText(text.or);
      await expect(email(page)).toHaveAttribute('autocomplete', 'username webauthn');
      await expect(email(page)).toBeFocused();
      await expect(page).toHaveTitle(`${text.title} – ${TENANT}`);
      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
      await expectAxe(page);
    });

    test('The button opens the sheet with the options fetched ahead, posts the assertion and follows the redirect', async ({ page }) => {
      await withoutAutofill(page);
      await addPasskey(page);
      const { posted } = await openPrefetched(page);

      const signedIn = page.waitForRequest(isApi(SIGN_IN));
      await passkeyButton(page).click();

      const request = await signedIn;
      expect(request.headers()['x-gatekeep-csrf']).toBe(CSRF);
      expectAssertion(request.postDataJSON());
      // The click asked for no options of its own: the sheet used the ones fetched as Login showed.
      expect(posted).toEqual([OPTIONS, SIGN_IN]);

      await page.waitForURL('**/login/?fixture=generic_error');
    });

    test('Where autofill offers passkeys, a conditional request starts, and the button aborts it before its own sheet', async ({ page }) => {
      await withAutofill(page, false);
      await addPasskey(page);
      const { posted } = await openPrefetched(page);
      await expect.poll(async () => (await gets(page)).map((get) => get.mediation)).toEqual(['conditional']);
      expect((await gets(page))[0]!.aborted).toBe(false);

      // The sign-in's answer is held until the recorded requests are read, so its redirect can't navigate away first.
      let release = () => {};
      const held = new Promise<void>((resolve) => (release = resolve));
      await page.route('**/login/api/passkey-signin', async (route) => {
        await held;
        await route.continue();
      });
      const signedIn = page.waitForRequest(isApi(SIGN_IN));
      await passkeyButton(page).click();
      expectAssertion((await signedIn).postDataJSON());

      const [conditional, modal] = await gets(page);
      release();
      expect(conditional).toEqual({ mediation: 'conditional', aborted: true });
      expect(modal!.mediation).toBeNull();
      // One challenge for autofill and the button: no second options request before the sheet.
      expect(posted).toEqual([OPTIONS, SIGN_IN]);
      await page.waitForURL('**/login/?fixture=generic_error');
    });

    test('A passkey picked from autofill signs in with no click', async ({ page }) => {
      await withAutofill(page, true);
      await addPasskey(page);
      const signedIn = page.waitForRequest(isApi(SIGN_IN));
      await page.goto('/login/?fixture=login');

      expectAssertion((await signedIn).postDataJSON());
      await page.waitForURL('**/login/?fixture=generic_error');
    });

    test('Options gone stale while Login stays open are fetched again before the button uses them', async ({ page }) => {
      await page.clock.install();
      await withoutAutofill(page);
      await addPasskey(page);
      const { posted } = await openPrefetched(page);

      const renewed = page.waitForResponse((response) => isApi(OPTIONS)(response.request()));
      await page.clock.fastForward(PASSKEY_OPTIONS_LIFE_MS);
      await renewed;

      const signedIn = page.waitForRequest(isApi(SIGN_IN));
      await passkeyButton(page).click();
      expectAssertion((await signedIn).postDataJSON());
      expect(posted).toEqual([OPTIONS, OPTIONS, SIGN_IN]);
      await page.waitForURL('**/login/?fixture=generic_error');
    });

    test('With the options fetched ahead not yet there, the button fetches its own, then posts the assertion', async ({ page }) => {
      await withoutAutofill(page);
      await addPasskey(page);
      // The first options request is held back until the click has asked for its own.
      let release: () => void = () => {};
      const held = new Promise<void>((resolve) => (release = resolve));
      let first = true;
      await page.route('**/login/api/passkey-signin/options', async (route) => {
        if (first) {
          first = false;
          await held;
        }
        await route.continue();
      });
      const posted: string[] = [];
      page.on('request', (request) => {
        if (request.method() === 'POST') posted.push(new URL(request.url()).pathname);
      });
      await page.goto('/login/?fixture=login');
      await expect(card(page)).toBeVisible();
      await expect.poll(() => posted).toEqual([OPTIONS]);

      const signedIn = page.waitForRequest(isApi(SIGN_IN));
      await passkeyButton(page).click();
      expectAssertion((await signedIn).postDataJSON());
      expect(posted).toEqual([OPTIONS, OPTIONS, SIGN_IN]);
      release();
      await page.waitForURL('**/login/?fixture=generic_error');
    });

    test('A cancelled sheet returns to the card with no error and sends nothing at all', async ({ page }) => {
      await withoutAutofill(page);
      await sheetEndsWith(page, 'NotAllowedError');
      const { posted } = await openPrefetched(page);

      // Back on the card with the options it had: nothing consumed their challenge, so nothing is sent.
      await passkeyButton(page).click();
      await expect(passkeyButton(page)).not.toHaveAttribute('aria-busy', 'true');

      await expect(card(page).getByRole('alert')).toHaveCount(0);
      await expect(card(page)).not.toContainText(text.failed);
      await expect(email(page)).not.toHaveAttribute('aria-invalid', 'true');
      await expect(page).toHaveTitle(`${text.title} – ${TENANT}`);
      await expectAxe(page);
      expect(posted).toEqual([OPTIONS]);
    });

    test('A refused sign-in shows the error in a Banner, not on the email field, and fetches options again', async ({ page }) => {
      await withoutAutofill(page);
      await addPasskey(page);
      const { posted } = await openPrefetched(page, 'login_passkey_refusing');
      await email(page).fill('typed@example.com');

      const refetched = page.waitForResponse(
        (response) => isApi(OPTIONS)(response.request()) && posted.includes(SIGN_IN),
      );
      await passkeyButton(page).click();

      const banner = card(page).getByTestId('login-passkey-error');
      await expect(banner).toHaveText(text.failed);
      await expect(banner).toHaveAttribute('role', 'alert');
      await expect(email(page)).not.toHaveAttribute('aria-invalid', 'true');
      await expect(email(page)).toHaveValue('typed@example.com');
      await expect(page).toHaveTitle(`Error: ${text.title} – ${TENANT}`);
      await refetched;
      expect(posted).toEqual([OPTIONS, SIGN_IN, OPTIONS]);
      await expect(passkeyButton(page)).toBeVisible();
      await expectAxe(page);
    });
  });
}
