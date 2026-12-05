// Story 6.1: the Passkey offer after a verified email, on the built Hosted Login bundle served as Host.Hosted serves it
// (hosted-step-server.mjs), its requests stubbed as Host.Hosted answers them: the card's copy and ticks, "Create passkey"
// with a virtual authenticator (options fetched as the card shows, the browser's sheet, the credential posted and the redirect followed), a cancelled
// sheet back on the card with no error and no request, the refused create's error copy, and "Not now". Each in light and
// dark, with axe and the CSP watch. Served at localhost, since an IP address is never a WebAuthn RP ID. Expected text
// comes from the catalogue's defaults.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type CDPSession, type Page } from '@playwright/test';
import { watchCsp } from './csp-watch';

watchCsp(test);

/** The catalogue's defaults (packages/ui/src/messages.tsx) the offer shows. */
const text = {
  title: 'Create a passkey',
  body: 'Sign in with your fingerprint, face or screen lock. No password to remember or leak.',
  synced: 'Works across your synced devices',
  phishing: "Can't be phished or reused",
  create: 'Create passkey',
  notNow: 'Not now',
  failed: "That passkey didn't work. Try again or use another method.",
};

/** The harness's values (hosted-step-server.mjs). */
const TENANT = 'Northwind';
const PASSKEY_CSRF = 'fixture-csrf-passkey';
const PASSKEY_CHALLENGE = Buffer.alloc(32, 7).toString('base64url');

const card = (page: Page) => page.locator('[data-hosted-card]');
const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const isApi = (pathname: string) => (request: { method(): string; url(): string }) =>
  request.method() === 'POST' && new URL(request.url()).pathname === pathname;

async function open(page: Page, fixture = 'passkey') {
  const response = await page.goto(`/login/?fixture=${fixture}`);
  await expect(card(page)).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  return response!;
}

async function expectAxe(page: Page) {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().map((animation) => animation.finished)));
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations.map((violation) => ({ id: violation.id, nodes: violation.nodes.map((node) => node.target) }))).toEqual([]);
}

/**
 * The offer opened with every POST it sends logged from the start, once its options, fetched as soon as the card shows so
 * "Create passkey" opens the sheet within the click's user activation, have arrived.
 */
async function openPrefetched(page: Page, fixture = 'passkey') {
  const posted: string[] = [];
  page.on('request', (request) => {
    if (request.method() === 'POST') posted.push(new URL(request.url()).pathname);
  });
  const prefetch = page.waitForResponse((response) => isApi('/login/api/passkey/options')(response.request()));
  await open(page, fixture);
  const request = (await prefetch).request();
  return { posted, request };
}

/** A virtual CTAP2 authenticator that verifies the user and presents automatically, as credential-setup.spec.ts adds. */
async function addAuthenticator(page: Page): Promise<{ cdp: CDPSession; id: string }> {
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
  return { cdp, id: authenticatorId };
}

/** The browser's sheet ending as `name` does, before the page's scripts run, so the outcome doesn't wait on a person. */
async function sheetEndsWith(page: Page, name: string) {
  await page.addInitScript((errorName) => {
    Object.defineProperty(navigator.credentials, 'create', {
      configurable: true,
      value: () => Promise.reject(new DOMException('The sheet ended.', errorName)),
    });
  }, name);
}

/** The offer's whole card: the copy, the two ticks, Create passkey and Not now, and no field. */
async function expectOffer(page: Page) {
  await expect(heading(page)).toHaveText(text.title);
  await expect(card(page)).toContainText(text.body);
  const ticks = card(page).getByRole('listitem');
  await expect(ticks).toHaveCount(2);
  await expect(ticks.nth(0)).toContainText(text.synced);
  await expect(ticks.nth(1)).toContainText(text.phishing);
  await expect(card(page).getByRole('button', { name: text.create })).toBeVisible();
  await expect(card(page).getByRole('button', { name: text.notNow })).toBeVisible();
  await expect(card(page).locator('input, form')).toHaveCount(0);
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`The Passkey offer in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The card: its copy, its two ticks, Create passkey and Not now, focus on its heading', async ({ page }) => {
      const response = await open(page);
      expect(response.status()).toBe(200);

      await expectOffer(page);
      await expect(page).toHaveTitle(`${text.title} – ${TENANT}`);
      await expect(heading(page)).toBeFocused();
      await expectAxe(page);
    });

    test('The card fetches options ahead; Create passkey opens the sheet with them at once, posts the credential and follows the redirect', async ({ page }) => {
      await addAuthenticator(page);
      const { posted, request: optionsRequest } = await openPrefetched(page);
      expect(optionsRequest.postDataJSON()).toEqual({ stepVersion: 4 });
      expect(optionsRequest.headers()['x-gatekeep-csrf']).toBe(PASSKEY_CSRF);

      const created = page.waitForRequest(isApi('/login/api/passkey'));
      await card(page).getByRole('button', { name: text.create }).click();

      const body = (await created).postDataJSON();
      // The click asked for no options of its own: the sheet used the ones fetched ahead.
      expect(posted).toEqual(['/login/api/passkey/options', '/login/api/passkey']);
      expect(body.stepVersion).toBe(4);
      expect(body.credential.type).toBe('public-key');
      expect(body.credential.id).toBe(body.credential.rawId);
      const client = JSON.parse(Buffer.from(body.credential.response.clientDataJSON, 'base64url').toString('utf8'));
      expect(client).toMatchObject({ type: 'webauthn.create', challenge: PASSKEY_CHALLENGE });
      expect(body.credential.response.attestationObject).toMatch(/^[A-Za-z0-9_-]+$/);

      await page.waitForURL('**/login/?fixture=generic_error');
    });

    test('A cancelled sheet returns to the card with no error and sends nothing more', async ({ page }) => {
      await sheetEndsWith(page, 'NotAllowedError');
      const { posted } = await openPrefetched(page);

      // Back on the card, fresh options are fetched for the next try; no credential is sent.
      const refetched = page.waitForResponse((response) => isApi('/login/api/passkey/options')(response.request()));
      await card(page).getByRole('button', { name: text.create }).click();
      await refetched;
      await expect(card(page).getByRole('button', { name: text.create })).not.toHaveAttribute('aria-busy', 'true');
      await expectOffer(page);

      await expect(card(page).getByRole('alert')).toHaveCount(0);
      await expect(card(page)).not.toContainText(text.failed);
      await expect(page).toHaveTitle(`${text.title} – ${TENANT}`);
      expect(posted).toEqual(['/login/api/passkey/options', '/login/api/passkey/options']);
      await expectAxe(page);
    });

    test('A refused create shows the error copy on the card, with Create passkey there to try again', async ({ page }) => {
      await addAuthenticator(page);
      await openPrefetched(page, 'passkey_refusing');

      await card(page).getByRole('button', { name: text.create }).click();

      await expect(card(page).getByRole('alert')).toHaveText(text.failed);
      await expect(page).toHaveTitle(`Error: ${text.title} – ${TENANT}`);
      await expectOffer(page);
      await expectAxe(page);
    });

    test('A sheet that fails another way shows the error and sends no credential', async ({ page }) => {
      await sheetEndsWith(page, 'InvalidStateError');
      await openPrefetched(page);
      let createPosted = false;
      page.on('request', (request) => {
        if (isApi('/login/api/passkey')(request)) createPosted = true;
      });

      await card(page).getByRole('button', { name: text.create }).click();

      await expect(card(page).getByRole('alert')).toHaveText(text.failed);
      expect(createPosted).toBe(false);
    });

    test('Not now resolves the offer and follows the redirect', async ({ page }) => {
      await open(page);

      const skipped = page.waitForRequest(isApi('/login/api/passkey/skip'));
      await card(page).getByRole('button', { name: text.notNow }).click();
      expect((await skipped).postDataJSON()).toEqual({ stepVersion: 4 });

      await page.waitForURL('**/login/?fixture=generic_error');
    });
  });
}
