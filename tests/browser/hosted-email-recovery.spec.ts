// Story 6.9b: email recovery for a Passkey-only account, on the built Hosted Login bundle served as Host.Hosted serves it
// (hosted-step-server.mjs), its requests stubbed as Host.Hosted answers them. The three link pages, each opened with its link in
// ?token=, which leaves the address bar once the page has it and is posted back with the page's link-bound CSRF token: the offer
// ("Recover your account", "Start recovery" answered with "Your recovery starts in 24 hours."), the cancel page ("Cancel
// recovery?", "Cancel recovery" answered with "Recovery cancelled. Your account hasn't changed.") and the enrol page ("Set up a
// new passkey", whose options are asked for as it shows, "Create passkey" with a virtual authenticator answered with the fresh
// Recovery Codes, listed with Copy and Download, then "Passkey created. Sign in with it now." and "You can close this page.", and
// no link). A cancelled sheet stays with no error, a failed one shows the passkey error and can be tried again, and a browser
// with no WebAuthn is told so and offered nothing. An unusable link is Link expired with no "Send a new link", and a start over
// the limit the limited answer. Each in light and dark, with axe and the CSP watch. Served at localhost, since an IP address is
// never a WebAuthn RP ID. Expected text comes from the catalogue's defaults.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type CDPSession, type Page, type Request } from '@playwright/test';
import { watchCsp } from './csp-watch';

watchCsp(test);

/** The catalogue's defaults (packages/ui/src/messages.tsx) these pages show. */
const text = {
  offerTitle: 'Recover your account',
  offerBody: "We'll email you a link to set up a new passkey in 24 hours. If this wasn't you, ignore this email.",
  start: 'Start recovery',
  waitingTitle: 'Your recovery starts in 24 hours.',
  cancelTitle: 'Cancel recovery?',
  cancel: 'Cancel recovery',
  cancelledTitle: "Recovery cancelled. Your account hasn't changed.",
  enrolTitle: 'Set up a new passkey',
  create: 'Create passkey',
  noPasskeys: "This browser can't create passkeys. Open this link in a browser that can.",
  failed: "That passkey didn't work. Try again or use another method.",
  codesTitle: 'Save your recovery codes',
  codesBody: "If you lose your device, each code works once. We won't show them again.",
  codesList: 'Recovery codes',
  copy: 'Copy recovery codes',
  download: 'Download .txt',
  done: 'Passkey created. Sign in with it now.',
  close: 'You can close this page.',
  linkExpiredTitle: 'This link has expired or was already used.',
  genericErrorTitle: 'Something went wrong',
};

/** The harness's values (hosted-step-server.mjs). */
const TENANT = 'Northwind';
const OFFER_CSRF = 'fixture-email-recovery-offer-csrf';
const CANCEL_CSRF = 'fixture-email-recovery-cancel-csrf';
const ENROL_CSRF = 'fixture-email-recovery-enrol-csrf';
const OFFER_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD';
const CANCEL_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE';
const ENROL_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF';
const LIMITED_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG';
const UNUSABLE_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.HHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHHH';
const CHALLENGE = Buffer.alloc(32, 14).toString('base64url');
const CODES = ['0A1B-2C3D', '4E5F-6G7H', '8J9K-MNPQ', 'RSTV-WXYZ', 'Z9Y8-X7W6', 'V5T4-S3R2', 'Q1P0-NMKJ', 'HGFE-DCBA'];

const card = (page: Page) => page.locator('[data-hosted-card]');
const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const isApi = (pathname: string) => (request: { method(): string; url(): string }) =>
  request.method() === 'POST' && new URL(request.url()).pathname === pathname;
const apiPost = (page: Page, pathname: string) => page.waitForRequest(isApi(pathname));

/** Every fetch the page makes from now on. */
function fetches(page: Page) {
  const seen: Request[] = [];
  page.on('request', (request) => {
    if (request.resourceType() === 'fetch' || request.resourceType() === 'xhr') seen.push(request);
  });
  return seen;
}

/** A link page, opened with `token` in its address as the email's link opens it. */
async function open(page: Page, fixture: string, token?: string) {
  const query = token === undefined ? '' : `&token=${encodeURIComponent(token)}`;
  const response = await page.goto(`/login/?fixture=${fixture}${query}`);
  await expect(card(page)).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  return response!;
}

async function expectAxe(page: Page) {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().map((animation) => animation.finished)));
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations.map((violation) => ({ id: violation.id, nodes: violation.nodes.map((node) => node.target) }))).toEqual([]);
}

/** Link expired for an unusable email recovery link: no link kept, so no "Send a new link", and no other action. */
async function expectLinkExpired(page: Page) {
  await expect(heading(page)).toHaveText(text.linkExpiredTitle);
  await expect(card(page).getByRole('button')).toHaveCount(0);
  await expect(card(page).getByRole('link')).toHaveCount(0);
  await expect(page).toHaveTitle(`${text.linkExpiredTitle} – ${TENANT}`);
}

/** A virtual CTAP2 authenticator that verifies the user and presents automatically, as hosted-passkey.spec.ts adds. */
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

/** The enrol page, opened with its link, once its options, asked for as it shows, have arrived. */
async function openEnrol(page: Page, token = ENROL_LINK) {
  const prefetch = page.waitForResponse((response) => isApi('/login/api/email-recovery/passkey/options')(response.request()));
  const response = await open(page, 'email_recovery_enrol', token);
  return { response, options: (await prefetch).request() };
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`Email recovery's offer link in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The offer page: its copy and "Start recovery", the link gone from the address bar, nothing sent on opening', async ({ page }) => {
      const seen = fetches(page);
      const response = await open(page, 'email_recovery_offer', OFFER_LINK);
      expect(response.status()).toBe(200);
      await expect.poll(() => new URL(page.url()).search).toBe('');

      await expect(heading(page)).toHaveText(text.offerTitle);
      await expect(heading(page)).toBeFocused();
      await expect(card(page)).toContainText(text.offerBody);
      await expect(card(page).getByRole('button')).toHaveText([text.start]);
      await expect(page).toHaveTitle(`${text.offerTitle} – ${TENANT}`);
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);
      await expectAxe(page);
    });

    test('"Start recovery" posts the page\'s link with its link-bound token and answers that recovery starts in 24 hours', async ({ page }) => {
      await open(page, 'email_recovery_offer', OFFER_LINK);
      const posted = apiPost(page, '/login/api/email-recovery/start');
      await card(page).getByRole('button', { name: text.start }).click();
      const request = await posted;
      expect(request.headers()['x-gatekeep-csrf']).toBe(OFFER_CSRF);
      expect(request.postDataJSON()).toEqual({ token: OFFER_LINK });

      await expect(heading(page)).toHaveText(text.waitingTitle);
      await expect(heading(page)).toBeFocused();
      await expect(card(page).getByRole('button')).toHaveCount(0);
      await expect(card(page).getByRole('link')).toHaveCount(0);
      await expect(page).toHaveTitle(`${text.waitingTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('An unusable offer link is Link expired with no "Send a new link"', async ({ page }) => {
      await open(page, 'email_recovery_offer', UNUSABLE_LINK);
      const posted = apiPost(page, '/login/api/email-recovery/start');
      await card(page).getByRole('button', { name: text.start }).click();
      expect((await posted).postDataJSON()).toEqual({ token: UNUSABLE_LINK });
      await expectLinkExpired(page);
      await expectAxe(page);
    });

    test('"Start recovery" over the limit shows the limited answer', async ({ page }) => {
      await open(page, 'email_recovery_offer', LIMITED_LINK);
      const limited = page.waitForResponse((response) => isApi('/login/api/email-recovery/start')(response.request()));
      await card(page).getByRole('button', { name: text.start }).click();
      const response = await limited;
      expect(response.status()).toBe(429);
      expect(response.headers()['retry-after']).toBe('900');
      await expect(heading(page)).toHaveText(text.genericErrorTitle);
      await expectAxe(page);
    });

    test('A link page the server refused on opening is Link expired with no "Send a new link"', async ({ page }) => {
      const response = await open(page, 'email_recovery_link_expired', UNUSABLE_LINK);
      expect(response.status()).toBe(200);
      await expect.poll(() => new URL(page.url()).search).toBe('');
      await expectLinkExpired(page);
      await expectAxe(page);
    });
  });

  test.describe(`Email recovery's cancel link in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The cancel page: "Cancel recovery?" and "Cancel recovery", which posts its link and answers that nothing changed', async ({ page }) => {
      const seen = fetches(page);
      const response = await open(page, 'email_recovery_cancel', CANCEL_LINK);
      expect(response.status()).toBe(200);
      await expect.poll(() => new URL(page.url()).search).toBe('');
      await expect(heading(page)).toHaveText(text.cancelTitle);
      await expect(heading(page)).toBeFocused();
      await expect(card(page).getByRole('button')).toHaveText([text.cancel]);
      await expect(page).toHaveTitle(`${text.cancelTitle} – ${TENANT}`);
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);
      await expectAxe(page);

      const posted = apiPost(page, '/login/api/email-recovery/cancel');
      await card(page).getByRole('button', { name: text.cancel }).click();
      const request = await posted;
      expect(request.headers()['x-gatekeep-csrf']).toBe(CANCEL_CSRF);
      expect(request.postDataJSON()).toEqual({ token: CANCEL_LINK });

      await expect(heading(page)).toHaveText(text.cancelledTitle);
      await expect(card(page).getByRole('button')).toHaveCount(0);
      await expect(page).toHaveTitle(`${text.cancelledTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('An unusable cancel link is Link expired with no "Send a new link"', async ({ page }) => {
      await open(page, 'email_recovery_cancel', UNUSABLE_LINK);
      const posted = apiPost(page, '/login/api/email-recovery/cancel');
      await card(page).getByRole('button', { name: text.cancel }).click();
      expect((await posted).postDataJSON()).toEqual({ token: UNUSABLE_LINK });
      await expectLinkExpired(page);
    });
  });

  test.describe(`Email recovery's enrol link in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The enrol page: "Set up a new passkey" and "Create passkey", its options asked for with its link as it shows', async ({ page }) => {
      const { response, options } = await openEnrol(page);
      expect(response.status()).toBe(200);
      expect(options.headers()['x-gatekeep-csrf']).toBe(ENROL_CSRF);
      expect(options.postDataJSON()).toEqual({ token: ENROL_LINK });
      await expect.poll(() => new URL(page.url()).search).toBe('');

      await expect(heading(page)).toHaveText(text.enrolTitle);
      await expect(heading(page)).toBeFocused();
      await expect(card(page).getByRole('button')).toHaveText([text.create]);
      await expect(page).toHaveTitle(`${text.enrolTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('Create passkey with a virtual authenticator posts the credential and shows the fresh codes once, with no "Sign in"', async ({ page }) => {
      await addAuthenticator(page);
      await openEnrol(page);

      const created = apiPost(page, '/login/api/email-recovery/passkey');
      const answered = page.waitForResponse((response) => isApi('/login/api/email-recovery/passkey')(response.request()));
      await card(page).getByRole('button', { name: text.create }).click();
      const request = await created;
      expect(request.headers()['x-gatekeep-csrf']).toBe(ENROL_CSRF);
      const body = request.postDataJSON();
      expect(Object.keys(body).sort()).toEqual(['credential', 'token']);
      expect(body.token).toBe(ENROL_LINK);
      expect(body.credential.type).toBe('public-key');
      expect(body.credential.response.attestationObject).toEqual(expect.any(String));
      const client = JSON.parse(Buffer.from(body.credential.response.clientDataJSON, 'base64url').toString('utf8'));
      expect(client).toMatchObject({ type: 'webauthn.create', challenge: CHALLENGE });
      expect((await answered).headers()['cache-control']).toBe('no-store');

      await expect(heading(page)).toHaveText(text.codesTitle);
      await expect(heading(page)).toBeFocused();
      await expect(card(page)).toContainText(text.codesBody);
      await expect(page.getByRole('list', { name: text.codesList }).getByRole('listitem')).toHaveText(CODES);
      await expect(card(page).getByRole('button', { name: text.copy })).toBeVisible();
      await expect(card(page).getByRole('button', { name: text.download })).toBeVisible();
      await expect(card(page).getByTestId('email-recovery-done')).toHaveText(text.done);
      await expect(card(page).getByTestId('email-recovery-close')).toHaveText(text.close);
      // No sign-in outlives the recovery's delay: no "Sign in", no confirmation box, nothing else to post.
      await expect(page.locator('a')).toHaveCount(0);
      await expect(page.getByRole('checkbox')).toHaveCount(0);
      await expect(card(page).getByRole('button', { name: text.create })).toHaveCount(0);
      await expect(page).toHaveTitle(`${text.codesTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('A cancelled sheet returns to the card with no error, sending nothing', async ({ page }) => {
      await sheetEndsWith(page, 'NotAllowedError');
      await openEnrol(page);
      const posts: string[] = [];
      page.on('request', (request) => {
        if (request.method() === 'POST') posts.push(new URL(request.url()).pathname);
      });

      await card(page).getByRole('button', { name: text.create }).click();
      await expect(card(page).getByRole('button', { name: text.create })).not.toHaveAttribute('aria-busy', 'true');
      await expect(heading(page)).toHaveText(text.enrolTitle);
      await expect(card(page).getByRole('alert')).toHaveCount(0);
      expect(posts).not.toContain('/login/api/email-recovery/passkey');
      await expectAxe(page);
    });

    test('A sheet that fails another way shows the passkey error, and Create passkey stays to try again', async ({ page }) => {
      await sheetEndsWith(page, 'InvalidStateError');
      await openEnrol(page);

      // The card shown again asks for fresh options with the same link, ready for another try.
      const again = apiPost(page, '/login/api/email-recovery/passkey/options');
      await card(page).getByRole('button', { name: text.create }).click();
      await expect(card(page).getByRole('alert')).toHaveText(text.failed);
      await expect(card(page).getByRole('button', { name: text.create })).toBeVisible();
      await expect(page).toHaveTitle(`Error: ${text.enrolTitle} – ${TENANT}`);
      expect((await again).postDataJSON()).toEqual({ token: ENROL_LINK });
      await expectAxe(page);
    });

    test('A browser with no WebAuthn is told so and offered nothing, sending nothing', async ({ page }) => {
      await page.addInitScript(() => {
        delete (window as unknown as { PublicKeyCredential?: unknown }).PublicKeyCredential;
      });
      const seen = fetches(page);
      await open(page, 'email_recovery_enrol', ENROL_LINK);
      await expect(heading(page)).toHaveText(text.enrolTitle);
      await expect(card(page)).toContainText(text.noPasskeys);
      await expect(card(page).getByRole('button')).toHaveCount(0);
      await expect(card(page).getByRole('link')).toHaveCount(0);
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);
      await expectAxe(page);
    });

    test('An unusable enrol link is Link expired with no "Send a new link"', async ({ page }) => {
      await addAuthenticator(page);
      const { options } = await openEnrol(page, UNUSABLE_LINK);
      expect(options.postDataJSON()).toEqual({ token: UNUSABLE_LINK });
      // The options asked for ahead were refused: the click asks again and shows the refusal.
      await card(page).getByRole('button', { name: text.create }).click();
      await expectLinkExpired(page);
      await expectAxe(page);
    });
  });
}
