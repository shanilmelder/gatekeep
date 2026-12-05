// Story 6.2: "Save your recovery codes" after a first Passkey, on the built Hosted Login bundle served as Host.Hosted serves it
// (hosted-step-server.mjs), its requests stubbed as Host.Hosted answers them: the codes fetched as the step shows (the step
// itself holds none) and listed in order, Copy (one code per line), Download .txt and its file name, Continue while unticked
// showing the message and sending nothing, Continue once ticked confirming and following the redirect, and the codes dropped
// on pagehide, so Back after Continue never shows them again; a reveal that fails, or answers a malformed set, shows Generic
// error with nothing left to confirm. Each in light and dark, with axe and the CSP watch. Expected text comes from the
// catalogue's defaults.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { readFile } from 'node:fs/promises';
import { watchCsp } from './csp-watch';

watchCsp(test);

/** The catalogue's defaults (packages/ui/src/messages.tsx) the step shows. */
const text = {
  title: 'Save your recovery codes',
  body: "If you lose your device, each code works once. We won't show them again.",
  list: 'Recovery codes',
  copy: 'Copy recovery codes',
  download: 'Download .txt',
  saved: "I've saved these codes somewhere safe",
  unsaved: "Confirm you've saved your codes.",
  continue: 'Continue',
  genericErrorTitle: 'Something went wrong',
};

/** The harness's values (hosted-step-server.mjs). */
const TENANT = 'Northwind';
const RECOVERY_CSRF = 'fixture-csrf-recovery-codes';
const CODES = ['0A1B-2C3D', '4E5F-6G7H', '8J9K-MNPQ', 'RSTV-WXYZ', 'Z9Y8-X7W6', 'V5T4-S3R2', 'Q1P0-NMKJ', 'HGFE-DCBA'];

const card = (page: Page) => page.locator('[data-hosted-card]');
const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const list = (page: Page) => page.getByRole('list', { name: text.list });
const isApi = (pathname: string) => (request: { method(): string; url(): string }) =>
  request.method() === 'POST' && new URL(request.url()).pathname === pathname;

/** The step opened with every POST it sends logged from the start, once its codes have arrived. */
async function open(page: Page) {
  const posted: string[] = [];
  page.on('request', (request) => {
    if (request.method() === 'POST') posted.push(new URL(request.url()).pathname);
  });
  const revealed = page.waitForResponse((response) => isApi('/login/api/recovery-codes')(response.request()));
  const response = await page.goto('/login/?fixture=recovery_codes');
  await expect(card(page)).toBeVisible();
  const reveal = await revealed;
  await expect(list(page).getByRole('listitem')).toHaveCount(CODES.length);
  await page.evaluate(() => document.fonts.ready);
  return { response: response!, posted, reveal };
}

async function expectAxe(page: Page) {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().map((animation) => animation.finished)));
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations.map((violation) => ({ id: violation.id, nodes: violation.nodes.map((node) => node.target) }))).toEqual([]);
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`Save your recovery codes in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The step holds no code; the codes are fetched as it shows and listed in order, with focus on its heading', async ({ page }) => {
      const { response, reveal } = await open(page);
      expect(response.status()).toBe(200);
      expect(await response.text()).not.toContain(CODES[0]!);
      expect(reveal.request().postDataJSON()).toEqual({ stepVersion: 6 });
      expect(reveal.request().headers()['x-gatekeep-csrf']).toBe(RECOVERY_CSRF);

      await expect(heading(page)).toHaveText(text.title);
      await expect(card(page)).toContainText(text.body);
      await expect(list(page).getByRole('listitem')).toHaveText(CODES);
      await expect(page.getByRole('checkbox', { name: text.saved })).not.toBeChecked();
      await expect(page.getByRole('button', { name: text.continue })).toBeVisible();
      await expect(page).toHaveTitle(`${text.title} – ${TENANT}`);
      await expect(heading(page)).toBeFocused();
      await expectAxe(page);
    });

    test('Copy puts the codes on the clipboard, one per line', async ({ page, context }) => {
      await context.grantPermissions(['clipboard-read', 'clipboard-write']);
      await open(page);

      await page.getByRole('button', { name: text.copy }).click();

      expect(await page.evaluate(() => navigator.clipboard.readText())).toBe(CODES.join('\n'));
    });

    test('Download .txt saves the codes as {tenant}-recovery-codes.txt', async ({ page }) => {
      await open(page);

      const downloading = page.waitForEvent('download');
      await page.getByRole('button', { name: text.download }).click();
      const download = await downloading;

      expect(download.suggestedFilename()).toBe(`${TENANT}-recovery-codes.txt`);
      expect((await readFile((await download.path())!, 'utf8')).trim().split('\n')).toEqual(CODES);
    });

    test('Continue while unticked shows the message, marks the box, and sends nothing; ticking it clears the message', async ({ page }) => {
      const { posted } = await open(page);
      const before = posted.length;

      await page.getByRole('button', { name: text.continue }).click();

      await expect(card(page).getByText(text.unsaved)).toBeVisible();
      await expect(page.getByRole('checkbox', { name: text.saved })).toHaveAttribute('aria-invalid', 'true');
      await expect(page).toHaveTitle(`Error: ${text.title} – ${TENANT}`);
      expect(posted.slice(before)).toEqual([]);
      await expectAxe(page);

      await page.getByRole('checkbox', { name: text.saved }).check();
      await expect(card(page).getByText(text.unsaved)).toHaveCount(0);
    });

    test('Continue once ticked confirms the codes and follows the redirect', async ({ page }) => {
      await open(page);
      await page.getByRole('checkbox', { name: text.saved }).check();

      const confirmed = page.waitForRequest(isApi('/login/api/recovery-codes/confirm'));
      await page.getByRole('button', { name: text.continue }).click();
      const request = await confirmed;

      expect(request.postDataJSON()).toEqual({ stepVersion: 6, saved: true });
      expect(request.headers()['x-gatekeep-csrf']).toBe(RECOVERY_CSRF);
      await page.waitForURL(/fixture=generic_error/);
    });

    for (const fixture of ['recovery_codes_reveal_failing', 'recovery_codes_reveal_malformed']) {
      test(`A reveal that ${fixture.endsWith('failing') ? 'fails' : 'answers a malformed set'} shows Generic error with nothing to confirm`, async ({ page }) => {
        const revealed = page.waitForResponse((response) => isApi('/login/api/recovery-codes')(response.request()));
        await page.goto(`/login/?fixture=${fixture}`);
        await revealed;

        await expect(heading(page)).toHaveText(text.genericErrorTitle);
        await expect(list(page)).toHaveCount(0);
        await expect(page.getByRole('checkbox', { name: text.saved })).toHaveCount(0);
        await expect(page.getByRole('button', { name: text.continue })).toHaveCount(0);
        await expect(page.getByText(CODES[0]!)).toHaveCount(0);
        await expectAxe(page);
      });
    }

    test('The codes are dropped on pagehide, so a page restored by Back shows none of them', async ({ page }) => {
      await open(page);

      await page.evaluate(() => dispatchEvent(new PageTransitionEvent('pagehide', { persisted: true })));

      await expect(list(page)).toHaveCount(0);
      await expect(page.getByText(CODES[0]!)).toHaveCount(0);
      // Nothing can be confirmed unseen.
      await expect(page.getByRole('checkbox', { name: text.saved })).toBeDisabled();
      await expect(page.getByRole('button', { name: text.continue })).toBeDisabled();
    });
  });
}
