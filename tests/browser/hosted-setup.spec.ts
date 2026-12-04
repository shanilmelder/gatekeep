// Story 5.3: an Admin-created User's setup link on the built Hosted Login bundle served as Host.Hosted serves it
// (hosted-step-server.mjs), its request stubbed as Host.Hosted answers it: Set password, opened at /login/verify-email as
// the verification email's link is, with its setup copy and the User's email shown, the confirmation's mismatch and a
// named rule, Password changed's setup copy "Password set" and "You can now sign in.", and an unusable setup link's Link
// expired, which offers no "Send a new link". Each in light and dark, with axe and the CSP watch. Expected text comes from
// the catalogue's defaults.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { watchCsp } from './csp-watch';

watchCsp(test);

/** The catalogue's defaults (packages/ui/src/messages.tsx) these steps show. */
const text = {
  setTitle: 'Set your password',
  setFor: 'For invited@example.com',
  submit: 'Set password',
  resetTitle: 'Choose a new password',
  resetSubmit: 'Reset password',
  newLabel: 'New password',
  confirmLabel: 'Confirm password',
  mismatch: "Passwords don't match.",
  classesError: 'Use 3 of: lower case, upper case, number, special character.',
  setDoneTitle: 'Password set',
  setDoneBody: 'You can now sign in.',
  changedTitle: 'Password changed',
  changedBody: "You've been signed out everywhere for your security.",
  close: 'You can close this page.',
  linkExpiredTitle: 'This link has expired or was already used.',
  sendNew: 'Send a new link',
  good: 'Password strength: Good',
  notStrongEnough: 'Password strength: Not strong enough',
};

/** The harness's values (hosted-step-server.mjs). */
const SETUP_CSRF = 'fixture-setup-csrf-token';
const SETUP_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC';
const USED_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD';
const EMAIL = 'invited@example.com';
const NEW_PASSWORD = 'Fresh-Lantern-4orbit';
const TENANT = 'Northwind';

const card = (page: Page) => page.locator('[data-hosted-card]');
const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const newPassword = (page: Page) => page.getByLabel(text.newLabel, { exact: true });
const confirmPassword = (page: Page) => page.getByLabel(text.confirmLabel, { exact: true });

/** Opens a step page at the verification email's own path, /login/verify-email, as the setup link does. */
async function open(page: Page, fixture: string, token: string | null = SETUP_LINK) {
  const query = token === null ? '' : `&token=${encodeURIComponent(token)}`;
  const response = await page.goto(`/login/verify-email?fixture=${fixture}${query}`);
  await expect(card(page)).toBeVisible();
  await page.evaluate(() => document.fonts.ready);
  return response!;
}

/** Waits for one Hosted Login API post, and returns it. */
const apiPost = (page: Page, path: string) =>
  page.waitForRequest((request) => request.method() === 'POST' && new URL(request.url()).pathname === path);

async function expectAxe(page: Page) {
  await page.evaluate(() => Promise.allSettled(document.getAnimations().map((animation) => animation.finished)));
  const results = await new AxeBuilder({ page }).analyze();
  expect(results.violations.map((violation) => ({ id: violation.id, nodes: violation.nodes.map((node) => node.target) }))).toEqual([]);
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`Account setup in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('Set password: the setup copy, the User\'s email shown, the meter, and the link gone from the address bar', async ({ page }) => {
      const response = await open(page, 'set_password');
      expect(response.status()).toBe(200);
      await expect.poll(() => new URL(page.url()).search).toBe('');
      expect(new URL(page.url()).pathname).toBe('/login/verify-email');

      await expect(heading(page)).toHaveText(text.setTitle);
      await expect(heading(page)).toBeFocused();
      await expect(page).toHaveTitle(`${text.setTitle} – ${TENANT}`);
      await expect(card(page)).toContainText(text.setFor);
      await expect(card(page).getByRole('button', { name: text.submit, exact: true })).toBeVisible();
      await expect(card(page)).not.toContainText(text.resetTitle);
      await expect(card(page).getByRole('button', { name: text.resetSubmit })).toHaveCount(0);
      for (const field of [newPassword(page), confirmPassword(page)]) {
        await expect(field).toHaveAttribute('type', 'password');
        await expect(field).toHaveAttribute('autocomplete', 'new-password');
      }

      // The email in the hidden read-only username field too, for password managers.
      const username = page.getByTestId('password-field-username');
      await expect(username).toHaveAttribute('autocomplete', 'username');
      await expect(username).toHaveAttribute('readonly', '');
      await expect(username).toHaveValue(EMAIL);

      const meter = page.getByTestId('strength-meter');
      await expect(meter).toContainText(text.notStrongEnough);
      await newPassword(page).fill(NEW_PASSWORD);
      await expect(meter).toContainText(text.good);
      await expect(page.locator('a')).toHaveCount(0);

      await page.setViewportSize({ width: 320, height: 720 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
      await expectAxe(page);
    });

    test('Set password: a confirmation that differs is refused in the browser, under Confirm, with no request', async ({ page }) => {
      await open(page, 'set_password');
      const posts: string[] = [];
      page.on('request', (request) => {
        if (request.method() === 'POST') posts.push(new URL(request.url()).pathname);
      });
      await newPassword(page).fill(NEW_PASSWORD);
      await confirmPassword(page).fill(`${NEW_PASSWORD}x`);
      await card(page).getByRole('button', { name: text.submit, exact: true }).click();

      await expect(card(page)).toContainText(text.mismatch);
      await expect(confirmPassword(page)).toHaveAttribute('aria-invalid', 'true');
      await expect(confirmPassword(page)).toBeFocused();
      await expect(page).toHaveTitle(`Error: ${text.setTitle} – ${TENANT}`);
      await expect(heading(page)).toHaveText(text.setTitle);
      expect(posts).toEqual([]);
      await expectAxe(page);
    });

    test('Set password: a refused rule is named under New password, focused, the typing kept', async ({ page }) => {
      await open(page, 'set_password');
      await newPassword(page).fill('aaaaaaaaaaaa');
      await confirmPassword(page).fill('aaaaaaaaaaaa');
      const posted = apiPost(page, '/login/api/setup/complete');
      await card(page).getByRole('button', { name: text.submit, exact: true }).click();
      const request = await posted;

      expect(request.headers()['x-gatekeep-csrf']).toBe(SETUP_CSRF);
      expect(request.postDataJSON()).toEqual({ token: SETUP_LINK, password: 'aaaaaaaaaaaa', confirm: 'aaaaaaaaaaaa' });
      await expect(card(page)).toContainText(text.classesError);
      await expect(heading(page)).toHaveText(text.setTitle);
      await expect(newPassword(page)).toHaveAttribute('aria-invalid', 'true');
      await expect(newPassword(page)).toBeFocused();
      await expect(newPassword(page)).toHaveValue('aaaaaaaaaaaa');
      await expect(confirmPassword(page)).toHaveValue('aaaaaaaaaaaa');
      await expect(page).toHaveTitle(`Error: ${text.setTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('Set password with a good password shows "Password set", never a reset\'s copy, and signs no one in', async ({ page }) => {
      await open(page, 'set_password');
      await newPassword(page).fill(NEW_PASSWORD);
      await confirmPassword(page).fill(NEW_PASSWORD);
      const posted = apiPost(page, '/login/api/setup/complete');
      await confirmPassword(page).press('Enter');
      expect((await posted).postDataJSON()).toEqual({ token: SETUP_LINK, password: NEW_PASSWORD, confirm: NEW_PASSWORD });

      await expect(heading(page)).toHaveText(text.setDoneTitle);
      await expect(heading(page)).toBeFocused();
      await expect(card(page)).toContainText(text.setDoneBody);
      await expect(card(page)).not.toContainText(text.changedTitle);
      await expect(card(page)).not.toContainText(text.changedBody);
      await expect(card(page)).toContainText(text.close);
      await expect(page.locator('a')).toHaveCount(0);
      await expect(page).toHaveTitle(`${text.setDoneTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('An unusable setup link opens Link expired with no "Send a new link"', async ({ page }) => {
      await open(page, 'setup_link_expired');
      await expect(heading(page)).toHaveText(text.linkExpiredTitle);
      await expect.poll(() => new URL(page.url()).search).toBe('');
      await expect(card(page).getByRole('button', { name: text.sendNew })).toHaveCount(0);
      await expect(card(page).getByRole('button')).toHaveCount(0);
      await expectAxe(page);
    });

    test('A setup link used since the page opened answers Link expired with no "Send a new link"', async ({ page }) => {
      await open(page, 'set_password', USED_LINK);
      await newPassword(page).fill(NEW_PASSWORD);
      await confirmPassword(page).fill(NEW_PASSWORD);
      const posted = apiPost(page, '/login/api/setup/complete');
      await card(page).getByRole('button', { name: text.submit, exact: true }).click();
      expect((await posted).postDataJSON()).toEqual({ token: USED_LINK, password: NEW_PASSWORD, confirm: NEW_PASSWORD });

      await expect(heading(page)).toHaveText(text.linkExpiredTitle);
      await expect(card(page).getByRole('button')).toHaveCount(0);
      await expect(newPassword(page)).toHaveCount(0);
      await expectAxe(page);
    });
  });
}
