// Story 5.4: Blocked account on the built Hosted Login bundle served as Host.Hosted serves it (hosted-step-server.mjs), its
// request stubbed as Host.Hosted answers it: shown only after a blocked User's correct password, with the ⊘ blocked status
// icon, "Your account is blocked" and who to contact, naming the Tenant, and no button, link or other action: no retry, no
// unblock and no "Contact support". A wrong password still gets the uniform "Incorrect email or password.". Each in light
// and dark, with axe and the CSP watch. Expected text comes from the catalogue's defaults.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page } from '@playwright/test';
import { watchCsp } from './csp-watch';

watchCsp(test);

/** The catalogue's defaults (packages/ui/src/messages.tsx) these steps show. */
const text = {
  blockedTitle: 'Your account is blocked',
  blockedBody: 'An administrator has suspended access. Contact your Northwind admin or support for help.',
  passwordTitle: 'Enter your password',
  passwordLabel: 'Password',
  logIn: 'Log in',
  incorrect: 'Incorrect email or password.',
};

/** The harness's values (hosted-step-server.mjs). */
const BLOCKED_PASSWORD = 'Blocked-Horse-7battery';
const TENANT = 'Northwind';

const card = (page: Page) => page.locator('[data-hosted-card]');
const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const passwordField = (page: Page) => page.getByLabel(text.passwordLabel, { exact: true });

async function open(page: Page, fixture: string) {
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

/** Blocked account's whole card: the icon, the copy, and no action of any kind. */
async function expectBlocked(page: Page) {
  await expect(heading(page)).toHaveText(text.blockedTitle);
  await expect(heading(page)).toBeFocused();
  await expect(page).toHaveTitle(`${text.blockedTitle} – ${TENANT}`);
  await expect(card(page)).toContainText(text.blockedBody);
  await expect(card(page).locator('[data-status="blocked"]')).toHaveText('⊘');
  await expect(card(page).getByRole('button')).toHaveCount(0);
  await expect(card(page).getByRole('link')).toHaveCount(0);
  await expect(card(page).locator('input, form')).toHaveCount(0);
  await expect(card(page)).not.toContainText(/unblock|try again|contact support/i);
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`Blocked account in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The page: the blocked icon, the copy naming the Tenant, and no action', async ({ page }) => {
      const response = await open(page, 'blocked');
      expect(response.status()).toBe(200);

      await expectBlocked(page);
      await expectAxe(page);
    });

    test("A blocked User's correct password shows Blocked account, with the password gone", async ({ page }) => {
      await open(page, 'password');
      await passwordField(page).fill(BLOCKED_PASSWORD);
      const posted = page.waitForRequest((request) => request.method() === 'POST' && new URL(request.url()).pathname === '/login/api/password');
      await card(page).getByRole('button', { name: text.logIn }).click();
      expect((await posted).postDataJSON()).toMatchObject({ password: BLOCKED_PASSWORD });

      await expectBlocked(page);
      await expect(page.getByText(BLOCKED_PASSWORD)).toHaveCount(0);
      await expectAxe(page);
    });

    test('A wrong password stays the uniform failure: Blocked account is never shown before the password is right', async ({ page }) => {
      await open(page, 'password');
      await passwordField(page).fill('Not-The-Password-1');
      await card(page).getByRole('button', { name: text.logIn }).click();

      await expect(heading(page)).toHaveText(text.passwordTitle);
      await expect(card(page)).toContainText(text.incorrect);
      await expect(card(page)).not.toContainText(text.blockedTitle);
    });
  });
}
