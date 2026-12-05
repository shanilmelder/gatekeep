// Story 6.1: the Passkeys page, its one row "Offer a passkey after email verification" and its Save, in the built Admin
// Dashboard served by the built Host.Admin (admin-host.mjs) under its real CSP, from localhost as the other Tenant pages are.
// The Admin API is answered by route interception. The server's rules (the capabilities, one event per change, the 400s)
// are PasskeySettingsApiTests'; here, what the page makes of the answers.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import { watchCsp } from './csp-watch';

const SESSION = '/api/v1/deployment/session';
const CAPABILITIES = '/api/v1/deployment/capabilities';
const MY_TENANTS = '/api/v1/deployment/my-tenants';
const CSRF = 'W'.repeat(43);
const ADMIN_ID = '01900000-0000-7000-8000-000000000901';
const TENANT = `ten_${'a'.repeat(25)}a`;
const PAGE = `/tenants/${TENANT}/passkeys`;
const PASSKEYS = `/api/v1/tenants/${TENANT}/settings/passkeys`;
const LABEL = `/api/v1/tenants/${TENANT}/label`;
const TRACE = 'c'.repeat(32);

const TENANT_VIEWER = ['tenant.configuration.read', 'tenant.users.read', 'tenant.logs.read'];
const TENANT_EDITOR = [...TENANT_VIEWER, 'tenant.log_detail.read', 'tenant.applications.manage', 'tenant.settings.manage', 'tenant.connections.toggle'];

const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const problem = (route: Route, status: number, code: string) =>
  route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ code, traceId: TRACE }) });

interface State {
  capabilities: string[];
  promptOff: boolean;
  /** Replaces the save's answer: by default the server echoes what it was sent. */
  answer: ((route: Route) => Promise<void>) | null;
}

/** The Admin API, for a Viewer of a Dev Tenant with the offer on unless a test says otherwise. */
async function answerApi(page: Page, initial: Partial<State> = {}) {
  const log: string[] = [];
  const headers: Record<string, string>[] = [];
  const bodies: unknown[] = [];
  const state: State = { capabilities: TENANT_VIEWER, promptOff: false, answer: null, ...initial };
  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route) => {
      const request = route.request();
      const method = request.method();
      const pathname = new URL(request.url()).pathname;
      log.push(`${method} ${pathname}`);
      if (method !== 'GET') {
        headers.push(request.headers());
        bodies.push(request.postDataJSON());
      }
      if (pathname === SESSION) {
        return json(route, 200, {
          adminId: ADMIN_ID,
          kind: 'full',
          deploymentOwner: false,
          setupComplete: true,
          credentials: 2,
          recoveryCodeAllowed: false,
          csrfToken: CSRF,
        });
      }
      if (pathname === CAPABILITIES) return json(route, 200, { capabilities: [] });
      if (pathname === MY_TENANTS) return json(route, 200, { tenants: [{ id: TENANT, name: 'Alpha', host: 'alpha.gatekeep.test', label: 'dev' }] });
      if (pathname === `/api/v1/tenants/${TENANT}/capabilities`) return json(route, 200, { capabilities: state.capabilities });
      if (pathname === LABEL && method === 'GET') return json(route, 200, { label: 'dev', status: 'active' });
      if (pathname === PASSKEYS && method === 'GET') return json(route, 200, { promptOff: state.promptOff });
      if (pathname === PASSKEYS && method === 'PUT') {
        if (state.answer) return state.answer(route);
        state.promptOff = (bodies.at(-1) as { promptOff: boolean }).promptOff;
        return json(route, 200, { promptOff: state.promptOff });
      }
      return route.fulfill({ status: 404 });
    },
  );
  return { log, headers, bodies, state, count: (entry: string) => log.filter((line) => line === entry).length };
}

async function axe(page: Page) {
  await page.evaluate(() =>
    Promise.allSettled(
      document
        .getAnimations()
        .filter((animation) => animation.effect?.getComputedTiming().iterations !== Infinity)
        .map((animation) => animation.finished),
    ).then(() => undefined),
  );
  const result = await new AxeBuilder({ page }).analyze();
  return result.violations.map((violation) => ({ id: violation.id, targets: violation.nodes.map((node) => node.target.join(' ')) }));
}

const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const nav = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const toast = (page: Page) => page.getByTestId('toast');
const prompt = (page: Page) => page.getByTestId('passkeys-prompt');
const save = (page: Page) => page.getByTestId('passkeys-save');

test.use({ viewport: { width: 1280, height: 900 } });
watchCsp(test);

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`Passkeys in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('the page has one row, on by default, with no statistics or other settings', async ({ page }) => {
      await answerApi(page, { capabilities: TENANT_EDITOR });

      await page.goto(PAGE);

      await expect(heading(page)).toHaveText('Passkeys');
      await expect(page.getByRole('group', { name: 'Offer a passkey after email verification' })).toBeVisible();
      await expect(prompt(page)).toHaveAttribute('aria-checked', 'true');
      await expect(page.getByRole('switch')).toHaveCount(1);
      await expect(page.locator('select')).toHaveCount(0);
      await expect(page.getByTestId('passkeys-page')).not.toContainText(/enable passkeys|attestation|user verification/i);
      expect(await axe(page)).toEqual([]);
    });
  });
}

test.describe('saving', () => {
  test('an Editor turns the offer off and saves: one PUT with promptOff true, the page Tenant and CSRF, then "Changes saved"', async ({ page }) => {
    const api = await answerApi(page, { capabilities: TENANT_EDITOR });

    await page.goto(PAGE);
    await prompt(page).click();
    await save(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(prompt(page)).toHaveAttribute('aria-checked', 'false');
    expect(api.bodies).toEqual([{ promptOff: true }]);
    expect(api.count(`PUT ${PASSKEYS}`)).toBe(1);
    expect(api.headers[0]!['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.headers[0]!['x-gatekeep-tenant']).toBe(TENANT);
  });

  test('an offer turned off reads off, and turning it on saves promptOff false', async ({ page }) => {
    const api = await answerApi(page, { capabilities: TENANT_EDITOR, promptOff: true });

    await page.goto(PAGE);
    await expect(prompt(page)).toHaveAttribute('aria-checked', 'false');
    await prompt(page).click();
    await save(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    expect(api.bodies).toEqual([{ promptOff: false }]);
  });

  test('a refused save keeps the choice and says nothing was changed, with its reference', async ({ page }) => {
    await answerApi(page, { capabilities: TENANT_EDITOR, answer: (route) => problem(route, 503, 'unavailable') });

    await page.goto(PAGE);
    await prompt(page).click();
    await save(page).click();

    await expect(page.getByTestId('passkeys-save-failed')).toContainText("Couldn't save your changes. Nothing was changed.");
    await expect(page.getByTestId('passkeys-save-failed')).toContainText(TRACE);
    await expect(prompt(page)).toHaveAttribute('aria-checked', 'false');
    await expect(toast(page)).toHaveCount(0);
  });

  test('a Tenant that is not active says so', async ({ page }) => {
    await answerApi(page, { capabilities: TENANT_EDITOR, answer: (route) => problem(route, 409, 'tenant_not_active') });

    await page.goto(PAGE);
    await prompt(page).click();
    await save(page).click();

    await expect(page.getByTestId('passkeys-not-active')).toBeVisible();
  });
});

test.describe('read-only', () => {
  test('a Viewer sees the row read-only with the view-only banner and no Save', async ({ page }) => {
    const api = await answerApi(page);

    await page.goto(PAGE);

    await expect(page.getByTestId('tenant-view-only')).toHaveText('You have view-only access to this Tenant.');
    await expect(prompt(page)).toBeDisabled();
    await expect(save(page)).toHaveCount(0);
    expect(api.count(`PUT ${PASSKEYS}`)).toBe(0);
  });

  test('a read the server refuses shows the forbidden page', async ({ page }) => {
    await answerApi(page);
    await page.route(PASSKEYS, (route) => problem(route, 403, 'access_denied'));

    await page.goto(PAGE);

    await expect(page.getByTestId('passkeys-page')).toHaveCount(0);
  });
});

test.describe('sidebar', () => {
  test('Passkeys sits in the Authentication group, current on its page', async ({ page }) => {
    await answerApi(page);

    await page.goto(PAGE);

    const group = nav(page).getByRole('button', { name: 'Authentication' });
    await expect(group).toHaveAttribute('aria-expanded', 'true');
    await expect(group).toHaveAttribute('data-current', '');
    const link = nav(page).getByRole('link', { name: 'Passkeys' });
    await expect(link).toHaveAttribute('href', PAGE);
    await expect(link).toHaveAttribute('aria-current', 'page');
  });
});
