// Story 5.7: the RBAC page, the read-only matrix of one API's Permissions and the Roles holding them, in the built Admin
// Dashboard served by the built Host.Admin (admin-host.mjs) under its real CSP, from localhost. The Admin API is answered by
// route interception. The server's rules (the built-in API's 404, the matrix's rows and columns, Tenant isolation) are the
// Isolation tests' (tests/Isolation/Directory/UserRolesApiTests.cs); here, what the page makes of the answers. The path and
// choice helpers are apps/admin-dashboard/test/rbac.test.mjs's.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import { watchCsp } from './csp-watch';

const SESSION = '/api/v1/deployment/session';
const CAPABILITIES = '/api/v1/deployment/capabilities';
const MY_TENANTS = '/api/v1/deployment/my-tenants';
const CSRF = 'W'.repeat(43);
const ADMIN_ID = '01900000-0000-7000-8000-000000000907';
const TENANT = `ten_${'a'.repeat(25)}a`;
const PAGE = `/tenants/${TENANT}/rbac`;
const APIS = `/api/v1/tenants/${TENANT}/apis`;
const TRACE = 'e'.repeat(32);
const VIEW_ONLY = 'You have view-only access to this Tenant.';

const TENANT_VIEWER = ['tenant.configuration.read', 'tenant.users.read', 'tenant.logs.read'];
const TENANT_EDITOR = [...TENANT_VIEWER, 'tenant.applications.manage', 'tenant.apis.manage', 'tenant.users.manage', 'tenant.roles.manage'];

const roleId = (n: number) => `rol_${String.fromCharCode(97 + n).repeat(25)}a`;
const apiId = (n: number) => `api_${String.fromCharCode(97 + n).repeat(25)}a`;

interface Api {
  id: string;
  name: string;
  identifier: string;
  builtIn: boolean;
  rbac: boolean;
  permissions: { value: string; description: string }[];
  /** The Roles holding any of its Permissions, by name, with the values each holds. */
  roles: { id: string; name: string; values: string[] }[];
}

const MANAGEMENT: Api = {
  id: apiId(0),
  name: 'Gatekeep Management API',
  identifier: 'urn:gatekeep:management',
  builtIn: true,
  rbac: false,
  permissions: [{ value: 'users:read', description: 'Read Users' }],
  roles: [],
};
const ORDERS: Api = {
  id: apiId(1),
  name: 'Orders',
  identifier: 'https://orders.example.com',
  builtIn: false,
  rbac: true,
  permissions: [
    { value: 'orders:read', description: 'Read orders' },
    { value: 'orders:write', description: 'Write orders' },
  ],
  roles: [
    { id: roleId(2), name: 'Billing', values: ['orders:read'] },
    { id: roleId(1), name: 'Support', values: ['orders:read', 'orders:write'] },
  ],
};
const INVOICES: Api = {
  id: apiId(2),
  name: 'Invoices',
  identifier: 'https://invoices.example.com',
  builtIn: false,
  rbac: false,
  permissions: [{ value: 'invoices:write', description: 'Write invoices' }],
  roles: [],
};
const EMPTY: Api = { id: apiId(3), name: 'Empty', identifier: 'https://empty.example.com', builtIn: false, rbac: false, permissions: [], roles: [] };

const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const problem = (route: Route, status: number, code: string) =>
  route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ code, traceId: TRACE }) });

const apiResource = (api: Api) => ({
  id: api.id,
  name: api.name,
  identifier: api.identifier,
  builtIn: api.builtIn,
  offlineAccess: false,
  rbac: api.rbac,
  accessTokenLifetime: 900,
  idTokenLifetime: 900,
  refreshTokenAbsoluteLifetime: 2592000,
  refreshTokenInactivityLifetime: 604800,
  createdAt: '2026-11-14T09:00:00.000Z',
});

async function answerApi(page: Page, capabilities = TENANT_EDITOR, apis: Api[] = [MANAGEMENT, ORDERS, INVOICES, EMPTY]) {
  const log: string[] = [];
  const state: { matrixAnswer: ((route: Route) => Promise<void>) | null } = { matrixAnswer: null };
  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route) => {
      const request = route.request();
      const { pathname } = new URL(request.url());
      const method = request.method();
      log.push(`${method} ${pathname}`);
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
      if (pathname === `/api/v1/tenants/${TENANT}/capabilities`) return json(route, 200, { capabilities });
      if (method !== 'GET') return route.fulfill({ status: 405 });

      if (pathname === APIS) return json(route, 200, { apis: apis.map(apiResource), nextCursor: null });
      const matrix = new RegExp(`^${APIS}/([^/]+)/roles$`).exec(pathname);
      if (matrix) {
        if (state.matrixAnswer) return state.matrixAnswer(route);
        const found = apis.find((a) => a.id === decodeURIComponent(matrix[1]!));
        if (!found || found.builtIn) return problem(route, 404, 'not_found');
        return json(route, 200, {
          api: { id: found.id, name: found.name, identifier: found.identifier, rbac: found.rbac },
          permissions: found.permissions,
          roles: found.roles,
        });
      }
      const oneApi = new RegExp(`^${APIS}/([^/]+)$`).exec(pathname);
      if (oneApi) {
        const found = apis.find((a) => a.id === decodeURIComponent(oneApi[1]!));
        return found ? json(route, 200, { api: apiResource(found), permissions: found.permissions, grants: [] }) : problem(route, 404, 'not_found');
      }
      return route.fulfill({ status: 404 });
    },
  );
  return { log, state, count: (entry: string) => log.filter((line) => line === entry).length };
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
  // tx3 on sf2 in table heads is DESIGN.md's one recorded contrast exception, as admin-applications.spec.ts skips it.
  const everything = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
  const contrast = await new AxeBuilder({ page }).withRules(['color-contrast']).exclude('thead th').analyze();
  return [...everything.violations, ...contrast.violations].map((violation) => ({
    id: violation.id,
    targets: violation.nodes.map((node) => node.target.join(' ')),
  }));
}

const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const nav = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const select = (page: Page) => page.getByTestId('rbac-api');
const matrix = (page: Page) => page.getByTestId('rbac-matrix').getByRole('table');
const rows = (page: Page) => matrix(page).locator('tbody tr');

test.use({ viewport: { width: 1280, height: 900 } });
watchCsp(test);

test('With no API that has Permissions, "No API has permissions yet." links to APIs, and RBAC sits in User management', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, [MANAGEMENT, EMPTY]);
  await page.goto(PAGE);

  await expect(heading(page)).toHaveText('Role-based access control');
  await expect(page.getByTestId('rbac-no-apis')).toContainText('No API has permissions yet.');
  await expect(select(page)).toHaveCount(0);
  const link = nav(page).getByRole('link', { name: 'RBAC' });
  await expect(link).toHaveAttribute('href', PAGE);
  await expect(link).toHaveAttribute('aria-current', 'page');
  // The built-in Management API's detail isn't read, and no matrix is.
  expect(api.count(`GET ${APIS}/${MANAGEMENT.id}`)).toBe(0);
  expect(api.log.some((line) => line.endsWith('/roles'))).toBe(false);
  expect(await axe(page)).toEqual([]);

  await page.getByTestId('rbac-apis-link').click();
  await expect(page).toHaveURL(new RegExp(`/tenants/${TENANT}/apis$`));
});

test('The matrix shows a row per Permission and a column per Role, read-only, with the RBAC status and a link to the API', async ({ page }) => {
  await answerApi(page);
  await page.goto(PAGE);

  // Only APIs that aren't built in and have a Permission, by name; the first is shown.
  await expect(select(page).locator('option')).toHaveText(['Invoices', 'Orders']);
  await expect(select(page)).toHaveValue(INVOICES.id);
  // The default is written into the URL, replacing the entry rather than adding one.
  await expect(page).toHaveURL(new RegExp(`${PAGE}\\?api=${INVOICES.id}$`));
  await expect(page.getByTestId('rbac-status')).toHaveText('RBAC is off for this API: its tokens carry no permissions.');
  await expect(page.getByTestId('rbac-no-roles')).toHaveText('No role holds these permissions yet.');

  await select(page).selectOption({ label: 'Orders' });
  await expect(page).toHaveURL(new RegExp(`${PAGE}\\?api=${ORDERS.id}$`));
  await expect(page.getByTestId('rbac-status')).toHaveText('RBAC is on for this API.');
  await expect(matrix(page).getByRole('columnheader')).toHaveText(['Permission', 'Billing', 'Support']);
  await expect(page.getByTestId('rbac-permission')).toHaveText(['orders:read', 'orders:write']);
  await expect(rows(page).nth(0).getByTestId('rbac-cell')).toHaveText(['✓', '✓']);
  await expect(rows(page).nth(1).getByTestId('rbac-cell')).toHaveText(['—', '✓']);
  await expect(page.getByTestId('rbac-api-settings')).toHaveAttribute('href', `/tenants/${TENANT}/apis/${ORDERS.id}`);
  // Read-only: no button, input or checkbox in the matrix.
  await expect(page.getByTestId('rbac-matrix').getByRole('button')).toHaveCount(0);
  await expect(page.getByTestId('rbac-matrix').getByRole('checkbox')).toHaveCount(0);
  expect(await axe(page)).toEqual([]);

  // The URL is the choice: a reload opens on it, and Back returns to the first.
  await page.reload();
  await expect(select(page)).toHaveValue(ORDERS.id);
  await expect(page.getByTestId('rbac-permission')).toHaveText(['orders:read', 'orders:write']);
  await page.goBack();
  await expect(select(page)).toHaveValue(INVOICES.id);

  await page.goForward();
  await page.getByTestId('rbac-api-settings').click();
  await expect(page).toHaveURL(new RegExp(`/tenants/${TENANT}/apis/${ORDERS.id}$`));
});

test('A Viewer sees the matrix under the view-only banner', async ({ page }) => {
  await answerApi(page, TENANT_VIEWER);
  await page.goto(`${PAGE}?api=${ORDERS.id}`);

  await expect(page.getByTestId('tenant-view-only')).toHaveText(VIEW_ONLY);
  await expect(page.getByTestId('rbac-permission')).toHaveText(['orders:read', 'orders:write']);
  await expect(page.getByTestId('rbac-matrix').getByRole('button')).toHaveCount(0);
  expect(await axe(page)).toEqual([]);
});

test('An API the URL names that is unknown is "This no longer exists.", and a failure is a banner with Retry', async ({ page }) => {
  const api = await answerApi(page);
  await page.goto(`${PAGE}?api=${MANAGEMENT.id}`);

  await expect(page.getByTestId('rbac-not-found')).toContainText('This no longer exists.');
  // Another choice still shows its matrix.
  await select(page).selectOption({ label: 'Orders' });
  await expect(page.getByTestId('rbac-permission')).toHaveText(['orders:read', 'orders:write']);

  api.state.matrixAnswer = (route) => problem(route, 503, 'unavailable');
  await select(page).selectOption({ label: 'Invoices' });
  const failed = page.getByTestId('rbac-load-failed');
  await expect(failed).toContainText("We couldn't load this page.");
  await expect(failed).toContainText(TRACE);

  api.state.matrixAnswer = null;
  await failed.getByRole('button', { name: 'Retry' }).click();
  await expect(page.getByTestId('rbac-permission')).toHaveText(['invoices:write']);
});

test('A refused read is the forbidden page', async ({ page }) => {
  await answerApi(page);
  // Registered last, so it answers the APIs list before the mock does.
  await page.route((url) => url.pathname === APIS, (route) => problem(route, 403, 'access_denied'));
  await page.goto(PAGE);

  await expect(page.getByTestId('forbidden')).toBeVisible();
  await expect(page.getByTestId('forbidden-reference')).toContainText(TRACE);
  await expect(page.getByTestId('rbac-page')).toHaveCount(0);
});

test('A refused matrix read is the forbidden page, as on the Role pages', async ({ page }) => {
  const api = await answerApi(page);
  api.state.matrixAnswer = (route) => problem(route, 403, 'access_denied');
  await page.goto(`${PAGE}?api=${ORDERS.id}`);

  await expect(page.getByTestId('forbidden')).toBeVisible();
  await expect(page.getByTestId('forbidden-reference')).toContainText(TRACE);
  await expect(page.getByTestId('rbac-page')).toHaveCount(0);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`axe finds no violations, ${scheme}`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await answerApi(page);
    await page.goto(`${PAGE}?api=${ORDERS.id}`);
    await expect(page.getByTestId('rbac-permission')).toHaveText(['orders:read', 'orders:write']);
    expect(await axe(page)).toEqual([]);
  });
}
