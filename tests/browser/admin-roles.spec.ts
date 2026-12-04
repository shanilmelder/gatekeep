// Story 5.6: the Roles list, Create role and a Role's page with its Details, Permissions and Delete role, in the built
// Admin Dashboard served by the built Host.Admin (admin-host.mjs) under its real CSP, from localhost. The Admin API is
// answered by route interception. The server's rules (capabilities, the name rules, the built-in API's refusal, the
// Tenant-only Permissions) are the Isolation tests' (tests/Isolation/Directory/RolesApiTests.cs); here, what the pages
// make of the answers.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import { watchCsp } from './csp-watch';

const SESSION = '/api/v1/deployment/session';
const CAPABILITIES = '/api/v1/deployment/capabilities';
const MY_TENANTS = '/api/v1/deployment/my-tenants';
const CSRF = 'W'.repeat(43);
const ADMIN_ID = '01900000-0000-7000-8000-000000000901';
const TENANT = `ten_${'a'.repeat(25)}a`;
const PAGE = `/tenants/${TENANT}/roles`;
const LIST = `/api/v1/tenants/${TENANT}/roles`;
const APIS = `/api/v1/tenants/${TENANT}/apis`;
const TRACE = 'c'.repeat(32);

const TENANT_VIEWER = ['tenant.configuration.read', 'tenant.users.read', 'tenant.logs.read'];
const TENANT_EDITOR = [...TENANT_VIEWER, 'tenant.applications.manage', 'tenant.apis.manage', 'tenant.users.manage', 'tenant.roles.manage'];

const roleId = (n: number) => `rol_${String.fromCharCode(97 + n).repeat(25)}a`;
const apiId = (n: number) => `api_${String.fromCharCode(97 + n).repeat(25)}a`;

interface Role {
  id: string;
  name: string;
  description: string;
  createdAt: string;
}

interface Api {
  id: string;
  name: string;
  identifier: string;
  builtIn: boolean;
  permissions: { value: string; description: string }[];
}

interface Held {
  api: string;
  value: string;
}

const role = (n: number, name: string, description = ''): Role => ({ id: roleId(n), name, description, createdAt: '2026-12-01T09:00:00.000Z' });

const SUPPORT = role(1, 'Support', 'Answers tickets');

/** The second page's cursor: opaque, with characters that must be encoded. */
const NEXT_CURSOR = 'b3BhcXVl/next+page=';

const MANAGEMENT: Api = {
  id: apiId(0),
  name: 'Gatekeep Management API',
  identifier: 'urn:gatekeep:management',
  builtIn: true,
  permissions: [{ value: 'users:read', description: '' }],
};
const ORDERS: Api = {
  id: apiId(1),
  name: 'Orders',
  identifier: 'https://orders.example.com',
  builtIn: false,
  permissions: [
    { value: 'orders:read', description: 'Read orders' },
    { value: 'orders:write', description: 'Write orders' },
  ],
};
const EMPTY: Api = { id: apiId(2), name: 'Empty', identifier: 'https://empty.example.com', builtIn: false, permissions: [] };

const json = (route: Route, status: number, body: unknown, headers: Record<string, string> = {}) =>
  route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body), headers });
const problem = (route: Route, status: number, code: string, errors?: unknown[]) =>
  route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ code, traceId: TRACE, ...(errors ? { errors } : {}) }) });

const apiResource = (api: Api) => ({
  id: api.id,
  name: api.name,
  identifier: api.identifier,
  builtIn: api.builtIn,
  offlineAccess: false,
  rbac: false,
  accessTokenLifetime: 900,
  idTokenLifetime: 900,
  refreshTokenAbsoluteLifetime: 2592000,
  refreshTokenInactivityLifetime: 604800,
  createdAt: '2026-11-14T09:00:00.000Z',
});

async function answerApi(
  page: Page,
  capabilities = TENANT_EDITOR,
  options: { roles?: Role[]; held?: Record<string, Held[]>; apis?: Api[] } = {},
) {
  const log: string[] = [];
  // Each Roles list read's query string, as sent.
  const listQueries: string[] = [];
  // Answers the next Add permission POSTs get instead of the mock's own, first in first out.
  const forcedAdds: { status: number; code: string; errors?: unknown[] }[] = [];
  const writes: { method: string; path: string; body: unknown; headers: Record<string, string> }[] = [];
  const roles: Role[] = [...(options.roles ?? [])];
  const held: Record<string, Held[]> = Object.fromEntries(roles.map((r) => [r.id, [...(options.held?.[r.id] ?? [])]]));
  const apis = options.apis ?? [MANAGEMENT, ORDERS, EMPTY];
  const summary = (r: Role) => ({ ...r, permissionCount: (held[r.id] ?? []).length });
  const detail = (r: Role) => ({
    role: summary(r),
    permissions: (held[r.id] ?? [])
      .map((h) => {
        const api = apis.find((a) => a.id === h.api)!;
        const permission = api.permissions.find((p) => p.value === h.value)!;
        return { api: { id: api.id, name: api.name, identifier: api.identifier }, value: h.value, description: permission.description };
      })
      .sort((a, b) => a.api.name.localeCompare(b.api.name) || a.value.localeCompare(b.value)),
  });
  const taken = (name: string, except?: string) => roles.some((r) => r.id !== except && r.name.toLowerCase() === name.trim().toLowerCase());

  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route) => {
      const request = route.request();
      const url = new URL(request.url());
      const { pathname } = url;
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
      if (method !== 'GET') writes.push({ method, path: pathname, body: request.postDataJSON(), headers: request.headers() });

      if (pathname === APIS && method === 'GET') return json(route, 200, { apis: apis.map(apiResource), nextCursor: null });
      const oneApi = new RegExp(`^${APIS}/([^/]+)$`).exec(pathname);
      if (oneApi && method === 'GET') {
        const found = apis.find((a) => a.id === decodeURIComponent(oneApi[1]!));
        return found ? json(route, 200, { api: apiResource(found), permissions: found.permissions, grants: [] }) : problem(route, 404, 'not_found');
      }

      if (pathname === LIST && method === 'GET') {
        listQueries.push(url.search);
        const sorted = [...roles].sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()));
        // 50 a page; the cursor is opaque, so the next page's is any string the page passes back verbatim.
        const cursor = url.searchParams.get('cursor');
        if (cursor === null) return json(route, 200, { roles: sorted.slice(0, 50).map(summary), nextCursor: sorted.length > 50 ? NEXT_CURSOR : null });
        if (cursor === NEXT_CURSOR) return json(route, 200, { roles: sorted.slice(50).map(summary), nextCursor: null });
        return problem(route, 400, 'invalid_request');
      }
      if (pathname === LIST && method === 'POST') {
        const { name, description } = request.postDataJSON() as { name: string; description?: string };
        if (taken(name)) return problem(route, 409, 'role_name_taken');
        const created = role(9, name.trim(), description?.trim() ?? '');
        roles.push(created);
        held[created.id] = [];
        return json(route, 201, detail(created), { Location: `${LIST}/${created.id}` });
      }
      const added = new RegExp(`^${LIST}/([^/]+)/permissions$`).exec(pathname);
      if (added && method === 'POST') {
        const id = decodeURIComponent(added[1]!);
        const body = request.postDataJSON() as Held;
        const forced = forcedAdds.shift();
        if (forced) return problem(route, forced.status, forced.code, forced.errors);
        const api = apis.find((a) => a.id === body.api);
        if (api?.builtIn) return problem(route, 409, 'api_built_in');
        if (!api) return problem(route, 400, 'role_invalid', [{ field: 'api', index: null, reason: 'permission_unknown' }]);
        if (!api.permissions.some((p) => p.value === body.value))
          return problem(route, 400, 'role_invalid', [{ field: 'value', index: null, reason: 'permission_unknown' }]);
        const list = held[id]!;
        if (list.some((h) => h.api === body.api && h.value === body.value)) return problem(route, 409, 'role_permission_taken');
        list.push({ api: body.api, value: body.value });
        return route.fulfill({ status: 204 });
      }
      const removed = new RegExp(`^${LIST}/([^/]+)/permissions/([^/]+)/([^/]+)$`).exec(pathname);
      if (removed && method === 'DELETE') {
        const id = decodeURIComponent(removed[1]!);
        const api = decodeURIComponent(removed[2]!);
        const value = decodeURIComponent(removed[3]!);
        const before = held[id] ?? [];
        held[id] = before.filter((h) => h.api !== api || h.value !== value);
        return held[id]!.length < before.length ? route.fulfill({ status: 204 }) : problem(route, 404, 'not_found');
      }
      const one = new RegExp(`^${LIST}/([^/]+)$`).exec(pathname);
      if (one) {
        const index = roles.findIndex((r) => r.id === decodeURIComponent(one[1]!));
        if (index < 0) return problem(route, 404, 'not_found');
        if (method === 'GET') return json(route, 200, detail(roles[index]!));
        if (method === 'PATCH') {
          const body = request.postDataJSON() as { name?: string; description?: string };
          if (body.name !== undefined && taken(body.name, roles[index]!.id)) return problem(route, 409, 'role_name_taken');
          roles[index] = {
            ...roles[index]!,
            ...(body.name !== undefined ? { name: body.name.trim() } : {}),
            ...(body.description !== undefined ? { description: body.description.trim() } : {}),
          };
          return json(route, 200, detail(roles[index]!));
        }
        if (method === 'DELETE') {
          const [gone] = roles.splice(index, 1);
          delete held[gone!.id];
          return route.fulfill({ status: 204 });
        }
      }
      return route.fulfill({ status: 404 });
    },
  );
  return { log, writes, roles, held, listQueries, forcedAdds, count: (entry: string) => log.filter((line) => line === entry).length };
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
const table = (page: Page) => page.getByTestId('roles').getByRole('table');
const createModal = (page: Page) => page.getByRole('dialog', { name: 'Create role' });
const addModal = (page: Page) => page.getByRole('dialog', { name: 'Add permission' });
const toast = (page: Page) => page.getByTestId('toast');
const permissions = (page: Page) => page.getByTestId('role-permissions');

async function pickAction(page: Page, name: string) {
  await page.getByTestId('role-actions').getByRole('button', { name: 'Actions' }).click();
  await page.getByRole('menuitem', { name }).click();
}

test.use({ viewport: { width: 1280, height: 900 } });
watchCsp(test);

test('With no Role the page says "No roles yet" with Create role, and Roles sits in the User management group', async ({ page }) => {
  const api = await answerApi(page);
  await page.goto(PAGE);

  await expect(heading(page)).toHaveText('Roles');
  await expect(page.getByText('Bundles of API permissions you assign to users.')).toBeVisible();
  await expect(page.getByTestId('tenant-view-only')).toHaveCount(0);
  await expect(page.getByTestId('roles')).toContainText('No roles yet');
  await expect(page.getByTestId('roles').getByRole('button', { name: 'Create role' })).toBeVisible();
  await expect(page.getByTestId('roles-create')).toBeVisible();

  const link = nav(page).getByRole('link', { name: 'Roles' });
  await expect(link).toHaveAttribute('href', PAGE);
  await expect(link).toHaveAttribute('aria-current', 'page');
  expect(api.count(`GET ${LIST}`)).toBe(1);
});

test('The list shows Role, Description and the Permission count, and a row opens the Role', async ({ page }) => {
  await answerApi(page, TENANT_EDITOR, {
    roles: [SUPPORT, role(2, 'billing', 'Pays invoices')],
    held: { [SUPPORT.id]: [{ api: ORDERS.id, value: 'orders:read' }] },
  });
  await page.goto(PAGE);

  await expect(table(page).getByRole('columnheader')).toHaveText(['Role', 'Description', 'Permissions']);
  await expect(page.getByTestId('role-name')).toHaveText(['billing', 'Support']);
  await expect(page.getByTestId('role-description')).toHaveText(['Pays invoices', 'Answers tickets']);
  await expect(page.getByTestId('role-permission-count')).toHaveText(['0', '1']);

  await page.getByTestId('role-name').nth(1).click();
  await expect(page).toHaveURL(new RegExp(`${PAGE}/${SUPPORT.id}$`));
  await expect(page.getByTestId('role-title')).toHaveText('Support');
});

test('Create role refuses a duplicate name inline, then opens the new Role with a toast', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT] });
  await page.goto(PAGE);

  await page.getByTestId('roles-create').click();
  await expect(createModal(page)).toBeVisible();
  await createModal(page).getByLabel('Name').fill('support ');
  await page.getByTestId('create-role-submit').click();
  await expect(createModal(page)).toContainText('A role with this name already exists.');
  await expect(createModal(page).getByLabel('Name')).toBeFocused();

  // The browser's own check: an empty name is refused before anything is sent.
  await createModal(page).getByLabel('Name').fill('   ');
  await page.getByTestId('create-role-submit').click();
  await expect(createModal(page)).toContainText('Enter a name.');
  expect(api.writes.filter((w) => w.method === 'POST')).toHaveLength(1);

  await createModal(page).getByLabel('Name').fill('Billing admins');
  await createModal(page).getByLabel('Description').fill('Manage invoices');
  await page.getByTestId('create-role-submit').click();

  await expect(toast(page)).toHaveText('Role created');
  await expect(page).toHaveURL(new RegExp(`${PAGE}/${roleId(9)}$`));
  await expect(page.getByTestId('role-title')).toHaveText('Billing admins');
  const post = api.writes.filter((w) => w.method === 'POST').at(-1)!;
  expect(post.body).toEqual({ name: 'Billing admins', description: 'Manage invoices' });
  expect(post.headers['x-gatekeep-csrf']).toBe(CSRF);
  expect(post.headers['x-gatekeep-tenant']).toBe(TENANT);
});

test('Save changes renames the Role with a toast, sending only what changed', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT] });
  await page.goto(`${PAGE}/${SUPPORT.id}`);

  await expect(page.getByTestId('role-name-input')).toHaveValue('Support');
  await expect(page.getByTestId('role-description-input')).toHaveValue('Answers tickets');
  await page.getByTestId('role-name-input').fill('Support desk');
  await page.getByTestId('role-save').click();

  await expect(toast(page)).toHaveText('Role updated');
  await expect(page.getByTestId('role-title')).toHaveText('Support desk');
  expect(api.writes).toHaveLength(1);
  expect(api.writes[0]!.method).toBe('PATCH');
  expect(api.writes[0]!.path).toBe(`${LIST}/${SUPPORT.id}`);
  expect(api.writes[0]!.body).toEqual({ name: 'Support desk' });
});

test('Add permission offers only APIs with Permissions, never the built-in one, then adds and removes one', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT] });
  await page.goto(`${PAGE}/${SUPPORT.id}`);

  await expect(permissions(page)).toContainText('No permissions yet');
  await page.getByTestId('role-permission-add').click();
  await expect(addModal(page)).toBeVisible();
  const apiSelect = addModal(page).getByLabel('API', { exact: true });
  await expect(apiSelect.locator('option')).toHaveText(['Choose an API', 'Orders']);

  // Nothing chosen is refused before anything is sent.
  await page.getByTestId('add-role-permission-submit').click();
  await expect(addModal(page)).toContainText('Choose an API.');
  expect(api.writes).toHaveLength(0);

  await apiSelect.selectOption(ORDERS.id);
  const valueSelect = addModal(page).getByLabel('Permission', { exact: true });
  await expect(valueSelect.locator('option')).toHaveText(['Choose a permission', 'orders:read', 'orders:write']);
  await valueSelect.selectOption('orders:read');
  await page.getByTestId('add-role-permission-submit').click();

  await expect(toast(page)).toHaveText('Permission added');
  await expect(addModal(page)).toHaveCount(0);
  await expect(permissions(page).getByRole('table').getByRole('columnheader')).toHaveText(['API', 'Permission', 'Description', 'Remove']);
  await expect(page.getByTestId('role-permission-api')).toHaveText(['Orders']);
  await expect(page.getByTestId('role-permission-value')).toHaveText(['orders:read']);
  await expect(permissions(page)).toContainText('Read orders');
  expect(api.writes).toHaveLength(1);
  expect(api.writes[0]!.method).toBe('POST');
  expect(api.writes[0]!.path).toBe(`${LIST}/${SUPPORT.id}/permissions`);
  expect(api.writes[0]!.body).toEqual({ api: ORDERS.id, value: 'orders:read' });
  expect(api.writes[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);

  // A Permission the Role holds isn't offered again.
  await page.getByTestId('role-permission-add').click();
  await addModal(page).getByLabel('API', { exact: true }).selectOption(ORDERS.id);
  await expect(addModal(page).getByLabel('Permission', { exact: true }).locator('option')).toHaveText(['Choose a permission', 'orders:write']);
  await addModal(page).getByRole('button', { name: 'Cancel' }).click();

  await page.getByRole('button', { name: 'Remove orders:read of Orders' }).click();
  await expect(toast(page).last()).toHaveText('Permission removed');
  await expect(permissions(page)).toContainText('No permissions yet');
  expect(api.writes.at(-1)!.method).toBe('DELETE');
  expect(api.writes.at(-1)!.path).toBe(`${LIST}/${SUPPORT.id}/permissions/${ORDERS.id}/orders%3Aread`);
});

test('With no API that has Permissions, Add permission says so with a link to APIs', async ({ page }) => {
  await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT], apis: [MANAGEMENT, EMPTY] });
  await page.goto(`${PAGE}/${SUPPORT.id}`);

  await page.getByTestId('role-permission-add').click();
  await expect(page.getByTestId('add-role-permission-no-apis')).toContainText('No API has permissions yet.');
  await expect(page.getByTestId('add-role-permission-submit')).toHaveCount(0);
  await page.getByTestId('add-role-permission-apis-link').click();
  await expect(page).toHaveURL(new RegExp(`/tenants/${TENANT}/apis$`));
  await expect(heading(page)).toHaveText('APIs');
});

test('Delete role confirms, deletes once, and goes back to Roles with a toast', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, {
    roles: [SUPPORT],
    held: { [SUPPORT.id]: [{ api: ORDERS.id, value: 'orders:read' }] },
  });
  await page.goto(`${PAGE}/${SUPPORT.id}`);

  await pickAction(page, 'Delete role');
  const modal = page.getByTestId('delete-role');
  await expect(modal.getByRole('heading')).toHaveText('Delete Support?');
  await expect(modal).toContainText('Users with this role lose its permissions. This cannot be undone.');

  // Cancel sends nothing.
  await modal.getByRole('button', { name: 'Cancel' }).click();
  await expect(modal).toBeHidden();
  expect(api.writes).toHaveLength(0);

  await pickAction(page, 'Delete role');
  await modal.getByRole('button', { name: 'Delete role' }).click();

  await expect(page).toHaveURL(new RegExp(`${PAGE}$`));
  await expect(toast(page)).toHaveText('Role deleted');
  await expect(page.getByTestId('roles')).toContainText('No roles yet');
  expect(api.writes).toHaveLength(1);
  expect(api.writes[0]!.method).toBe('DELETE');
  expect(api.writes[0]!.path).toBe(`${LIST}/${SUPPORT.id}`);
  expect(api.writes[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
  expect(api.writes[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
});

test('A Viewer sees everything read-only: no Create, Save, Add, Remove or Actions', async ({ page }) => {
  const api = await answerApi(page, TENANT_VIEWER, {
    roles: [SUPPORT],
    held: { [SUPPORT.id]: [{ api: ORDERS.id, value: 'orders:read' }] },
  });
  await page.goto(PAGE);

  await expect(page.getByTestId('role-name')).toHaveText(['Support']);
  await expect(page.getByTestId('roles-create')).toHaveCount(0);
  await expect(page.getByTestId('tenant-view-only')).toHaveText('You have view-only access to this Tenant.');

  await page.goto(`${PAGE}/${SUPPORT.id}`);
  await expect(page.getByTestId('role-title')).toHaveText('Support');
  await expect(page.getByTestId('role-name-input')).toHaveAttribute('readonly', '');
  await expect(page.getByTestId('role-description-input')).toHaveAttribute('readonly', '');
  await expect(page.getByTestId('role-read-only')).toBeVisible();
  await expect(page.getByTestId('tenant-view-only')).toBeVisible();
  await expect(page.getByTestId('role-save')).toHaveCount(0);
  await expect(page.getByTestId('role-permission-value')).toHaveText(['orders:read']);
  await expect(permissions(page).getByRole('table').getByRole('columnheader')).toHaveText(['API', 'Permission', 'Description']);
  await expect(page.getByTestId('role-permission-add')).toHaveCount(0);
  await expect(page.getByTestId('role-permission-remove')).toHaveCount(0);
  await expect(page.getByTestId('role-actions')).toHaveCount(0);
  expect(api.writes).toHaveLength(0);
});

test('A Viewer with no Role sees "No roles yet" with no Create role', async ({ page }) => {
  await answerApi(page, TENANT_VIEWER);
  await page.goto(PAGE);

  await expect(page.getByTestId('roles')).toContainText('No roles yet');
  await expect(page.getByRole('button', { name: 'Create role' })).toHaveCount(0);
});

test('An unknown or another Tenant\'s Role is "This no longer exists." with a way back to Roles', async ({ page }) => {
  await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT] });
  await page.goto(`${PAGE}/${roleId(7)}`);

  const missing = page.getByTestId('role-not-found');
  await expect(missing).toContainText('This no longer exists.');
  await expect(page.getByTestId('role-actions')).toHaveCount(0);
  await missing.getByRole('button', { name: 'Back to roles' }).click();
  await expect(page).toHaveURL(new RegExp(`${PAGE}$`));
});

test('Add permission shows each refusal inline, and a Permission gone since reads the APIs again', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT] });
  await page.goto(`${PAGE}/${SUPPORT.id}`);

  await page.getByTestId('role-permission-add').click();
  const dialog = addModal(page);
  const apiSelect = dialog.getByLabel('API', { exact: true });
  const valueSelect = dialog.getByLabel('Permission', { exact: true });
  const submit = page.getByTestId('add-role-permission-submit');
  await apiSelect.selectOption(ORDERS.id);
  await valueSelect.selectOption('orders:read');

  api.forcedAdds.push({ status: 409, code: 'api_built_in' });
  await submit.click();
  await expect(dialog).toContainText("The Gatekeep Management API's permissions can't be added to a role.");
  await expect(apiSelect).toBeFocused();

  api.forcedAdds.push({ status: 409, code: 'role_permission_taken' });
  await submit.click();
  await expect(dialog).toContainText('This role already has that permission.');
  await expect(dialog).not.toContainText("can't be added to a role");
  await expect(valueSelect).toBeFocused();

  api.forcedAdds.push({ status: 400, code: 'role_invalid', errors: [{ field: 'permissions', index: null, reason: 'too_many' }] });
  await submit.click();
  await expect(dialog).toContainText('This role already has 100 permissions. Remove one first.');

  // A value gone since: the error shows under Permission, the value is cleared and the APIs are read again.
  const reads = api.count(`GET ${APIS}`);
  api.forcedAdds.push({ status: 400, code: 'role_invalid', errors: [{ field: 'value', index: null, reason: 'permission_unknown' }] });
  await submit.click();
  await expect(dialog).toContainText('That permission no longer exists. Choose another.');
  await expect(valueSelect).toHaveValue('');
  await expect.poll(() => api.count(`GET ${APIS}`)).toBe(reads + 1);

  // An API gone since: the error shows under API, the API is cleared and the APIs are read again.
  await valueSelect.selectOption('orders:read');
  api.forcedAdds.push({ status: 400, code: 'role_invalid', errors: [{ field: 'api', index: null, reason: 'permission_unknown' }] });
  await submit.click();
  await expect(dialog).toContainText('That permission no longer exists. Choose another.');
  await expect(apiSelect).toHaveValue('');
  await expect.poll(() => api.count(`GET ${APIS}`)).toBe(reads + 2);

  await expect(dialog).toBeVisible();
  await expect(toast(page)).toHaveCount(0);
  expect(api.held[SUPPORT.id]).toEqual([]);
});

test('Save changes shows a taken name inline with focus on Name, and a Role gone since is "This no longer exists."', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT, role(2, 'Billing')] });
  await page.goto(`${PAGE}/${SUPPORT.id}`);

  await page.getByTestId('role-name-input').fill('billing');
  await page.getByTestId('role-save').click();
  await expect(page.getByTestId('role-details')).toContainText('A role with this name already exists.');
  await expect(page.getByTestId('role-name-input')).toBeFocused();
  await expect(page.getByTestId('role-title')).toHaveText('Support');
  await expect(toast(page)).toHaveCount(0);

  // Deleted elsewhere meanwhile.
  api.roles.splice(0);
  await page.getByTestId('role-name-input').fill('Support desk');
  await page.getByTestId('role-save').click();
  await expect(page.getByTestId('role-not-found')).toContainText('This no longer exists.');
  expect(api.writes.map((w) => w.method)).toEqual(['PATCH', 'PATCH']);
});

test('Delete role answered 404, the Role gone meanwhile, is "This no longer exists."', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, { roles: [SUPPORT] });
  await page.goto(`${PAGE}/${SUPPORT.id}`);
  await expect(page.getByTestId('role-title')).toHaveText('Support');

  api.roles.splice(0);
  await pickAction(page, 'Delete role');
  await page.getByTestId('delete-role').getByRole('button', { name: 'Delete role' }).click();

  await expect(page.getByTestId('role-not-found')).toContainText('This no longer exists.');
  await expect(page).toHaveURL(new RegExp(`${PAGE}/${SUPPORT.id}$`));
  await expect(toast(page)).toHaveCount(0);
});

test('Remove answered 404 for a Permission removed elsewhere reads the Role again and drops the row, with no banner', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, {
    roles: [SUPPORT],
    held: {
      [SUPPORT.id]: [
        { api: ORDERS.id, value: 'orders:read' },
        { api: ORDERS.id, value: 'orders:write' },
      ],
    },
  });
  await page.goto(`${PAGE}/${SUPPORT.id}`);
  await expect(page.getByTestId('role-permission-value')).toHaveText(['orders:read', 'orders:write']);

  // Removed elsewhere meanwhile.
  api.held[SUPPORT.id] = [{ api: ORDERS.id, value: 'orders:write' }];
  const reads = api.count(`GET ${LIST}/${SUPPORT.id}`);
  await page.getByRole('button', { name: 'Remove orders:read of Orders' }).click();

  await expect(page.getByTestId('role-permission-value')).toHaveText(['orders:write']);
  expect(api.count(`GET ${LIST}/${SUPPORT.id}`)).toBe(reads + 1);
  await expect(page.getByTestId('role-permission-failed')).toHaveCount(0);
  await expect(toast(page)).toHaveCount(0);
});

test('Remove answered 404 for a Role gone meanwhile is "This no longer exists."', async ({ page }) => {
  const api = await answerApi(page, TENANT_EDITOR, {
    roles: [SUPPORT],
    held: { [SUPPORT.id]: [{ api: ORDERS.id, value: 'orders:read' }] },
  });
  await page.goto(`${PAGE}/${SUPPORT.id}`);
  await expect(page.getByTestId('role-permission-value')).toHaveText(['orders:read']);

  api.roles.splice(0);
  delete api.held[SUPPORT.id];
  await page.getByRole('button', { name: 'Remove orders:read of Orders' }).click();

  await expect(page.getByTestId('role-not-found')).toContainText('This no longer exists.');
  await expect(toast(page)).toHaveCount(0);
});

test('Load more reads the next 50 with the opaque cursor sent back verbatim, then goes', async ({ page }) => {
  const many: Role[] = Array.from({ length: 51 }, (_, n) => ({
    id: `rol_${String(n).padStart(25, '0')}a`,
    name: `Role ${String(n + 1).padStart(2, '0')}`,
    description: '',
    createdAt: '2026-12-01T09:00:00.000Z',
  }));
  const api = await answerApi(page, TENANT_EDITOR, { roles: many });
  await page.goto(PAGE);

  await expect(page.getByTestId('role-name')).toHaveCount(50);
  await page.getByTestId('roles-load-more').click();

  await expect(page.getByTestId('role-name')).toHaveCount(51);
  await expect(page.getByTestId('role-name').last()).toHaveText('Role 51');
  await expect(page.getByTestId('roles-load-more')).toHaveCount(0);
  expect(api.listQueries).toEqual(['', `?cursor=${encodeURIComponent(NEXT_CURSOR)}`]);
});

for (const scheme of ['light', 'dark'] as const) {
  test(`axe finds no violations, ${scheme}: the list, the create modal, a Role's page and Add permission`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await answerApi(page, TENANT_EDITOR, {
      roles: [SUPPORT],
      held: { [SUPPORT.id]: [{ api: ORDERS.id, value: 'orders:read' }] },
    });

    await page.goto(PAGE);
    await expect(page.getByTestId('role-name')).toHaveCount(1);
    expect(await axe(page), 'list').toEqual([]);

    await page.getByTestId('roles-create').click();
    await expect(createModal(page)).toBeVisible();
    expect(await axe(page), 'create').toEqual([]);
    await createModal(page).getByRole('button', { name: 'Cancel' }).click();

    await page.goto(`${PAGE}/${SUPPORT.id}`);
    await expect(page.getByTestId('role-permission-value')).toHaveText(['orders:read']);
    expect(await axe(page), 'detail').toEqual([]);

    await page.getByTestId('role-permission-add').click();
    await expect(addModal(page).getByLabel('API', { exact: true })).toBeVisible();
    expect(await axe(page), 'add').toEqual([]);
  });
}
