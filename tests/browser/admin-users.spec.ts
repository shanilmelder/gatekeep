// Story 5.1: a Tenant's Users in the built Admin Dashboard served by the built Host.Admin (admin-host.mjs) under its
// real CSP, from localhost. The Admin API is answered by route interception: the field search and its URL, the inline
// empty-value error, Load more, "No users yet", "No results" with Clear filters, refused reads, the view-only banner
// and the sidebar item, with axe in light and dark. Story 5.3: Create user, in the header and the empty state, only with
// tenant.users.manage: the one Email field, a taken address and the server's reason inline, then the toast and the new
// User's page. The URL-to-query mapping is apps/admin-dashboard/test/users.test.mjs's; the server's search, row shape,
// create and Tenant isolation are tests/Isolation/Users/UsersApiTests.cs's and UserCreateApiTests.cs's.

import AxeBuilder from '@axe-core/playwright';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { expect, test, type CDPSession, type Page, type Route } from '@playwright/test';
import { watchCsp } from './csp-watch';

const SESSION = '/api/v1/deployment/session';
const BEGIN = '/api/v1/deployment/signin';
const COMPLETE = '/api/v1/deployment/signin/complete';
const CAPABILITIES = '/api/v1/deployment/capabilities';
const MY_TENANTS = '/api/v1/deployment/my-tenants';
const CSRF = 'W'.repeat(43);
const ADMIN_ID = '01900000-0000-7000-8000-000000000501';
const ZONE = 'gatekeep.test';

const TENANT = `ten_${'a'.repeat(25)}a`;
const USERS = `/tenants/${TENANT}/users`;
const USERS_API = `/api/v1/tenants/${TENANT}/users`;
const VIEWER = ['tenant.configuration.read', 'tenant.users.read', 'tenant.logs.read'];
const EDITOR = [
  ...VIEWER,
  'tenant.applications.manage',
  'tenant.apis.manage',
  'tenant.connections.toggle',
  'tenant.settings.manage',
  'tenant.users.manage',
];
const TRACE = 'c'.repeat(32);
const VIEW_ONLY = 'You have view-only access to this Tenant.';

interface User {
  id: string;
  email: string | null;
  connection: 'database' | null;
  status: 'unverified' | 'active' | 'blocked';
  createdAt: string;
}

/** A distinct, well-formed usr_ ID for each `n`: its base-26 digits as letters. */
function usr(n: number): string {
  let digits = '';
  let rest = n;
  do {
    digits = String.fromCharCode(97 + (rest % 26)) + digits;
    rest = Math.floor(rest / 26);
  } while (rest > 0);
  return `usr_${digits.padStart(25, 'a')}a`;
}

/** `count` Users, newest first: every third unverified, and the last one with no password credential. */
function users(count: number): User[] {
  return Array.from({ length: count }, (_, i) => {
    const n = count - i;
    return {
      id: usr(n),
      email: `user${n}@example.test`,
      connection: n === 1 ? null : 'database',
      status: n % 3 === 0 ? 'unverified' : 'active',
      createdAt: new Date(Date.UTC(2026, 10, 1, 9, 0, n)).toISOString(),
    };
  });
}

const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const problem = (route: Route, status: number, code: string) =>
  route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ code, traceId: TRACE }) });
/** A create's 400 user_invalid, naming the email field and `reason`. */
const invalid = (route: Route, reason: string) =>
  route.fulfill({
    status: 400,
    contentType: 'application/problem+json',
    body: JSON.stringify({ code: 'user_invalid', traceId: TRACE, errors: [{ field: 'email', index: null, reason }] }),
  });

interface State {
  tenantCapabilities: string[];
  users: User[];
  /** Answers a Users read before the default, such as a 400. */
  usersAnswer: ((route: Route, query: URLSearchParams) => Promise<void>) | null;
  /** Answers a create before the default, such as a 400 with a reason. */
  createAnswer: ((route: Route) => Promise<void>) | null;
  /** The Session has expired: every read but the sign-in's is 401 until the renewal completes. */
  expired: boolean;
}

interface Create {
  body: unknown;
  headers: Record<string, string>;
}

interface Api {
  /** Each Users read's query string, as sent. */
  reads: URLSearchParams[];
  /** Each create, as sent. */
  creates: Create[];
  /** Every create POST that reached the API, a refused 401 included. */
  createPosts: () => number;
  /** Every sign-in completion, the renewal's. */
  completes: () => number;
  state: State;
}

/** The ID the next created User gets. */
const CREATED = usr(999);

/**
 * The Admin API for an Admin of TENANT: the Tenant holds `state.users`, 50 a page, filtered as the server filters. A
 * create refuses an address the Tenant has in any case with 409, and otherwise adds the User, unverified, as CREATED.
 */
async function answerApi(page: Page, initial: Partial<State> = {}): Promise<Api> {
  const reads: URLSearchParams[] = [];
  const creates: Create[] = [];
  let createPosts = 0;
  let completes = 0;
  const state: State = { tenantCapabilities: VIEWER, users: users(12), usersAnswer: null, createAnswer: null, expired: false, ...initial };

  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route) => {
      const url = new URL(route.request().url());
      const { pathname } = url;
      if (pathname === BEGIN) {
        return json(route, 200, {
          challenge: randomBytes(32).toString('base64url'),
          rpId: url.hostname,
          timeout: 300000,
          userVerification: 'required',
          allowCredentials: [],
        });
      }
      if (pathname === COMPLETE) {
        completes += 1;
        state.expired = false;
        return json(route, 200, { adminId: ADMIN_ID, csrfToken: CSRF, setupComplete: true });
      }
      if (pathname === USERS_API && route.request().method() === 'POST') createPosts += 1;
      if (state.expired) return route.fulfill({ status: 401 });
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
      if (pathname === MY_TENANTS) return json(route, 200, { tenants: [{ id: TENANT, name: 'Alpha', host: `alpha.${ZONE}`, label: 'dev' }] });
      if (pathname === `/api/v1/tenants/${TENANT}/capabilities`) return json(route, 200, { capabilities: state.tenantCapabilities });
      if (pathname === `/api/v1/tenants/${TENANT}/label`) return json(route, 200, { label: 'dev', status: 'active' });
      if (pathname === USERS_API && route.request().method() === 'POST') {
        const body = route.request().postDataJSON() as { email?: unknown };
        creates.push({ body, headers: route.request().headers() });
        if (state.createAnswer) return state.createAnswer(route);
        const email = typeof body.email === 'string' ? body.email.trim() : '';
        if (email === '') return invalid(route, 'required');
        if (state.users.some((u) => u.email?.toLowerCase() === email.toLowerCase())) return problem(route, 409, 'user_email_taken');
        const created: User = { id: CREATED, email, connection: null, status: 'unverified', createdAt: new Date().toISOString() };
        state.users = [created, ...state.users];
        return json(route, 201, created);
      }
      if (pathname.startsWith(`${USERS_API}/`)) {
        const id = decodeURIComponent(pathname.slice(USERS_API.length + 1));
        const user = state.users.find((u) => u.id === id);
        if (!user) return problem(route, 404, 'not_found');
        return json(route, 200, { ...user, emailVerified: false, lastLoginAt: null, sessions: [], moreSessions: false });
      }
      if (pathname === USERS_API) {
        const query = url.searchParams;
        reads.push(query);
        if (state.usersAnswer) return state.usersAnswer(route, query);
        const field = query.get('field');
        const value = query.get('value');
        if ((field === null) !== (value === null)) return problem(route, 400, 'invalid_request');
        let list = state.users;
        if (field === 'email') list = list.filter((u) => u.email?.toLowerCase() === value!.toLowerCase());
        else if (field === 'user') list = list.filter((u) => u.id === value);
        else if (field === 'connection') {
          if (value !== 'database') return problem(route, 400, 'invalid_request');
          list = list.filter((u) => u.connection === 'database');
        } else if (field === 'status') {
          if (value !== 'active' && value !== 'unverified' && value !== 'blocked') return problem(route, 400, 'invalid_request');
          list = list.filter((u) => u.status === value);
        } else if (field !== null) return problem(route, 400, 'invalid_request');
        const cursor = query.get('cursor');
        const start = cursor ? list.findIndex((u) => u.id === cursor) + 1 : 0;
        const slice = list.slice(start, start + 50);
        const next = start + 50 < list.length ? slice[slice.length - 1]!.id : null;
        return json(route, 200, { users: slice, nextCursor: next });
      }
      return route.fulfill({ status: 404 });
    },
  );

  return { reads, creates, createPosts: () => createPosts, completes: () => completes, state };
}

/** A virtual CTAP2 authenticator holding the Admin's resident credential, so the shell's renewal completes by itself. */
async function authenticator(page: Page, rpId: string) {
  const cdp: CDPSession = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true },
  });
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  await cdp.send('WebAuthn.addCredential', {
    authenticatorId,
    credential: {
      credentialId: randomBytes(32).toString('base64'),
      isResidentCredential: true,
      rpId,
      privateKey: privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64'),
      userHandle: randomBytes(64).toString('base64'),
      signCount: 0,
    },
  });
}

/** Axe on the page, with DESIGN.md's one contrast exception, table heads, as admin-tenants.spec.ts runs it. */
async function axe(page: Page) {
  const everything = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
  const contrast = await new AxeBuilder({ page }).withRules(['color-contrast']).exclude('thead th').analyze();
  return [...everything.violations, ...contrast.violations].map((violation) => ({
    id: violation.id,
    targets: violation.nodes.map((node) => node.target.join(' ')),
  }));
}

const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const nav = (page: Page) => page.getByRole('navigation', { name: 'Main' });
const table = (page: Page) => page.getByTestId('users').getByRole('table');
const rows = (page: Page) => table(page).locator('tbody tr');
const field = (page: Page) => page.getByLabel('Search by');
const value = (page: Page) => page.getByTestId('users-value');
const searchButton = (page: Page) => page.getByRole('button', { name: 'Search' });
const createModal = (page: Page) => page.getByRole('dialog', { name: 'Create user' });

async function openUsers(page: Page, path = USERS) {
  await page.goto(path);
  await expect(heading(page)).toHaveText('Users');
}

test.use({ viewport: { width: 1280, height: 900 } });
watchCsp(test);

test.describe('Users', () => {
  test('lists Users newest first with four columns, then an Email search in any case keeps field and value in the URL', async ({ page }) => {
    const api = await answerApi(page);
    await openUsers(page);

    await expect(page.getByText('Everyone who can sign in to this tenant, across every connection.')).toBeVisible();
    await expect(table(page).getByRole('columnheader')).toHaveText(['User', 'Connection', 'Status', 'Created']);
    await expect(rows(page)).toHaveCount(12);
    const first = rows(page).first();
    await expect(first).toContainText('user12@example.test');
    await expect(first).toContainText('Username-Password');
    await expect(first.locator('[data-badge="status"]')).toHaveText('Unverified');
    await expect(first.locator('[data-badge="status"]')).toHaveAttribute('data-status', 'pending');
    await expect(rows(page).nth(1).locator('[data-badge="status"]')).toHaveText('Active');
    await expect(rows(page).nth(1).locator('[data-badge="status"]')).toHaveAttribute('data-status', 'active');
    // The User with no password credential names no Connection.
    await expect(rows(page).last().locator('td').first()).toHaveText('—');
    expect(api.reads[0]!.toString()).toBe('');

    // The Design Delta: no Import, Export, bulk bar, checkbox, Organization filter, query bar or count; and for a Viewer,
    // no Create user (Story 5.3).
    await expect(page.getByRole('button', { name: /import|export|create user|filter/i })).toHaveCount(0);
    await expect(page.getByRole('checkbox')).toHaveCount(0);
    await expect(page.getByText(/lucene|organization/i)).toHaveCount(0);
    await expect(heading(page)).toHaveText('Users');
    // Each row's email is its one control, which opens the User (Story 5.2, admin-user-detail.spec.ts).
    await expect(table(page).getByRole('button')).toHaveCount(12);
    await expect(table(page).getByRole('button').first()).toHaveText('user12@example.test');

    await expect(field(page)).toHaveValue('email');
    await expect(field(page).locator('option')).toHaveText(['Email', 'User ID', 'Connection', 'Status']);
    await value(page).fill('USER7@Example.TEST');
    await searchButton(page).click();

    await expect(page).toHaveURL(new RegExp(`${USERS}\\?field=email&value=USER7%40Example\\.TEST$`));
    await expect(rows(page)).toHaveCount(1);
    await expect(rows(page).first()).toContainText('user7@example.test');
    expect(api.reads.at(-1)!.get('field')).toBe('email');
    expect(api.reads.at(-1)!.get('value')).toBe('USER7@Example.TEST');

    // A reload repeats the search the URL holds.
    await page.reload();
    await expect(heading(page)).toHaveText('Users');
    await expect(field(page)).toHaveValue('email');
    await expect(value(page)).toHaveValue('USER7@Example.TEST');
    await expect(rows(page)).toHaveCount(1);
    expect(api.reads.at(-1)!.get('value')).toBe('USER7@Example.TEST');

    expect(await axe(page)).toEqual([]);
  });

  test('a Status search and Back restore the search the URL holds', async ({ page }) => {
    const api = await answerApi(page);
    await openUsers(page, `${USERS}?field=status&value=unverified`);

    await expect(field(page)).toHaveValue('status');
    await expect(value(page)).toHaveValue('unverified');
    await expect(rows(page)).toHaveCount(4);
    expect(api.reads.at(-1)!.toString()).toBe('field=status&value=unverified');

    await field(page).selectOption('user');
    await expect(value(page)).toHaveValue('');
    await value(page).fill(usr(5));
    await searchButton(page).click();
    await expect(page).toHaveURL(new RegExp(`\\?field=user&value=${usr(5)}$`));
    await expect(rows(page)).toHaveCount(1);

    await field(page).selectOption('connection');
    await value(page).fill('database');
    await searchButton(page).click();
    await expect(page).toHaveURL(/\?field=connection&value=database$/);
    await expect(rows(page)).toHaveCount(11);

    await page.goBack();
    await page.goBack();
    await expect(page).toHaveURL(/\?field=status&value=unverified$/);
    await expect(field(page)).toHaveValue('status');
    await expect(value(page)).toHaveValue('unverified');
    await expect(rows(page)).toHaveCount(4);
  });

  test('Search on the unchanged current search reads again, with the same query', async ({ page }) => {
    const api = await answerApi(page);
    await openUsers(page, `${USERS}?field=status&value=active`);
    await expect(rows(page)).toHaveCount(8);
    const reads = api.reads.length;

    await searchButton(page).click();
    await expect.poll(() => api.reads.length).toBe(reads + 1);
    expect(api.reads.at(-1)!.toString()).toBe('field=status&value=active');
    await expect(page).toHaveURL(new RegExp(`${USERS}\\?field=status&value=active$`));
    await expect(rows(page)).toHaveCount(8);
  });

  test('Search with an empty value shows the inline error and sends nothing', async ({ page }) => {
    const api = await answerApi(page);
    await openUsers(page);
    await expect(rows(page)).toHaveCount(12);
    const reads = api.reads.length;

    await value(page).fill('   ');
    await searchButton(page).click();
    await expect(page.getByText('Enter a value to search for.')).toBeVisible();
    await expect(value(page)).toHaveAttribute('aria-invalid', 'true');
    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
    expect(api.reads.length).toBe(reads);

    // Typing clears it.
    await value(page).fill('a');
    await expect(page.getByText('Enter a value to search for.')).toHaveCount(0);
  });

  test('a search with no matches is No results, and Clear filters empties the URL and lists every User', async ({ page }) => {
    const api = await answerApi(page);
    await openUsers(page, `${USERS}?field=email&value=nobody%40example.test`);

    const empty = page.getByTestId('users');
    await expect(empty).toContainText('No results');
    const clear = empty.getByRole('button', { name: 'Clear filters' });
    await expect(clear).toBeVisible();
    expect(await axe(page)).toEqual([]);

    await clear.click();
    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
    await expect(rows(page)).toHaveCount(12);
    await expect(field(page)).toHaveValue('email');
    await expect(value(page)).toHaveValue('');
    expect(api.reads.at(-1)!.toString()).toBe('');
  });

  test('a Tenant with no Users is No users yet, with no button for a Viewer', async ({ page }) => {
    await answerApi(page, { users: [] });
    await openUsers(page);

    const empty = page.getByTestId('users');
    await expect(empty).toContainText('No users yet');
    await expect(empty.getByRole('button')).toHaveCount(0);
    await expect(page.getByRole('button', { name: /create user/i })).toHaveCount(0);
  });

  test('51 Users show 50, and Load more reads the 51st with the cursor', async ({ page }) => {
    const api = await answerApi(page, { users: users(51) });
    await openUsers(page);

    await expect(rows(page)).toHaveCount(50);
    const more = page.getByTestId('users-load-more');
    await expect(more).toHaveText('Load more');
    await more.click();

    await expect(rows(page)).toHaveCount(51);
    await expect(more).toHaveCount(0);
    expect(api.reads.at(-1)!.get('cursor')).toBe(usr(2));
    await expect(rows(page).last()).toContainText('user1@example.test');
  });

  test('a blocked User shows a Blocked badge, and a Status search for blocked finds only it', async ({ page }) => {
    const list = users(12).map((u, i) => (i === 1 ? { ...u, status: 'blocked' as const } : u));
    const api = await answerApi(page, { users: list });
    await openUsers(page);

    const badge = rows(page).nth(1).locator('[data-badge="status"]');
    await expect(badge).toHaveText('Blocked');
    await expect(badge).toHaveAttribute('data-status', 'blocked');

    await openUsers(page, `${USERS}?field=status&value=blocked`);
    await expect(rows(page)).toHaveCount(1);
    await expect(rows(page).first()).toContainText('user11@example.test');
    await expect(page.getByTestId('users-invalid')).toHaveCount(0);
    expect(api.reads.at(-1)!.toString()).toBe('field=status&value=blocked');
    expect(await axe(page)).toEqual([]);
  });

  test('Load more keeps the search, and a failed one keeps the rows and offers Retry', async ({ page }) => {
    const many = users(60).map((u) => ({ ...u, status: 'active' as const }));
    const api = await answerApi(page, { users: many });
    await openUsers(page, `${USERS}?field=status&value=active`);
    await expect(rows(page)).toHaveCount(50);

    api.state.usersAnswer = (route) => route.fulfill({ status: 503 });
    await page.getByTestId('users-load-more').click();
    const failed = page.getByTestId('users-more-failed');
    await expect(failed).toBeVisible();
    await expect(rows(page)).toHaveCount(50);

    api.state.usersAnswer = null;
    await failed.getByRole('button', { name: 'Retry' }).click();
    await expect(rows(page)).toHaveCount(60);
    expect(api.reads.at(-1)!.toString()).toBe(`field=status&value=active&cursor=${usr(11)}`);
  });

  test('a refused search shows its reference with no Retry, and a failed read offers Retry', async ({ page }) => {
    const api = await answerApi(page);
    await openUsers(page, `${USERS}?field=status&value=suspended`);

    const invalid = page.getByTestId('users-invalid');
    await expect(invalid).toContainText("That search isn't valid.");
    await expect(invalid).toContainText('invalid_request');
    await expect(invalid.getByRole('button', { name: 'Retry' })).toHaveCount(0);

    api.state.usersAnswer = (route) => route.fulfill({ status: 503 });
    await page.goto(USERS);
    const failed = page.getByTestId('users-load-failed');
    await expect(failed).toBeVisible();

    api.state.usersAnswer = null;
    await failed.getByRole('button', { name: 'Retry' }).click();
    await expect(rows(page)).toHaveCount(12);
  });

  test("a 403 on the list is the forbidden page, with the server's reference", async ({ page }) => {
    const api = await answerApi(page);
    api.state.usersAnswer = (route) => problem(route, 403, 'access_denied');
    await page.goto(USERS);
    await expect(page.getByTestId('forbidden')).toBeVisible();
    await expect(page.getByTestId('forbidden-reference')).toContainText(TRACE);
  });

  test('a Viewer sees the view-only banner and no action buttons; an Editor sees no banner', async ({ page }) => {
    const api = await answerApi(page);
    await openUsers(page);
    await expect(rows(page)).toHaveCount(12);
    await expect(page.getByTestId('tenant-view-only')).toHaveText(VIEW_ONLY);
    // Search is the page's only action, beside each row's email that opens it: nothing to create, block or delete.
    await expect(page.getByTestId('users-search').getByRole('button')).toHaveText(['Search']);
    await expect(table(page).getByRole('button')).toHaveText(users(12).map((u) => u.email!));
    await expect(page.getByRole('button', { name: /create|block|delete|revoke/i })).toHaveCount(0);

    api.state.tenantCapabilities = EDITOR;
    await page.reload();
    await expect(rows(page)).toHaveCount(12);
    await expect(page.getByTestId('tenant-view-only')).toHaveCount(0);
  });

  test('Create user has one Email field, refuses a taken address inline, then toasts and opens the new User', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUsers(page);
    await expect(rows(page)).toHaveCount(12);

    await page.getByTestId('users-create').click();
    await expect(createModal(page)).toBeVisible();
    await expect(createModal(page).getByLabel('Email')).toBeFocused();
    // One field, and never a password.
    await expect(createModal(page).locator('input')).toHaveCount(1);
    await expect(createModal(page).locator('input[type="password"]')).toHaveCount(0);
    await expect(createModal(page).getByLabel(/password/i)).toHaveCount(0);

    // Empty is refused before anything is sent.
    await page.getByTestId('create-user-submit').click();
    await expect(createModal(page)).toContainText('Enter an email address.');
    expect(api.creates).toHaveLength(0);

    // An address the Tenant has, in another case.
    await createModal(page).getByLabel('Email').fill('USER7@example.test');
    await page.getByTestId('create-user-submit').click();
    await expect(createModal(page)).toContainText('A user with this email already exists in this tenant.');
    await expect(createModal(page).getByLabel('Email')).toHaveAttribute('aria-invalid', 'true');
    await expect(createModal(page).getByLabel('Email')).toBeFocused();
    expect(await axe(page), 'taken').toEqual([]);

    // The server's reason for a refused address.
    api.state.createAnswer = (route) => invalid(route, 'too_long');
    await createModal(page).getByLabel('Email').fill(`${'a'.repeat(250)}@x.test`);
    await page.getByTestId('create-user-submit').click();
    await expect(createModal(page)).toContainText('Use at most 254 characters.');
    api.state.createAnswer = (route) => invalid(route, 'invalid');
    await createModal(page).getByLabel('Email').fill('not an address');
    await page.getByTestId('create-user-submit').click();
    await expect(createModal(page)).toContainText('Enter an email address, such as name@example.com, with no spaces.');

    api.state.createAnswer = null;
    await createModal(page).getByLabel('Email').fill('new@example.test');
    await page.getByTestId('create-user-submit').click();

    await expect(page.getByTestId('toast')).toHaveText('User created');
    await expect(page).toHaveURL(new RegExp(`${USERS}/${CREATED}$`));
    await expect(page.getByTestId('user-title')).toHaveText('new@example.test');
    await expect(page.getByTestId('user-status')).toHaveText('Unverified');
    const post = api.creates.at(-1)!;
    expect(post.body).toEqual({ email: 'new@example.test' });
    expect(post.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(post.headers['x-gatekeep-tenant']).toBe(TENANT);
  });

  test('Create user keeps the modal and the email on a 401 the renewal answered, a 403 and any other failure, never resending', async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUsers(page);
    await page.getByTestId('users-create').click();
    const dialog = createModal(page);
    await dialog.getByLabel('Email').fill('new@example.test');

    // A 401: the shell's renewal signs the Admin in again, and the create isn't sent again.
    api.state.expired = true;
    await page.getByTestId('create-user-submit').click();
    await expect.poll(() => api.completes()).toBe(1);
    await expect(dialog.getByTestId('create-user-signed-in-again')).toHaveText(
      "You're signed in again, but nothing was changed. Confirm to try again.",
    );
    await expect(dialog.getByLabel('Email')).toHaveValue('new@example.test');
    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
    expect(api.createPosts()).toBe(1);
    expect(api.creates).toHaveLength(0);

    api.state.createAnswer = (route) => problem(route, 403, 'access_denied');
    await page.getByTestId('create-user-submit').click();
    await expect(dialog.getByTestId('create-user-forbidden')).toHaveText("You can't do this in this session.");

    api.state.createAnswer = (route) => problem(route, 500, 'unavailable');
    await page.getByTestId('create-user-submit').click();
    const failed = dialog.getByTestId('create-user-failed');
    await expect(failed).toContainText("Couldn't create the user.");
    await expect(failed).toContainText(TRACE);
    await expect(dialog.getByLabel('Email')).toHaveValue('new@example.test');
    expect(api.createPosts()).toBe(3);
    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
  });

  test("an empty Tenant's No users yet offers Create user to an Editor, as the header does", async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR, users: [] });
    await openUsers(page);

    const empty = page.getByTestId('users');
    await expect(empty).toContainText('No users yet');
    await expect(page.getByTestId('users-create')).toHaveText('Create user');
    await empty.getByRole('button', { name: 'Create user' }).click();
    await expect(createModal(page)).toBeVisible();

    expect(await axe(page), 'modal').toEqual([]);

    // Cancel closes it, and nothing was sent.
    await createModal(page).getByRole('button', { name: 'Cancel' }).click();
    await expect(createModal(page)).toBeHidden();
    expect(api.creates).toHaveLength(0);
  });

  test('a search that matches nothing keeps the header Create user for an Editor', async ({ page }) => {
    await answerApi(page, { tenantCapabilities: EDITOR });
    await openUsers(page, `${USERS}?field=email&value=nobody%40example.test`);
    await expect(page.getByTestId('users')).toContainText('No results');
    await expect(page.getByTestId('users-create')).toHaveText('Create user');
  });

  test('the sidebar lists Users under User management only with tenant.users.read', async ({ page }) => {
    const api = await answerApi(page);
    await page.goto(`/tenants/${TENANT}/settings`);
    await expect(heading(page)).toHaveText('Tenant settings');
    await nav(page).getByRole('button', { name: 'User management' }).click();
    const link = nav(page).getByRole('link', { name: 'Users' });
    await expect(link).toHaveAttribute('href', USERS);
    await link.click();
    await expect(heading(page)).toHaveText('Users');
    await expect(nav(page).getByRole('link', { name: 'Users' })).toHaveAttribute('aria-current', 'page');

    api.state.tenantCapabilities = ['tenant.configuration.read'];
    await page.goto(`/tenants/${TENANT}/settings`);
    await expect(heading(page)).toHaveText('Tenant settings');
    // Story 5.6: the group still holds Roles, which tenant.configuration.read reads; Users is gone from it.
    await nav(page).getByRole('button', { name: 'User management' }).click();
    await expect(nav(page).getByRole('link', { name: 'Roles' })).toBeVisible();
    // Story 5.7: and RBAC, which tenant.configuration.read reads too.
    await expect(nav(page).getByRole('link', { name: 'RBAC' })).toBeVisible();
    await expect(nav(page).getByRole('link', { name: 'Users' })).toHaveCount(0);

    // Typed in, the page is forbidden and reads nothing.
    const reads = api.reads.length;
    await page.goto(USERS);
    await expect(page.getByTestId('forbidden')).toBeVisible();
    expect(api.reads.length).toBe(reads);
  });
});

for (const scheme of ['light', 'dark'] as const) {
  for (const width of [1100, 768]) {
    test(`axe finds no violations at ${width}px, ${scheme}: the list, the inline error, No results and No users yet`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ colorScheme: scheme });
      const api = await answerApi(page);

      await openUsers(page);
      await expect(rows(page)).toHaveCount(12);
      expect(await axe(page), 'list').toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

      await searchButton(page).click();
      await expect(page.getByText('Enter a value to search for.')).toBeVisible();
      expect(await axe(page), 'inline error').toEqual([]);

      await value(page).fill('nobody@example.test');
      await searchButton(page).click();
      await expect(page.getByTestId('users')).toContainText('No results');
      expect(await axe(page), 'no results').toEqual([]);

      api.state.users = [];
      await page.goto(USERS);
      await expect(page.getByTestId('users')).toContainText('No users yet');
      expect(await axe(page), 'no users').toEqual([]);
    });
  }
}

for (const scheme of ['light', 'dark'] as const) {
  test(`axe finds no violations in Create user, ${scheme}: the empty form and a taken address`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await answerApi(page, { tenantCapabilities: EDITOR });
    await openUsers(page);
    await expect(page.getByTestId('users-create')).toBeVisible();
    expect(await axe(page), 'header create').toEqual([]);

    await page.getByTestId('users-create').click();
    await expect(createModal(page)).toBeVisible();
    expect(await axe(page), 'form').toEqual([]);

    await createModal(page).getByLabel('Email').fill('user7@example.test');
    await page.getByTestId('create-user-submit').click();
    await expect(createModal(page)).toContainText('A user with this email already exists in this tenant.');
    expect(await axe(page), 'taken').toEqual([]);
  });
}
