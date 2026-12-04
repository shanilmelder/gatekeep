// Story 5.2: one User's detail in the built Admin Dashboard served by the built Host.Admin (admin-host.mjs) under its
// real CSP, from localhost. The Admin API is answered by route interception: opening a User from the Users list by its
// email, a row click or the keyboard; the header, stat strip, Details and Sessions & devices tabs kept in the URL; "No
// active sessions" and the 50-sessions note; "This no longer exists." for a 404, the forbidden page and Retry; the
// view-only banner with no action buttons; and axe in light and dark. Story 5.3: Send verification, only with
// tenant.users.manage and only for an unverified User, its toast, and a 409's banner saying why. The path and label
// helpers are apps/admin-dashboard/test/users.test.mjs's; the server's read, shape, send and Tenant isolation are
// tests/Isolation/Users/UserDetailApiTests.cs's and UserCreateApiTests.cs's.

import AxeBuilder from '@axe-core/playwright';
import { expect, test, type Page, type Route } from '@playwright/test';
import { watchCsp } from './csp-watch';

const SESSION = '/api/v1/deployment/session';
const CAPABILITIES = '/api/v1/deployment/capabilities';
const MY_TENANTS = '/api/v1/deployment/my-tenants';
const CSRF = 'W'.repeat(43);
const ADMIN_ID = '01900000-0000-7000-8000-000000000502';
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
const TRACE = 'd'.repeat(32);
const VIEW_ONLY = 'You have view-only access to this Tenant.';

const MAYA = `usr_${'m'.repeat(25)}a`;
const NEW = `usr_${'n'.repeat(25)}a`;
const BUSY = `usr_${'b'.repeat(25)}a`;

interface Session {
  startedAt: string;
  authenticatedAt: string;
  methods: string[];
  connection: 'database' | null;
  expiresAt: string;
}

interface Detail {
  id: string;
  email: string | null;
  emailVerified: boolean;
  connection: 'database' | null;
  status: 'unverified' | 'active';
  createdAt: string;
  lastLoginAt: string | null;
  sessions: Session[];
  moreSessions: boolean;
}

const minutesAgo = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const hoursAhead = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();

function session(n: number, methods = ['pwd']): Session {
  return { startedAt: minutesAgo(n + 1), authenticatedAt: minutesAgo(n + 1), methods, connection: 'database', expiresAt: hoursAhead(72) };
}

const DETAILS: Record<string, Detail> = {
  [MAYA]: {
    id: MAYA,
    email: 'maya@example.test',
    emailVerified: true,
    connection: 'database',
    status: 'active',
    createdAt: '2026-10-02T09:00:00.000Z',
    lastLoginAt: minutesAgo(2),
    sessions: [session(1), session(30, ['otp', 'pwd'])],
    moreSessions: false,
  },
  [NEW]: {
    id: NEW,
    email: 'new@example.test',
    emailVerified: false,
    connection: null,
    status: 'unverified',
    createdAt: '2026-12-01T09:00:00.000Z',
    lastLoginAt: null,
    sessions: [],
    moreSessions: false,
  },
  [BUSY]: {
    id: BUSY,
    email: 'busy@example.test',
    emailVerified: true,
    connection: 'database',
    status: 'active',
    createdAt: '2026-11-02T09:00:00.000Z',
    lastLoginAt: minutesAgo(1),
    sessions: Array.from({ length: 50 }, (_, i) => session(i)),
    moreSessions: true,
  },
};

const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const problem = (route: Route, status: number, code: string) =>
  route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ code, traceId: TRACE }) });

interface State {
  tenantCapabilities: string[];
  /** Answers a User read before the default, such as a 503. */
  userAnswer: ((route: Route) => Promise<void>) | null;
  /** Answers a Send verification before the default 202, such as a 409. */
  sendAnswer: ((route: Route) => Promise<void>) | null;
}

interface Send {
  path: string;
  body: string | null;
  headers: Record<string, string>;
}

interface Api {
  /** Each User read's ID, as sent. */
  reads: string[];
  /** Each Send verification, as sent. */
  sends: Send[];
  state: State;
}

/**
 * The Admin API for an Admin of TENANT: the Users list holds the three Users above, and each one's detail. Send
 * verification is a 202 for any of them unless `state.sendAnswer` says otherwise.
 */
async function answerApi(page: Page, initial: Partial<State> = {}): Promise<Api> {
  const reads: string[] = [];
  const sends: Send[] = [];
  const state: State = { tenantCapabilities: VIEWER, userAnswer: null, sendAnswer: null, ...initial };

  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route) => {
      const { pathname } = new URL(route.request().url());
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
      if (pathname === USERS_API) {
        const list = Object.values(DETAILS).map(({ id, email, connection, status, createdAt }) => ({ id, email, connection, status, createdAt }));
        return json(route, 200, { users: list, nextCursor: null });
      }
      if (pathname.startsWith(`${USERS_API}/`) && pathname.endsWith('/verification') && route.request().method() === 'POST') {
        sends.push({ path: pathname, body: route.request().postData(), headers: route.request().headers() });
        if (state.sendAnswer) return state.sendAnswer(route);
        return json(route, 202, {});
      }
      if (pathname.startsWith(`${USERS_API}/`)) {
        const id = decodeURIComponent(pathname.slice(USERS_API.length + 1));
        reads.push(id);
        if (state.userAnswer) return state.userAnswer(route);
        const detail = DETAILS[id];
        return detail ? json(route, 200, detail) : problem(route, 404, 'not_found');
      }
      return route.fulfill({ status: 404 });
    },
  );

  return { reads, sends, state };
}

/** Axe on the page, with DESIGN.md's one contrast exception, table heads, as admin-users.spec.ts runs it. */
async function axe(page: Page) {
  const everything = await new AxeBuilder({ page }).disableRules(['color-contrast']).analyze();
  const contrast = await new AxeBuilder({ page }).withRules(['color-contrast']).exclude('thead th').analyze();
  return [...everything.violations, ...contrast.violations].map((violation) => ({
    id: violation.id,
    targets: violation.nodes.map((node) => node.target.join(' ')),
  }));
}

const userPage = (page: Page) => page.getByTestId('user-page');
const title = (page: Page) => page.getByTestId('user-title');
const tab = (page: Page, name: string) => page.getByRole('tab', { name });
const sessionsTable = (page: Page) => page.getByTestId('user-sessions').getByRole('table');
const sessionRows = (page: Page) => sessionsTable(page).locator('tbody tr');
const listRows = (page: Page) => page.getByTestId('users').getByRole('table').locator('tbody tr');

async function openUser(page: Page, id: string, query = '') {
  await page.goto(`${USERS}/${id}${query}`);
  await expect(userPage(page)).toBeVisible();
}

test.use({ viewport: { width: 1280, height: 900 } });
watchCsp(test);

test.describe('User detail', () => {
  test("a Viewer opens a User from the list by its email, sees its profile, and the Sessions tab survives a reload", async ({ page }) => {
    const api = await answerApi(page);
    await page.goto(USERS);
    await expect(listRows(page)).toHaveCount(3);

    await listRows(page).first().getByRole('button', { name: 'maya@example.test' }).click();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}$`));
    await expect(title(page)).toHaveText('maya@example.test');
    expect(api.reads).toEqual([MAYA]);

    // The header: the breadcrumb back to Users, the status badge, verification and the stat strip.
    const crumbs = page.getByTestId('user-breadcrumb');
    await expect(crumbs.getByRole('link', { name: 'Users' })).toHaveAttribute('href', USERS);
    await expect(crumbs).toContainText('maya@example.test');
    await expect(page.getByTestId('user-status')).toHaveText('Active');
    await expect(page.getByTestId('user-verified')).toHaveText('✓ verified');
    await expect(page.getByTestId('user-last-login')).toHaveText('2 minutes ago');
    await expect(page.getByTestId('user-signed-up')).not.toHaveText('—');
    await expect(page.getByTestId('tenant-view-only')).toHaveText(VIEW_ONLY);

    // Details is the default tab: the Profile card.
    await expect(tab(page, 'Details')).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByTestId('user-detail-email')).toHaveText('maya@example.test');
    await expect(page.getByTestId('user-detail-verified')).toHaveText('Yes');
    await expect(page.getByTestId('user-detail-status')).toHaveText('Active');
    await expect(page.getByTestId('user-detail-connection')).toHaveText('Username-Password');
    await expect(page.getByTestId('user-detail-id')).toContainText(MAYA);
    await expect(page.getByTestId('user-detail-id').getByRole('button', { name: /copy/i })).toBeVisible();
    await expect(page.getByTestId('user-detail-last-login')).not.toHaveText('—');

    // Read only: the tabs and Copy are the page's only controls. No Actions, Block, Delete, Revoke or Sign out everywhere,
    // and no Roles, MFA or History tab.
    await expect(page.getByRole('tab')).toHaveText(['Details', 'Sessions & devices']);
    await expect(page.getByRole('button', { name: /actions|block|delete|revoke|sign out|impersonate|password|recovery/i })).toHaveCount(0);
    expect(await axe(page), 'details').toEqual([]);

    await tab(page, 'Sessions & devices').click();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}\\?tab=sessions$`));
    await expect(sessionsTable(page).getByRole('columnheader')).toHaveText(['Signed in', 'Started', 'Method', 'Connection', 'Expires']);
    await expect(sessionRows(page)).toHaveCount(2);
    await expect(sessionRows(page).first().locator('td').nth(1)).toHaveText('Password');
    await expect(sessionRows(page).first().locator('td').nth(2)).toHaveText('Username-Password');
    // A method other than a password shows as stored.
    await expect(sessionRows(page).nth(1).locator('td').nth(1)).toHaveText('otp, Password');
    await expect(page.getByTestId('user-sessions-more')).toHaveCount(0);
    await expect(page.getByTestId('user-sessions').getByRole('button')).toHaveCount(0);
    expect(await axe(page), 'sessions').toEqual([]);

    await page.reload();
    await expect(title(page)).toHaveText('maya@example.test');
    await expect(tab(page, 'Sessions & devices')).toHaveAttribute('aria-selected', 'true');
    await expect(sessionRows(page)).toHaveCount(2);

    // The breadcrumb goes back to the list.
    await page.getByTestId('user-breadcrumb').getByRole('link', { name: 'Users' }).click();
    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
    await expect(listRows(page)).toHaveCount(3);
  });

  test('a row click and Enter on a row both open the User', async ({ page }) => {
    await answerApi(page);
    await page.goto(USERS);
    await expect(listRows(page)).toHaveCount(3);

    // A click on the row's Status cell, away from the email.
    await listRows(page).nth(1).locator('td').nth(1).click();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${NEW}$`));
    await expect(title(page)).toHaveText('new@example.test');

    await page.goBack();
    await expect(listRows(page)).toHaveCount(3);
    await listRows(page).nth(2).getByRole('button').focus();
    await page.keyboard.press('Enter');
    await expect(page).toHaveURL(new RegExp(`${USERS}/${BUSY}$`));
    await expect(title(page)).toHaveText('busy@example.test');
  });

  test('a User that never signed in shows "—" for its last login and No active sessions', async ({ page }) => {
    await answerApi(page);
    await openUser(page, NEW);

    await expect(page.getByTestId('user-status')).toHaveText('Unverified');
    await expect(page.getByTestId('user-verified')).toHaveText('Unverified');
    await expect(page.getByTestId('user-last-login')).toHaveText('—');
    await expect(page.getByTestId('user-detail-verified')).toHaveText('No');
    await expect(page.getByTestId('user-detail-connection')).toHaveText('—');
    await expect(page.getByTestId('user-detail-last-login')).toHaveText('—');

    await tab(page, 'Sessions & devices').click();
    const sessions = page.getByTestId('user-sessions');
    await expect(sessions).toContainText('No active sessions');
    await expect(sessions.getByRole('button')).toHaveCount(0);
    expect(await axe(page)).toEqual([]);
  });

  test('a User with more than 50 live Sessions shows 50 and says so', async ({ page }) => {
    await answerApi(page);
    await openUser(page, BUSY, '?tab=sessions');

    await expect(sessionRows(page)).toHaveCount(50);
    await expect(page.getByTestId('user-sessions-more')).toHaveText('Showing the 50 most recent sessions.');
  });

  test('an unknown or another Tenant\'s User is "This no longer exists." with a way back to Users', async ({ page }) => {
    const api = await answerApi(page);
    const unknown = `usr_${'z'.repeat(25)}a`;
    await openUser(page, unknown);

    const missing = page.getByTestId('user-not-found');
    await expect(missing).toContainText('This no longer exists.');
    expect(api.reads).toEqual([unknown]);
    await expect(page.getByRole('tab')).toHaveCount(0);
    expect(await axe(page)).toEqual([]);

    await missing.getByRole('button', { name: 'Back to Users' }).click();
    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
    await expect(listRows(page)).toHaveCount(3);
  });

  test("a 403 is the forbidden page with the server's reference, and a failed read offers Retry", async ({ page }) => {
    const api = await answerApi(page);
    api.state.userAnswer = (route) => problem(route, 403, 'access_denied');
    await page.goto(`${USERS}/${MAYA}`);
    await expect(page.getByTestId('forbidden')).toBeVisible();
    await expect(page.getByTestId('forbidden-reference')).toContainText(TRACE);

    api.state.userAnswer = (route) => route.fulfill({ status: 503 });
    await page.goto(`${USERS}/${MAYA}`);
    const failed = page.getByTestId('user-load-failed');
    await expect(failed).toBeVisible();

    api.state.userAnswer = null;
    await failed.getByRole('button', { name: 'Retry' }).click();
    await expect(title(page)).toHaveText('maya@example.test');
  });

  test('an Admin who can edit sees no view-only banner', async ({ page }) => {
    await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await expect(page.getByTestId('tenant-view-only')).toHaveCount(0);
  });

  test('Send verification shows only to an Editor, only for an unverified User, and toasts when sent', async ({ page }) => {
    const api = await answerApi(page);
    const send = page.getByTestId('user-send-verification');

    // A Viewer: no button, even for an unverified User.
    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');
    await expect(send).toHaveCount(0);
    await expect(page.getByRole('button', { name: 'Send verification' })).toHaveCount(0);

    // An Editor: none for an active User.
    api.state.tenantCapabilities = EDITOR;
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await expect(send).toHaveCount(0);

    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');
    await expect(send).toHaveText('Send verification');
    // Still no later-story actions.
    await expect(page.getByRole('button', { name: /actions|block|delete|revoke|sign out|roles/i })).toHaveCount(0);
    expect(await axe(page), 'button').toEqual([]);

    await send.click();
    await expect(page.getByTestId('toast')).toHaveText('Verification email sent');
    await expect(page.getByTestId('user-send-verification-failed')).toHaveCount(0);
    expect(api.sends).toHaveLength(1);
    expect(api.sends[0]!.path).toBe(`${USERS_API}/${NEW}/verification`);
    expect(api.sends[0]!.body).toBeNull();
    expect(api.sends[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.sends[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
  });

  test('a 409 is a banner saying why: already verified, or already has a password', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW);
    const send = page.getByTestId('user-send-verification');
    const banner = page.getByTestId('user-send-verification-failed');

    api.state.sendAnswer = (route) => problem(route, 409, 'user_already_verified');
    await send.click();
    await expect(banner).toHaveText('This user is already verified.');
    await expect(page.getByTestId('toast')).toHaveCount(0);
    expect(await axe(page), 'already verified').toEqual([]);

    api.state.sendAnswer = (route) => problem(route, 409, 'user_has_password');
    await send.click();
    await expect(banner).toHaveText('This user already has a password.');

    // Any other failure names its reference; a later send that works clears the banner.
    api.state.sendAnswer = (route) => route.fulfill({ status: 503 });
    await send.click();
    await expect(banner).toContainText("Couldn't send the verification email.");
    api.state.sendAnswer = null;
    await send.click();
    await expect(page.getByTestId('toast')).toHaveText('Verification email sent');
    await expect(banner).toHaveCount(0);
  });

  test('a 404 on Send verification, the User gone meanwhile, is "This no longer exists."', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');

    api.state.sendAnswer = (route) => problem(route, 404, 'not_found');
    await page.getByTestId('user-send-verification').click();

    await expect(page.getByTestId('user-not-found')).toContainText('This no longer exists.');
    await expect(page.getByTestId('user-send-verification')).toHaveCount(0);
    await expect(page.getByTestId('toast')).toHaveCount(0);
    expect(api.sends).toHaveLength(1);
  });

  test('without tenant.users.read the page is forbidden and reads nothing', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: ['tenant.configuration.read'] });
    await page.goto(`${USERS}/${MAYA}`);
    await expect(page.getByTestId('forbidden')).toBeVisible();
    expect(api.reads).toEqual([]);
  });
});

for (const scheme of ['light', 'dark'] as const) {
  for (const width of [1100, 768]) {
    test(`axe finds no violations at ${width}px, ${scheme}: Details, Sessions, No active sessions and the 404`, async ({ page }) => {
      await page.setViewportSize({ width, height: 900 });
      await page.emulateMedia({ colorScheme: scheme });
      await answerApi(page);

      await openUser(page, MAYA);
      await expect(title(page)).toHaveText('maya@example.test');
      expect(await axe(page), 'details').toEqual([]);
      expect(await page.evaluate(() => document.documentElement.scrollWidth <= window.innerWidth)).toBe(true);

      await tab(page, 'Sessions & devices').click();
      await expect(sessionRows(page)).toHaveCount(2);
      expect(await axe(page), 'sessions').toEqual([]);

      await openUser(page, NEW, '?tab=sessions');
      await expect(page.getByTestId('user-sessions')).toContainText('No active sessions');
      expect(await axe(page), 'no sessions').toEqual([]);

      await openUser(page, `usr_${'z'.repeat(25)}a`);
      await expect(page.getByTestId('user-not-found')).toContainText('This no longer exists.');
      expect(await axe(page), 'not found').toEqual([]);
    });
  }

  test(`axe finds no violations in Send verification, ${scheme}: the button and a 409's banner`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW);
    await expect(page.getByTestId('user-send-verification')).toBeVisible();
    expect(await axe(page), 'button').toEqual([]);

    api.state.sendAnswer = (route) => problem(route, 409, 'user_has_password');
    await page.getByTestId('user-send-verification').click();
    await expect(page.getByTestId('user-send-verification-failed')).toHaveText('This user already has a password.');
    expect(await axe(page), 'banner').toEqual([]);
  });
}
