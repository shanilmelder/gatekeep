// Story 5.2: one User's detail in the built Admin Dashboard served by the built Host.Admin (admin-host.mjs) under its
// real CSP, from localhost. The Admin API is answered by route interception: opening a User from the Users list by its
// email, a row click or the keyboard; the header, stat strip, Details and Sessions & devices tabs kept in the URL; "No
// active sessions" and the 50-sessions note; "This no longer exists." for a 404, the forbidden page and Retry; the
// view-only banner with no action buttons; and axe in light and dark. Story 5.3: Send verification, only with
// tenant.users.manage and only for an unverified User, its toast, and a 409's banner saying why. The path and label
// helpers are apps/admin-dashboard/test/users.test.mjs's; the server's read, shape, send and Tenant isolation are
// tests/Isolation/Users/UserDetailApiTests.cs's and UserCreateApiTests.cs's.
//
// Story 5.4: the Actions menu, only with tenant.users.manage: Send verification email while unverified, then Block user
// behind its destructive modal, or Unblock user at once, each with its toast and the User read again, and the Blocked
// badge; a 409 for a User already blocked as a banner; each Session row's Revoke, its row gone with focus on the next
// one, and Revoke all sessions; a Viewer sees none of them. The server's side is UserBlockApiTests.cs's.
//
// Story 5.7: the Roles & permissions tab (?tab=roles): the Roles card, each Role linking to its page, Assign and Remove
// only with tenant.users.manage, "No roles assigned", the Assign modal's refusals and "No roles to assign.", and the
// Effective permissions card with its RBAC-off note. The server's side is UserRolesApiTests.cs's.
//
// Story 5.8: Export data, before Delete user, only with tenant.user_data.export (Owners): no modal, the item aria-disabled
// while it runs, the answer saved as a download under the server's file name with the body untouched, the toast "Export
// downloaded", a refusal's banner with its reference, and a 404 as "This no longer exists."; Editors and Viewers never see
// it. The server's side is UserExportApiTests.cs's.
//
// Story 5.9: Erase data, after Export data and before Delete user, only with tenant.user_data.erase (Owners), in the
// destructive tone: a modal typing the email exactly, saying the Log keeps its record but not the personal detail, then the
// POST once, the Users list and the toast "User erased"; a 404 as "This no longer exists."; refusals in the modal; Editors
// and Viewers never see it. The server's side is UserEraseApiTests.cs's.
//
// Story 7.6: the History tab (?tab=history): the Tenant Log searched with the User's usr_ ID, newest first, 50 a page with
// Load more sending the cursor, "No events yet", a failed read's Retry; a row opens the Logs page's event drawer, the raw
// JSON with Copy JSON only when the server sends raw (an Editor's), the limited note and no detail otherwise (a Viewer's).
// The server's usr_ search is tests/Isolation/Audit/TenantLogSearchTests.cs's, its raw decision TenantLogEventTests.cs's.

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
/** An Owner (Stories 5.8 and 5.9): an Editor's capabilities, the export and the erasure. */
const OWNER = [...EDITOR, 'tenant.log_detail.read', 'tenant.user_data.export', 'tenant.user_data.erase'];
const TRACE = 'd'.repeat(32);
const VIEW_ONLY = 'You have view-only access to this Tenant.';

const MAYA = `usr_${'m'.repeat(25)}a`;
const NEW = `usr_${'n'.repeat(25)}a`;
const BUSY = `usr_${'b'.repeat(25)}a`;

const ROLES_API = `/api/v1/tenants/${TENANT}/roles`;
const roleId = (n: number) => `rol_${String.fromCharCode(97 + n).repeat(25)}a`;
const apiId = (n: number) => `api_${String.fromCharCode(97 + n).repeat(25)}a`;

interface TenantRole {
  id: string;
  name: string;
  description: string;
  /** The Permissions it holds: its API's ID, name, identifier and RBAC switch, and the value. */
  permissions: { api: { id: string; name: string; identifier: string; rbac: boolean }; value: string; description: string }[];
}

const ORDERS = { id: apiId(1), name: 'Orders', identifier: 'https://orders.example.com', rbac: true };
const INVOICES = { id: apiId(2), name: 'Invoices', identifier: 'https://invoices.example.com', rbac: false };
const SUPPORT: TenantRole = {
  id: roleId(1),
  name: 'Support',
  description: 'Answers tickets',
  permissions: [{ api: ORDERS, value: 'orders:read', description: 'Read orders' }],
};
const BILLING: TenantRole = {
  id: roleId(2),
  name: 'Billing',
  description: '',
  permissions: [
    { api: ORDERS, value: 'orders:read', description: 'Read orders' },
    { api: INVOICES, value: 'invoices:write', description: 'Write invoices' },
  ],
};
const TENANT_ROLES = [BILLING, SUPPORT];

interface Session {
  id: string;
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
  status: 'unverified' | 'active' | 'blocked';
  createdAt: string;
  lastLoginAt: string | null;
  sessions: Session[];
  moreSessions: boolean;
}

const minutesAgo = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString();
const hoursAhead = (hours: number) => new Date(Date.now() + hours * 3_600_000).toISOString();

const BASE32 = 'abcdefghijklmnopqrstuvwxyz234567';

/** The nth Session's `ses_` ID: unique for any n under 1024. */
const sessionId = (n: number) => `ses_${BASE32[n % 32]}${BASE32[Math.floor(n / 32) % 32]}${'s'.repeat(23)}a`;

function session(n: number, methods = ['pwd']): Session {
  return { id: sessionId(n), startedAt: minutesAgo(n + 1), authenticatedAt: minutesAgo(n + 1), methods, connection: 'database', expiresAt: hoursAhead(72) };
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

const LOGS_API = `/api/v1/tenants/${TENANT}/logs`;
/** Maya's internal reference, as a Log event names her (Story 7.6). */
const MAYA_REF = '7c9e6679-7425-40de-944b-e07fc1f90ae7';
const CLIENT_REF = '3f2504e0-4f89-41d3-9a0c-0305e82c3301';
/** The detail an Editor's raw carries: never on the page for a Viewer (Story 7.6). */
const DETAIL = { ipAddress: '198.51.100.76', userAgent: 'HistoryAgent/7.6', email: 'detail-maya@example.test' };
const HASH = 'c3'.repeat(32);

interface LogEvent {
  id: string;
  occurredAt: string;
  type: string;
  outcome: 'success' | 'failure';
  summary: string;
  actor: { kind: string; id: string | null };
  target: { kind: string; id: string | null } | null;
}

/** A distinct, well-formed evt_ ID for each `n`: its base-26 digits as letters. */
function evt(n: number): string {
  let digits = '';
  let rest = n;
  do {
    digits = String.fromCharCode(97 + (rest % 26)) + digits;
    rest = Math.floor(rest / 26);
  } while (rest > 0);
  return `evt_${digits.padStart(25, 'a')}a`;
}

/** `count` of Maya's events, newest first: every fifth an Admin revoking her access, the rest her sign-in Sessions. */
function historyEvents(count: number): LogEvent[] {
  return Array.from({ length: count }, (_, i) => {
    const n = count - i;
    const revoked = n % 5 === 0;
    return {
      id: evt(n),
      occurredAt: new Date(Date.UTC(2026, 11, 6, 9, 0, n)).toISOString(),
      type: revoked ? 'sessions.access.revoked' : 'sessions.session.started',
      outcome: 'success',
      summary: revoked ? "An Admin revoked a User's access." : "A User's Session started.",
      actor: revoked ? { kind: 'admin', id: ADMIN_ID } : { kind: 'user', id: MAYA_REF },
      target: revoked ? { kind: 'user', id: MAYA_REF } : { kind: 'client', id: CLIENT_REF },
    };
  });
}

/** An opened event as the server answers it: the row's fields, and raw only when `withRaw`. */
function opened(event: LogEvent, withRaw: boolean) {
  const { id, occurredAt, type, actor, target } = event;
  const seal = { seq: 4, prevHash: 'a1'.repeat(32), hash: HASH };
  return { ...event, raw: withRaw ? { id, occurredAt, type, actor, target, seal, detail: DETAIL } : null };
}

const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const problem = (route: Route, status: number, code: string) =>
  route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ code, traceId: TRACE }) });

interface State {
  tenantCapabilities: string[];
  /** Answers a User read before the default, such as a 503. */
  userAnswer: ((route: Route) => Promise<void>) | null;
  /** Answers a Send verification before the default 202, such as a 409. */
  sendAnswer: ((route: Route) => Promise<void>) | null;
  /** Answers a block, unblock or revoke before the default 204, such as a 409 or a 503. */
  actionAnswer: ((route: Route) => Promise<void>) | null;
  /** Answers a User delete before the default 202, such as a 404 or a 503. */
  deleteAnswer: ((route: Route) => Promise<void>) | null;
  /** Answers a Role assignment before the default, such as a 409 or a 400 (Story 5.7). */
  assignAnswer: ((route: Route) => Promise<void>) | null;
  /** The Roles each User holds, by ID (Story 5.7). */
  userRoles: Record<string, string[]>;
  /** The Tenant's Roles, as the Roles list answers them (Story 5.7). */
  tenantRoles: TenantRole[];
  /** Answers a read of a User's Roles before the default, such as a 403 (Story 5.7). */
  rolesReadAnswer: ((route: Route) => Promise<void>) | null;
  /** Answers an export before the default 200 download, such as a 403, a 404 or a slow answer (Story 5.8). */
  exportAnswer: ((route: Route) => Promise<void>) | null;
  /** Answers an erasure before the default 202, such as a 404 or a 503 (Story 5.9). */
  eraseAnswer: ((route: Route) => Promise<void>) | null;
  /** The Session has expired: every request but the sign-in's is 401 until the renewal completes. */
  expired: boolean;
  /** The Log events the History tab's search answers, newest first (Story 7.6). */
  history: LogEvent[];
  /** Answers a Log search before the default, such as a 503 (Story 7.6). */
  logsAnswer: ((route: Route) => Promise<void>) | null;
  /** Whether an opened event's answer carries raw, as the server sends it to an Editor or Owner (Story 7.6). */
  raw: boolean;
  /** Answers an event read before the default, such as a 503 (Story 7.6). */
  eventAnswer: ((route: Route) => Promise<void>) | null;
}

interface Action {
  method: string;
  path: string;
  body: string | null;
  headers: Record<string, string>;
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
  /** Each block, unblock and Session revoke, as sent. */
  actions: Action[];
  /** Each User delete, as sent. */
  deletes: Action[];
  /** Each Role assignment and removal, as sent (Story 5.7). */
  roleWrites: Action[];
  /** Each export, as sent (Story 5.8). */
  exports: Action[];
  /** Each erasure, as sent (Story 5.9). */
  erasures: Action[];
  /** Each Log search's query string, as sent (Story 7.6). */
  logReads: URLSearchParams[];
  /** Each event read's evt_ ID, as sent (Story 7.6). */
  eventReads: string[];
  /** Every sign-in completion, the renewal's. */
  completes: () => number;
  state: State;
}

/**
 * The Admin API for an Admin of TENANT: the Users list holds the three Users above, and each one's detail. Send
 * verification is a 202 for any of them unless `state.sendAnswer` says otherwise. Block, unblock and the Session
 * revokes are a 204 that changes this test's own copy of the Users, as the server would, unless `state.actionAnswer`
 * says otherwise.
 */
async function answerApi(page: Page, initial: Partial<State> = {}): Promise<Api> {
  const reads: string[] = [];
  const sends: Send[] = [];
  const actions: Action[] = [];
  const deletes: Action[] = [];
  const roleWrites: Action[] = [];
  const exports: Action[] = [];
  const erasures: Action[] = [];
  const logReads: URLSearchParams[] = [];
  const eventReads: string[] = [];
  const details: Record<string, Detail> = structuredClone(DETAILS);
  let completes = 0;
  const state: State = {
    tenantCapabilities: VIEWER,
    userAnswer: null,
    sendAnswer: null,
    actionAnswer: null,
    deleteAnswer: null,
    assignAnswer: null,
    userRoles: { [MAYA]: [SUPPORT.id] },
    tenantRoles: TENANT_ROLES,
    rolesReadAnswer: null,
    exportAnswer: null,
    eraseAnswer: null,
    expired: false,
    history: historyEvents(3),
    logsAnswer: null,
    raw: false,
    eventAnswer: null,
    ...initial,
  };
  /** A User's Roles, by name, and its effective Permissions, distinct, by API name then value, as the server answers. */
  const rolesOf = (id: string) => {
    const held = state.tenantRoles.filter((r) => (state.userRoles[id] ?? []).includes(r.id)).sort((a, b) => a.name.localeCompare(b.name));
    const permissions = new Map<string, TenantRole['permissions'][number]>();
    for (const r of held) for (const p of r.permissions) permissions.set(`${p.api.id} ${p.value}`, p);
    return {
      roles: held.map(({ id: heldId, name, description }) => ({ id: heldId, name, description })),
      permissions: [...permissions.values()].sort((a, b) => a.api.name.localeCompare(b.api.name) || a.value.localeCompare(b.value)),
    };
  };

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
      if (pathname === USERS_API) {
        const list = Object.values(details).map(({ id, email, connection, status, createdAt }) => ({ id, email, connection, status, createdAt }));
        return json(route, 200, { users: list, nextCursor: null });
      }
      if (pathname.startsWith(`${USERS_API}/`) && pathname.endsWith('/verification') && route.request().method() === 'POST') {
        sends.push({ path: pathname, body: route.request().postData(), headers: route.request().headers() });
        if (state.sendAnswer) return state.sendAnswer(route);
        return json(route, 202, {});
      }
      const action = /^\/api\/v1\/tenants\/[^/]+\/users\/([^/]+)\/(block|unblock|sessions)(?:\/([^/]+))?$/.exec(pathname);
      const method = route.request().method();
      if (action && (method === 'POST' || method === 'DELETE')) {
        actions.push({ method, path: pathname, body: route.request().postData(), headers: route.request().headers() });
        if (state.actionAnswer) return state.actionAnswer(route);
        const detail = details[decodeURIComponent(action[1]!)];
        if (!detail) return problem(route, 404, 'not_found');
        const [, , what, session] = action;
        if (what === 'block') {
          if (detail.status === 'blocked') return problem(route, 409, 'user_already_blocked');
          detail.status = 'blocked';
          detail.sessions = [];
          detail.moreSessions = false;
        } else if (what === 'unblock') {
          if (detail.status !== 'blocked') return problem(route, 409, 'user_not_blocked');
          detail.status = detail.emailVerified ? 'active' : 'unverified';
        } else if (session !== undefined) {
          const id = decodeURIComponent(session);
          if (!detail.sessions.some((s) => s.id === id)) return problem(route, 404, 'not_found');
          detail.sessions = detail.sessions.filter((s) => s.id !== id);
        } else {
          detail.sessions = [];
          detail.moreSessions = false;
        }
        return route.fulfill({ status: 204 });
      }
      if (pathname === ROLES_API && method === 'GET') {
        const roles = state.tenantRoles.map(({ id, name, description, permissions }) => ({
          id,
          name,
          description,
          permissionCount: permissions.length,
          createdAt: '2026-12-01T09:00:00.000Z',
        }));
        return json(route, 200, { roles, nextCursor: null });
      }
      const userRole = /^\/api\/v1\/tenants\/[^/]+\/users\/([^/]+)\/roles(?:\/([^/]+))?$/.exec(pathname);
      if (userRole) {
        const id = decodeURIComponent(userRole[1]!);
        if (method !== 'GET') roleWrites.push({ method, path: pathname, body: route.request().postData(), headers: route.request().headers() });
        if (!details[id]) return problem(route, 404, 'not_found');
        const held = (state.userRoles[id] ??= []);
        if (method === 'GET') return state.rolesReadAnswer ? state.rolesReadAnswer(route) : json(route, 200, rolesOf(id));
        if (method === 'POST') {
          if (state.assignAnswer) return state.assignAnswer(route);
          const { role } = route.request().postDataJSON() as { role: string };
          if (!state.tenantRoles.some((r) => r.id === role)) return problem(route, 404, 'not_found');
          if (held.includes(role)) return problem(route, 409, 'user_role_taken');
          held.push(role);
          return route.fulfill({ status: 204 });
        }
        if (method === 'DELETE' && userRole[2] !== undefined) {
          const role = decodeURIComponent(userRole[2]);
          if (!held.includes(role)) return problem(route, 404, 'not_found');
          state.userRoles[id] = held.filter((r) => r !== role);
          return route.fulfill({ status: 204 });
        }
      }
      const exported = /^\/api\/v1\/tenants\/[^/]+\/users\/([^/]+)\/export$/.exec(pathname);
      if (exported && method === 'POST') {
        exports.push({ method, path: pathname, body: route.request().postData(), headers: route.request().headers() });
        if (state.exportAnswer) return state.exportAnswer(route);
        const id = decodeURIComponent(exported[1]!);
        if (!details[id]) return problem(route, 404, 'not_found');
        return route.fulfill({
          status: 200,
          contentType: 'application/json',
          headers: { 'Cache-Control': 'no-store', 'Content-Disposition': `attachment; filename="${exportName(id)}"` },
          body: exportBody(id),
        });
      }
      const erased = /^\/api\/v1\/tenants\/[^/]+\/users\/([^/]+)\/erase$/.exec(pathname);
      if (erased && method === 'POST') {
        erasures.push({ method, path: pathname, body: route.request().postData(), headers: route.request().headers() });
        if (state.eraseAnswer) return state.eraseAnswer(route);
        const id = decodeURIComponent(erased[1]!);
        if (!details[id]) return problem(route, 404, 'not_found');
        delete details[id];
        return json(route, 202, {
          id: `op_${'o'.repeat(25)}a`,
          type: 'identity.user.purge',
          tenantId: TENANT,
          status: 'running',
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          finishedAt: null,
          steps: [],
        });
      }
      if (pathname.startsWith(`${USERS_API}/`) && method === 'DELETE') {
        deletes.push({ method, path: pathname, body: route.request().postData(), headers: route.request().headers() });
        if (state.deleteAnswer) return state.deleteAnswer(route);
        const id = decodeURIComponent(pathname.slice(USERS_API.length + 1));
        if (!details[id]) return problem(route, 404, 'not_found');
        delete details[id];
        return json(route, 202, {
          id: `op_${'o'.repeat(25)}a`,
          type: 'identity.user.purge',
          tenantId: TENANT,
          status: 'running',
          createdAt: new Date().toISOString(),
          updatedAt: new Date().toISOString(),
          finishedAt: null,
          steps: [],
        });
      }
      if (pathname.startsWith(`${USERS_API}/`)) {
        const id = decodeURIComponent(pathname.slice(USERS_API.length + 1));
        reads.push(id);
        if (state.userAnswer) return state.userAnswer(route);
        const detail = details[id];
        return detail ? json(route, 200, detail) : problem(route, 404, 'not_found');
      }
      if (pathname === LOGS_API && method === 'GET') {
        logReads.push(url.searchParams);
        if (state.logsAnswer) return state.logsAnswer(route);
        // The server filters by the User; here every event is the User's.
        const cursor = url.searchParams.get('cursor');
        const start = cursor ? state.history.findIndex((e) => e.id === cursor) + 1 : 0;
        const slice = state.history.slice(start, start + 50);
        const next = start + 50 < state.history.length ? slice[slice.length - 1]!.id : null;
        return json(route, 200, { events: slice, nextCursor: next });
      }
      if (pathname.startsWith(`${LOGS_API}/`) && method === 'GET') {
        const id = decodeURIComponent(pathname.slice(LOGS_API.length + 1));
        eventReads.push(id);
        if (state.eventAnswer) return state.eventAnswer(route);
        const event = state.history.find((e) => e.id === id);
        return event ? json(route, 200, opened(event, state.raw)) : problem(route, 404, 'not_found');
      }
      return route.fulfill({ status: 404 });
    },
  );

  return { reads, sends, actions, deletes, roleWrites, exports, erasures, logReads, eventReads, completes: () => completes, state };
}

/** The file name the server gives a User's export (Story 5.8). */
const exportName = (id: string) => `gatekeep-user-${id}-20261205T101112Z.json`;

/** An export's body as the server streams it, with its own spacing, which the download keeps byte for byte. */
const exportBody = (id: string) => `{"format":"gatekeep.user-export.v1","user":{"id":"${id}"},  "sessions":[],"log":[]}`;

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

const SIGNED_IN_AGAIN = "You're signed in again, but nothing was changed. Confirm to try again.";

/** Opens the User's Actions menu and picks one of its items by name. */
async function pickAction(page: Page, name: string) {
  await page.getByTestId('user-actions').getByRole('button', { name: 'Actions' }).click();
  await page.getByRole('menuitem', { name }).click();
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
    // and no MFA or History tab. Story 5.7 adds Roles & permissions.
    await expect(page.getByRole('tab')).toHaveText(['Details', 'Sessions & devices', 'Roles & permissions']);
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

  test('Send verification email is in the Actions menu only for an Editor, only for an unverified User, and toasts when sent', async ({ page }) => {
    const api = await answerApi(page);
    const menu = page.getByTestId('user-actions');

    // A Viewer: no menu, even for an unverified User.
    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');
    await expect(menu).toHaveCount(0);
    await expect(page.getByRole('button', { name: /send verification/i })).toHaveCount(0);

    // An Editor: an active User's menu holds Block user only.
    api.state.tenantCapabilities = EDITOR;
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await menu.getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Block user', 'Delete user']);
    await page.keyboard.press('Escape');

    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');
    await menu.getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Send verification email', 'Block user', 'Delete user']);
    // No Roles or Impersonate.
    await expect(page.getByRole('menuitem', { name: /roles|impersonate/i })).toHaveCount(0);
    expect(await axe(page), 'menu').toEqual([]);

    await page.getByRole('menuitem', { name: 'Send verification email' }).click();
    await expect(page.getByTestId('toast')).toHaveText('Verification email sent');
    await expect(page.getByTestId('user-action-failed')).toHaveCount(0);
    expect(api.sends).toHaveLength(1);
    expect(api.sends[0]!.path).toBe(`${USERS_API}/${NEW}/verification`);
    expect(api.sends[0]!.body).toBeNull();
    expect(api.sends[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.sends[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
  });

  test('a 409 is a banner saying why: already verified, or already has a password', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW);
    const send = () => pickAction(page, 'Send verification email');
    const banner = page.getByTestId('user-action-failed');

    api.state.sendAnswer = (route) => problem(route, 409, 'user_already_verified');
    await send();
    await expect(banner).toHaveText('This user is already verified.');
    await expect(page.getByTestId('toast')).toHaveCount(0);
    expect(await axe(page), 'already verified').toEqual([]);

    api.state.sendAnswer = (route) => problem(route, 409, 'user_has_password');
    await send();
    await expect(banner).toHaveText('This user already has a password.');

    // Any other failure names its reference; a later send that works clears the banner.
    api.state.sendAnswer = (route) => route.fulfill({ status: 503 });
    await send();
    await expect(banner).toContainText("Couldn't send the verification email.");
    api.state.sendAnswer = null;
    await send();
    await expect(page.getByTestId('toast')).toHaveText('Verification email sent');
    await expect(banner).toHaveCount(0);
  });

  test('a 404 on Send verification, the User gone meanwhile, is "This no longer exists."', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');

    api.state.sendAnswer = (route) => problem(route, 404, 'not_found');
    await pickAction(page, 'Send verification email');

    await expect(page.getByTestId('user-not-found')).toContainText('This no longer exists.');
    await expect(page.getByTestId('user-actions')).toHaveCount(0);
    await expect(page.getByTestId('toast')).toHaveCount(0);
    expect(api.sends).toHaveLength(1);
  });

  test('Block user confirms first, blocks once, toasts, and shows the User Blocked with no Sessions', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');

    await pickAction(page, 'Block user');
    const modal = page.getByTestId('block-user');
    await expect(modal.getByRole('heading')).toHaveText('Block maya@example.test?');
    await expect(modal).toContainText('The user will be signed out of all sessions and unable to log in until unblocked.');

    // Cancel sends nothing.
    await modal.getByRole('button', { name: 'Cancel' }).click();
    await expect(modal).toBeHidden();
    expect(api.actions).toEqual([]);

    await pickAction(page, 'Block user');
    await modal.getByRole('button', { name: 'Block', exact: true }).click();
    await expect(page.getByTestId('toast')).toHaveText('User blocked');
    await expect(page.getByTestId('user-status')).toHaveText('Blocked');
    await expect(page.getByTestId('user-detail-status')).toHaveText('Blocked');
    expect(api.actions).toHaveLength(1);
    expect(api.actions[0]!.method).toBe('POST');
    expect(api.actions[0]!.path).toBe(`${USERS_API}/${MAYA}/block`);
    expect(api.actions[0]!.body).toBeNull();
    expect(api.actions[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.actions[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
    // Read again after the block.
    expect(api.reads).toEqual([MAYA, MAYA]);

    await tab(page, 'Sessions & devices').click();
    await expect(page.getByTestId('user-sessions')).toContainText('No active sessions');
    await expect(page.getByTestId('user-sessions-revoke-all')).toHaveCount(0);

    // A blocked User's menu offers Unblock user only.
    await page.getByTestId('user-actions').getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Unblock user', 'Delete user']);
  });

  test('Unblock user runs at once, toasts, and shows the User Active again', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await pickAction(page, 'Block user');
    await page.getByTestId('block-user').getByRole('button', { name: 'Block', exact: true }).click();
    await expect(page.getByTestId('user-status')).toHaveText('Blocked');

    await pickAction(page, 'Unblock user');
    await expect(page.getByTestId('toast').last()).toHaveText('User unblocked');
    await expect(page.getByTestId('user-status')).toHaveText('Active');
    expect(api.actions.map((action) => action.path)).toEqual([`${USERS_API}/${MAYA}/block`, `${USERS_API}/${MAYA}/unblock`]);
  });

  test('a 409 for a User already blocked is a banner, and the page reads the User again', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);

    api.state.actionAnswer = (route) => problem(route, 409, 'user_already_blocked');
    await pickAction(page, 'Block user');
    await page.getByTestId('block-user').getByRole('button', { name: 'Block', exact: true }).click();
    await expect(page.getByTestId('block-user')).toBeHidden();
    await expect(page.getByTestId('user-action-failed')).toHaveText('This user is already blocked.');
    await expect(page.getByTestId('toast')).toHaveCount(0);
    await expect.poll(() => api.reads.length).toBe(2);
    expect(await axe(page), 'already blocked').toEqual([]);
  });

  test('a refused block stays in its modal: 403, 401 and any other failure with its reference', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await pickAction(page, 'Block user');
    const modal = page.getByTestId('block-user');
    const failed = page.getByTestId('block-user-failed');

    api.state.actionAnswer = (route) => problem(route, 403, 'access_denied');
    await modal.getByRole('button', { name: 'Block', exact: true }).click();
    await expect(failed).toHaveText("You can't do this in this session.");
    await expect(modal).toBeVisible();

    api.state.actionAnswer = (route) => problem(route, 503, 'unavailable');
    await modal.getByRole('button', { name: 'Block', exact: true }).click();
    await expect(failed).toContainText("Couldn't block the user.");
    await expect(failed).toContainText(TRACE);
    expect(await axe(page), 'failure').toEqual([]);

    // The 409 tenant_mismatch is the shell's: the modal closes with nothing more.
    api.state.actionAnswer = (route) => problem(route, 409, 'tenant_mismatch');
    await modal.getByRole('button', { name: 'Block', exact: true }).click();
    await expect(modal).toBeHidden();
    await expect(page.getByTestId('user-action-failed')).toHaveCount(0);
    await expect(page.getByTestId('user-status')).toHaveText('Active');
  });

  test('Revoke takes a Session row away after its modal, toasts, and moves focus to the next row', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA, '?tab=sessions');
    await expect(sessionRows(page)).toHaveCount(2);
    await expect(sessionsTable(page).getByRole('columnheader')).toHaveText(['Signed in', 'Started', 'Method', 'Connection', 'Expires', 'Actions']);

    await sessionRows(page).first().getByRole('button', { name: 'Revoke' }).click();
    const modal = page.getByTestId('revoke-session');
    await expect(modal.getByRole('heading')).toHaveText('Revoke this session?');
    await expect(modal).toContainText('The user is signed out of this session and its refresh tokens stop working.');
    await modal.getByRole('button', { name: 'Revoke', exact: true }).click();

    await expect(page.getByTestId('toast')).toHaveText('Session revoked');
    await expect(sessionRows(page)).toHaveCount(1);
    await expect(sessionRows(page).first().getByRole('button', { name: 'Revoke' })).toBeFocused();
    expect(api.actions).toHaveLength(1);
    expect(api.actions[0]!.method).toBe('DELETE');
    expect(api.actions[0]!.path).toBe(`${USERS_API}/${MAYA}/sessions/${sessionId(1)}`);
    expect(api.actions[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);

    // The last row gone, focus goes to the tab.
    await sessionRows(page).first().getByRole('button', { name: 'Revoke' }).click();
    await modal.getByRole('button', { name: 'Revoke', exact: true }).click();
    await expect(page.getByTestId('user-sessions')).toContainText('No active sessions');
    await expect(tab(page, 'Sessions & devices')).toBeFocused();
  });

  test('Revoke all sessions confirms first, revokes once, and toasts', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, BUSY, '?tab=sessions');
    await expect(sessionRows(page)).toHaveCount(50);

    await page.getByTestId('user-sessions-revoke-all').click();
    const modal = page.getByTestId('revoke-sessions');
    await expect(modal.getByRole('heading')).toHaveText('Revoke all sessions?');
    await expect(modal).toContainText('The user is signed out everywhere and every refresh token stops working.');
    await modal.getByRole('button', { name: 'Revoke all', exact: true }).click();

    await expect(page.getByTestId('toast')).toHaveText('All sessions revoked');
    await expect(page.getByTestId('user-sessions')).toContainText('No active sessions');
    await expect(page.getByTestId('user-sessions-more')).toHaveCount(0);
    expect(api.actions.map((action) => [action.method, action.path])).toEqual([['DELETE', `${USERS_API}/${BUSY}/sessions`]]);
  });

  test("a 401 the renewal answered keeps Block's modal open, and Unblock says so in a banner, never resending", async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await pickAction(page, 'Block user');
    const modal = page.getByTestId('block-user');

    // A 401: the shell's renewal signs the Admin in again, and the block isn't sent again.
    api.state.expired = true;
    await modal.getByRole('button', { name: 'Block', exact: true }).click();
    await expect.poll(() => api.completes()).toBe(1);
    await expect(page.getByTestId('block-user-failed')).toHaveText(SIGNED_IN_AGAIN);
    await expect(modal).toBeVisible();
    expect(api.actions).toEqual([]);
    await expect(page.getByTestId('user-status')).toHaveText('Active');

    // Confirmed again, it blocks.
    await modal.getByRole('button', { name: 'Block', exact: true }).click();
    await expect(page.getByTestId('user-status')).toHaveText('Blocked');

    api.state.expired = true;
    await pickAction(page, 'Unblock user');
    await expect.poll(() => api.completes()).toBe(2);
    await expect(page.getByTestId('user-action-failed')).toHaveText(SIGNED_IN_AGAIN);
    await expect(page.getByTestId('user-status')).toHaveText('Blocked');
    expect(api.actions.map((action) => action.path)).toEqual([`${USERS_API}/${MAYA}/block`]);
  });

  test("Unblock's 409 for a User not blocked is a banner with no toast and a read again; any other failure carries its reference", async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await pickAction(page, 'Block user');
    await page.getByTestId('block-user').getByRole('button', { name: 'Block', exact: true }).click();
    await expect(page.getByTestId('user-status')).toHaveText('Blocked');
    await expect.poll(() => api.reads.length).toBe(2);

    api.state.actionAnswer = (route) => problem(route, 409, 'user_not_blocked');
    await pickAction(page, 'Unblock user');
    await expect(page.getByTestId('user-action-failed')).toHaveText("This user isn't blocked.");
    await expect(page.getByTestId('toast').filter({ hasText: 'User unblocked' })).toHaveCount(0);
    await expect.poll(() => api.reads.length).toBe(3);

    api.state.actionAnswer = (route) => problem(route, 503, 'unavailable');
    await pickAction(page, 'Unblock user');
    const failed = page.getByTestId('user-action-failed');
    await expect(failed).toContainText("Couldn't unblock the user.");
    await expect(failed).toContainText(TRACE);
    await expect(page.getByTestId('toast').filter({ hasText: 'User unblocked' })).toHaveCount(0);
    await expect(page.getByTestId('user-status')).toHaveText('Blocked');
  });

  test("Revoke's 404, a Session already ended, takes its row away with no toast; any other failure stays in the modal", async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA, '?tab=sessions');
    await expect(sessionRows(page)).toHaveCount(2);
    const modal = page.getByTestId('revoke-session');

    api.state.actionAnswer = (route) => problem(route, 404, 'not_found');
    await sessionRows(page).first().getByRole('button', { name: 'Revoke' }).click();
    await modal.getByRole('button', { name: 'Revoke', exact: true }).click();
    await expect(modal).toBeHidden();
    await expect(sessionRows(page)).toHaveCount(1);
    await expect(page.getByTestId('toast')).toHaveCount(0);
    await expect(page.getByTestId('user-action-failed')).toHaveCount(0);

    api.state.actionAnswer = (route) => problem(route, 503, 'unavailable');
    await sessionRows(page).first().getByRole('button', { name: 'Revoke' }).click();
    await modal.getByRole('button', { name: 'Revoke', exact: true }).click();
    const failed = page.getByTestId('revoke-session-failed');
    await expect(failed).toContainText("Couldn't revoke the session.");
    await expect(failed).toContainText(TRACE);
    await expect(modal).toBeVisible();
    await expect(sessionRows(page)).toHaveCount(1);
    await expect(page.getByTestId('toast')).toHaveCount(0);
  });

  test('a Viewer sees no Actions menu, no Revoke and no Revoke all', async ({ page }) => {
    await answerApi(page);
    await openUser(page, MAYA, '?tab=sessions');
    await expect(sessionRows(page)).toHaveCount(2);
    await expect(page.getByTestId('user-actions')).toHaveCount(0);
    await expect(page.getByRole('button', { name: /revoke|block|delete/i })).toHaveCount(0);
  });

  test('Delete user is last and destructive, types the email to confirm, deletes once, and goes back to Users with a toast', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');

    await pickAction(page, 'Delete user');
    const modal = page.getByTestId('delete-user');
    await expect(modal.getByRole('heading')).toHaveText('Delete maya@example.test?');
    await expect(modal).toContainText(
      'This permanently removes the user, their sessions and sign-in data. The Log keeps its record. This cannot be undone.',
    );
    const field = modal.getByLabel('Type maya@example.test to confirm');
    const confirm = modal.getByRole('button', { name: 'Delete user' });
    await expect(confirm).toHaveAttribute('aria-disabled', 'true');

    // Cancel sends nothing.
    await modal.getByRole('button', { name: 'Cancel' }).click();
    await expect(modal).toBeHidden();
    expect(api.deletes).toEqual([]);

    await pickAction(page, 'Delete user');
    await field.fill('maya@example.test');
    await expect(confirm).not.toHaveAttribute('aria-disabled', 'true');
    expect(await axe(page), 'delete modal').toEqual([]);
    await confirm.click();

    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
    await expect(page.getByTestId('toast')).toHaveText('User deleted');
    await expect(listRows(page)).toHaveCount(2);
    expect(api.deletes).toHaveLength(1);
    expect(api.deletes[0]!.path).toBe(`${USERS_API}/${MAYA}`);
    expect(api.deletes[0]!.body).toBeNull();
    expect(api.deletes[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.deletes[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
  });

  test("Delete user stays disabled until the email is typed exactly, and Enter on a mismatch sends nothing", async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await pickAction(page, 'Delete user');
    const modal = page.getByTestId('delete-user');
    const field = modal.getByLabel('Type maya@example.test to confirm');
    const confirm = modal.getByRole('button', { name: 'Delete user' });

    for (const typed of ['maya@example.tes', 'MAYA@example.test', ' maya@example.test', 'maya@example.test ']) {
      await field.fill(typed);
      await expect(confirm).toHaveAttribute('aria-disabled', 'true');
      await confirm.click({ force: true });
      await field.press('Enter');
    }
    await expect(modal).toBeVisible();
    expect(api.deletes).toEqual([]);
  });

  test('a 404 on Delete user, the User gone meanwhile, is "This no longer exists."', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    api.state.deleteAnswer = (route) => problem(route, 404, 'not_found');

    await pickAction(page, 'Delete user');
    const modal = page.getByTestId('delete-user');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');
    await modal.getByRole('button', { name: 'Delete user' }).click();

    await expect(modal).toBeHidden();
    await expect(page.getByTestId('user-not-found')).toContainText('This no longer exists.');
    await expect(page.getByTestId('toast')).toHaveCount(0);
    expect(api.deletes).toHaveLength(1);
  });

  test('a refused delete stays in its modal: 503 with its reference, and 403', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await pickAction(page, 'Delete user');
    const modal = page.getByTestId('delete-user');
    const failed = page.getByTestId('delete-user-failed');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');

    api.state.deleteAnswer = (route) => problem(route, 503, 'unavailable');
    await modal.getByRole('button', { name: 'Delete user' }).click();
    await expect(failed).toContainText("Couldn't delete the user.");
    await expect(failed).toContainText(TRACE);
    await expect(modal).toBeVisible();
    expect(await axe(page), 'failure').toEqual([]);

    api.state.deleteAnswer = (route) => problem(route, 403, 'access_denied');
    await modal.getByRole('button', { name: 'Delete user' }).click();
    await expect(failed).toHaveText("You can't do this in this session.");
    await expect(modal).toBeVisible();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}$`));
    expect(api.deletes).toHaveLength(2);
  });

  test('Delete user, like Block user, is in the destructive tone, the bad colour', async ({ page }) => {
    await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await page.getByTestId('user-actions').getByRole('button', { name: 'Actions' }).click();
    const bad = await page.evaluate(() => {
      const probe = document.createElement('span');
      probe.style.color = 'var(--gk-color-bad)';
      document.body.append(probe);
      const colour = getComputedStyle(probe).color;
      probe.remove();
      return colour;
    });
    const colourOf = (name: string) => page.getByRole('menuitem', { name }).evaluate((item) => getComputedStyle(item).color);

    expect(await colourOf('Delete user')).toBe(bad);
    expect(await colourOf('Block user')).toBe(bad);
  });

  test("a 401 the renewal answered keeps Delete user's modal open and says nothing was changed, never resending", async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    await pickAction(page, 'Delete user');
    const modal = page.getByTestId('delete-user');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');

    api.state.expired = true;
    await modal.getByRole('button', { name: 'Delete user' }).click();
    await expect.poll(() => api.completes()).toBe(1);
    await expect(page.getByTestId('delete-user-failed')).toHaveText(SIGNED_IN_AGAIN);
    await expect(modal).toBeVisible();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}$`));
    expect(api.deletes).toEqual([]);
  });

  test('a 409 tenant_mismatch on Delete user leaves the modal to the shell banner: no failure banner, no toast, and the page stays', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA);
    api.state.deleteAnswer = (route) => problem(route, 409, 'tenant_mismatch');

    await pickAction(page, 'Delete user');
    const modal = page.getByTestId('delete-user');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');
    await modal.getByRole('button', { name: 'Delete user' }).click();

    await expect.poll(() => api.deletes.length).toBe(1);
    // As DeleteApplicationModal: the shell's banner names both Tenants, and the modal stays for Cancel.
    await expect(modal).toBeVisible();
    await expect(modal.getByRole('button', { name: 'Delete user' })).toBeEnabled();
    await expect(page.getByTestId('delete-user-failed')).toHaveCount(0);
    await expect(page.getByTestId('toast')).toHaveCount(0);
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}$`));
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

  test(`axe finds no violations in the Actions menu, ${scheme}: the menu and a 409's banner`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW);
    await expect(page.getByTestId('user-actions')).toBeVisible();
    expect(await axe(page), 'menu').toEqual([]);

    api.state.sendAnswer = (route) => problem(route, 409, 'user_has_password');
    await pickAction(page, 'Send verification email');
    await expect(page.getByTestId('user-action-failed')).toHaveText('This user already has a password.');
    expect(await axe(page), 'banner').toEqual([]);
  });

  test(`axe finds no violations in Block user and Revoke, ${scheme}: the modals, the Blocked badge and the Revoke column`, async ({ page }) => {
    await page.emulateMedia({ colorScheme: scheme });
    await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA, '?tab=sessions');
    await expect(sessionRows(page)).toHaveCount(2);
    expect(await axe(page), 'revoke column').toEqual([]);

    await sessionRows(page).first().getByRole('button', { name: 'Revoke' }).click();
    await expect(page.getByTestId('revoke-session')).toBeVisible();
    expect(await axe(page), 'revoke modal').toEqual([]);
    await page.keyboard.press('Escape');

    await pickAction(page, 'Block user');
    await expect(page.getByTestId('block-user')).toBeVisible();
    expect(await axe(page), 'block modal').toEqual([]);
    await page.getByTestId('block-user').getByRole('button', { name: 'Block', exact: true }).click();
    await expect(page.getByTestId('user-status')).toHaveText('Blocked');
    expect(await axe(page), 'blocked').toEqual([]);
  });
}

test.describe('Export data (Story 5.8)', () => {
  test('an Owner sees Export data before Delete user, for every status, and Editors and Viewers never do', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    const menu = page.getByTestId('user-actions');

    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await menu.getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Block user', 'Export data', 'Erase data', 'Delete user']);
    await page.keyboard.press('Escape');

    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');
    await menu.getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Send verification email', 'Block user', 'Export data', 'Erase data', 'Delete user']);
    // Not in the destructive tone: it changes nothing.
    const bad = await page.getByRole('menuitem', { name: 'Delete user' }).evaluate((item) => getComputedStyle(item).color);
    expect(await page.getByRole('menuitem', { name: 'Export data' }).evaluate((item) => getComputedStyle(item).color)).not.toBe(bad);
    await page.keyboard.press('Escape');

    api.state.tenantCapabilities = EDITOR;
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await menu.getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Block user', 'Delete user']);
    await page.keyboard.press('Escape');

    api.state.tenantCapabilities = VIEWER;
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await expect(menu).toHaveCount(0);
    await expect(page.getByText('Export data')).toHaveCount(0);
    expect(api.exports).toHaveLength(0);
  });

  test('Export data downloads the body untouched under the server\'s file name, once, with a toast', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');

    const download = page.waitForEvent('download');
    await pickAction(page, 'Export data');
    const file = await download;

    expect(file.suggestedFilename()).toBe(exportName(MAYA));
    const stream = await file.createReadStream();
    const chunks: Buffer[] = [];
    for await (const chunk of stream) chunks.push(chunk as Buffer);
    expect(Buffer.concat(chunks).toString('utf8')).toBe(exportBody(MAYA));
    await expect(page.getByTestId('toast')).toHaveText('Export downloaded');
    await expect(page.getByTestId('user-action-failed')).toHaveCount(0);
    // No modal opened, and the page stays on the User.
    await expect(page.getByRole('dialog')).toHaveCount(0);
    await expect(title(page)).toHaveText('maya@example.test');

    expect(api.exports).toHaveLength(1);
    expect(api.exports[0]!.path).toBe(`${USERS_API}/${MAYA}/export`);
    expect(api.exports[0]!.body).toBeNull();
    expect(api.exports[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.exports[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
  });

  test('Export data is aria-disabled while it runs, and a second press sends nothing', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    let release: () => void = () => {};
    const held = new Promise<void>((resolve) => (release = resolve));
    api.state.exportAnswer = async (route) => {
      await held;
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: { 'Content-Disposition': `attachment; filename="${exportName(MAYA)}"` },
        body: exportBody(MAYA),
      });
    };
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');

    await pickAction(page, 'Export data');
    await expect.poll(() => api.exports.length).toBe(1);
    await page.getByTestId('user-actions').getByRole('button', { name: 'Actions' }).click();
    const item = page.getByRole('menuitem', { name: 'Export data' });
    await expect(item).toHaveAttribute('aria-disabled', 'true');
    await item.click({ force: true });
    await page.keyboard.press('Escape');

    const download = page.waitForEvent('download');
    release();
    await download;
    await expect(page.getByTestId('toast')).toHaveText('Export downloaded');
    expect(api.exports).toHaveLength(1);

    await page.getByTestId('user-actions').getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem', { name: 'Export data' })).not.toHaveAttribute('aria-disabled', 'true');
  });

  test('a refused export is a banner with its reference and no download; a 404 is "This no longer exists."', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    const banner = page.getByTestId('user-action-failed');
    let downloads = 0;
    page.on('download', () => (downloads += 1));

    // A 403: the Owner's role was taken meanwhile.
    api.state.exportAnswer = (route) => problem(route, 403, 'access_denied');
    await pickAction(page, 'Export data');
    await expect(banner).toBeVisible();
    await expect(page.getByTestId('toast')).toHaveCount(0);

    // A 503 with no body: its text and the reference "unavailable".
    api.state.exportAnswer = (route) => route.fulfill({ status: 503 });
    await pickAction(page, 'Export data');
    await expect(banner).toContainText("Couldn't export the user's data.");
    await expect(banner).toContainText('unavailable');
    expect(await axe(page), 'export failure').toEqual([]);

    // Any other refusal names its code and trace ID.
    api.state.exportAnswer = (route) => problem(route, 500, 'internal_error');
    await pickAction(page, 'Export data');
    await expect(banner).toContainText("Couldn't export the user's data.");
    await expect(banner).toContainText(TRACE);

    // The User gone meanwhile.
    api.state.exportAnswer = (route) => problem(route, 404, 'not_found');
    await pickAction(page, 'Export data');
    await expect(page.getByTestId('user-not-found')).toContainText('This no longer exists.');
    await expect(page.getByTestId('toast')).toHaveCount(0);
    expect(downloads).toBe(0);
    expect(api.exports).toHaveLength(4);
  });
});

test.describe('Erase data (Story 5.9)', () => {
  const ERASE_BODY =
    'This permanently removes the user, their sessions and sign-in data, and the personal detail (email, IP address, User-Agent) of their events in the Log. The Log keeps its record of the events themselves. This cannot be undone.';

  test('an Owner sees Erase data after Export data, in the destructive tone, and Editors and Viewers never do', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    const menu = page.getByTestId('user-actions');

    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await menu.getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Block user', 'Export data', 'Erase data', 'Delete user']);
    const colourOf = (name: string) => page.getByRole('menuitem', { name }).evaluate((item) => getComputedStyle(item).color);
    expect(await colourOf('Erase data')).toBe(await colourOf('Delete user'));
    await page.keyboard.press('Escape');

    api.state.tenantCapabilities = EDITOR;
    await openUser(page, NEW);
    await expect(title(page)).toHaveText('new@example.test');
    await menu.getByRole('button', { name: 'Actions' }).click();
    await expect(page.getByRole('menuitem')).toHaveText(['Send verification email', 'Block user', 'Delete user']);
    await page.keyboard.press('Escape');

    api.state.tenantCapabilities = VIEWER;
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');
    await expect(menu).toHaveCount(0);
    await expect(page.getByText('Erase data')).toHaveCount(0);
    expect(api.erasures).toHaveLength(0);
  });

  test('Erase data types the email to confirm, erases once, and goes back to Users with "User erased"', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    await openUser(page, MAYA);
    await expect(title(page)).toHaveText('maya@example.test');

    await pickAction(page, 'Erase data');
    const modal = page.getByTestId('erase-user');
    await expect(modal.getByRole('heading')).toHaveText("Erase maya@example.test's data?");
    await expect(modal).toContainText(ERASE_BODY);
    const field = modal.getByLabel('Type maya@example.test to confirm');
    const confirm = modal.getByRole('button', { name: 'Erase data' });
    await expect(confirm).toHaveAttribute('aria-disabled', 'true');

    // A mismatch by case or space keeps it disabled, and sends nothing.
    for (const typed of ['MAYA@example.test', ' maya@example.test']) {
      await field.fill(typed);
      await expect(confirm).toHaveAttribute('aria-disabled', 'true');
      await confirm.click({ force: true });
    }

    // Cancel sends nothing.
    await modal.getByRole('button', { name: 'Cancel' }).click();
    await expect(modal).toBeHidden();
    expect(api.erasures).toEqual([]);

    await pickAction(page, 'Erase data');
    await field.fill('maya@example.test');
    await expect(confirm).not.toHaveAttribute('aria-disabled', 'true');
    expect(await axe(page), 'erase modal').toEqual([]);
    await confirm.click();

    await expect(page).toHaveURL(new RegExp(`${USERS}$`));
    await expect(page.getByTestId('toast')).toHaveText('User erased');
    await expect(listRows(page)).toHaveCount(2);
    expect(api.erasures).toHaveLength(1);
    expect(api.erasures[0]!.path).toBe(`${USERS_API}/${MAYA}/erase`);
    expect(api.erasures[0]!.method).toBe('POST');
    expect(api.erasures[0]!.body).toBeNull();
    expect(api.erasures[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.erasures[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
    expect(api.deletes).toEqual([]);
  });

  test('a 404 on Erase data, the User gone meanwhile, is "This no longer exists."', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    await openUser(page, MAYA);
    api.state.eraseAnswer = (route) => problem(route, 404, 'not_found');

    await pickAction(page, 'Erase data');
    const modal = page.getByTestId('erase-user');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');
    await modal.getByRole('button', { name: 'Erase data' }).click();

    await expect(modal).toBeHidden();
    await expect(page.getByTestId('user-not-found')).toContainText('This no longer exists.');
    await expect(page.getByTestId('toast')).toHaveCount(0);
    expect(api.erasures).toHaveLength(1);
  });

  test('a refused erasure stays in its modal: 503 with its reference, and 403', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    await openUser(page, MAYA);
    await pickAction(page, 'Erase data');
    const modal = page.getByTestId('erase-user');
    const failed = page.getByTestId('erase-user-failed');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');

    api.state.eraseAnswer = (route) => problem(route, 503, 'unavailable');
    await modal.getByRole('button', { name: 'Erase data' }).click();
    await expect(failed).toContainText("Couldn't erase the user's data.");
    await expect(failed).toContainText(TRACE);
    await expect(modal).toBeVisible();

    api.state.eraseAnswer = (route) => problem(route, 403, 'access_denied');
    await modal.getByRole('button', { name: 'Erase data' }).click();
    await expect(failed).toHaveText("You can't do this in this session.");
    await expect(modal).toBeVisible();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}$`));
    expect(api.erasures).toHaveLength(2);
  });

  test("a 401 the renewal answered keeps Erase data's modal open and says nothing was changed, never resending", async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    await openUser(page, MAYA);
    await pickAction(page, 'Erase data');
    const modal = page.getByTestId('erase-user');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');

    api.state.expired = true;
    await modal.getByRole('button', { name: 'Erase data' }).click();
    await expect.poll(() => api.completes()).toBe(1);
    await expect(page.getByTestId('erase-user-failed')).toHaveText(SIGNED_IN_AGAIN);
    await expect(modal).toBeVisible();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}$`));
    expect(api.erasures).toEqual([]);
  });

  test('a 409 tenant_mismatch on Erase data leaves the modal to the shell banner: no failure banner, no toast, and the page stays', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: OWNER });
    await openUser(page, MAYA);
    api.state.eraseAnswer = (route) => problem(route, 409, 'tenant_mismatch');

    await pickAction(page, 'Erase data');
    const modal = page.getByTestId('erase-user');
    await modal.getByLabel('Type maya@example.test to confirm').fill('maya@example.test');
    await modal.getByRole('button', { name: 'Erase data' }).click();

    await expect.poll(() => api.erasures.length).toBe(1);
    // As DeleteUserModal: the shell's banner names both Tenants, and the modal stays for Cancel.
    await expect(modal).toBeVisible();
    await expect(modal.getByRole('button', { name: 'Erase data' })).toBeEnabled();
    await expect(page.getByTestId('erase-user-failed')).toHaveCount(0);
    await expect(page.getByTestId('toast')).toHaveCount(0);
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}$`));
  });
});

test.describe('Roles & permissions (Story 5.7)', () => {
  const rolesCard = (page: Page) => page.getByTestId('user-roles-card');
  const permissionsCard = (page: Page) => page.getByTestId('user-permissions');
  const assignModal = (page: Page) => page.getByRole('dialog', { name: 'Assign role' });
  const toast = (page: Page) => page.getByTestId('toast');

  test("a Viewer sees the User's Roles, each linking to its page, and its effective Permissions, with no Assign or Remove", async ({ page }) => {
    await answerApi(page);
    await openUser(page, MAYA);

    await tab(page, 'Roles & permissions').click();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}\\?tab=roles$`));
    await expect(page.getByTestId('user-role-name')).toHaveText(['Support']);
    await expect(page.getByTestId('user-role-name')).toHaveAttribute('href', `/tenants/${TENANT}/roles/${SUPPORT.id}`);
    await expect(permissionsCard(page).getByRole('columnheader')).toHaveText(['Permission', 'API']);
    await expect(page.getByTestId('user-permission-value')).toHaveText(['orders:read']);
    await expect(page.getByTestId('user-permission-api')).toHaveText(['Orders']);
    await expect(page.getByTestId('user-role-assign')).toHaveCount(0);
    await expect(page.getByTestId('user-role-remove')).toHaveCount(0);
    await expect(page.getByTestId('tenant-view-only')).toHaveText(VIEW_ONLY);
    expect(await axe(page)).toEqual([]);

    // The tab survives a reload.
    await page.reload();
    await expect(tab(page, 'Roles & permissions')).toHaveAttribute('aria-selected', 'true');
    await expect(page.getByTestId('user-role-name')).toHaveText(['Support']);
  });

  test('a Viewer sees "No roles assigned" and "No permissions", with no Assign', async ({ page }) => {
    await answerApi(page);
    await openUser(page, NEW, '?tab=roles');

    await expect(rolesCard(page)).toContainText('No roles assigned');
    await expect(rolesCard(page).getByRole('button', { name: 'Assign' })).toHaveCount(0);
    await expect(permissionsCard(page)).toContainText('No permissions');
  });

  test('an Editor assigns a Role from the empty state, with a toast, and its Permissions show, noting an API whose RBAC is off', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW, '?tab=roles');

    await expect(rolesCard(page)).toContainText('No roles assigned');
    // The empty state's Assign, as well as the card header's.
    await expect(rolesCard(page).getByRole('button', { name: 'Assign' })).toHaveCount(2);
    await rolesCard(page).getByRole('button', { name: 'Assign' }).last().click();
    await expect(assignModal(page)).toBeVisible();
    await expect(assignModal(page).getByLabel('Role')).toBeFocused();
    await expect(assignModal(page).getByLabel('Role').locator('option')).toHaveText(['Choose a role', 'Billing', 'Support']);
    expect(await axe(page), 'assign modal').toEqual([]);

    // Nothing chosen: refused before anything is sent.
    await page.getByTestId('assign-user-role-submit').click();
    await expect(assignModal(page)).toContainText('Choose a role.');
    expect(api.roleWrites).toHaveLength(0);

    await assignModal(page).getByLabel('Role').selectOption({ label: 'Billing' });
    await page.getByTestId('assign-user-role-submit').click();

    await expect(toast(page)).toHaveText('Role assigned');
    await expect(assignModal(page)).toHaveCount(0);
    await expect(page.getByTestId('user-role-name')).toHaveText(['Billing']);
    await expect(page.getByTestId('user-permission-value')).toHaveText(['invoices:write', 'orders:read']);
    await expect(page.getByTestId('user-permission-api').first()).toContainText('RBAC is off for this API');
    await expect(page.getByTestId('user-permission-rbac-off')).toHaveCount(1);
    expect(await axe(page), 'assigned').toEqual([]);
    expect(api.roleWrites).toHaveLength(1);
    expect(api.roleWrites[0]!.method).toBe('POST');
    expect(api.roleWrites[0]!.path).toBe(`${USERS_API}/${NEW}/roles`);
    expect(JSON.parse(api.roleWrites[0]!.body!)).toEqual({ role: BILLING.id });
    expect(api.roleWrites[0]!.headers['x-gatekeep-csrf']).toBe(CSRF);
    expect(api.roleWrites[0]!.headers['x-gatekeep-tenant']).toBe(TENANT);
  });

  test('Remove confirms first, naming the Role and the email, then the row goes with a toast', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA, '?tab=roles');

    await page.getByTestId('user-role-remove').click();
    const modal = page.getByTestId('remove-user-role');
    await expect(modal.getByRole('heading')).toHaveText('Remove Support?');
    await expect(modal).toContainText("maya@example.test loses this role's permissions from their next token.");
    expect(await axe(page), 'remove modal').toEqual([]);

    // Cancel sends nothing.
    await page.keyboard.press('Escape');
    await expect(modal).toBeHidden();
    expect(api.roleWrites).toHaveLength(0);

    await page.getByTestId('user-role-remove').click();
    await modal.getByRole('button', { name: 'Remove role' }).click();
    await expect(toast(page)).toHaveText('Role removed');
    await expect(rolesCard(page)).toContainText('No roles assigned');
    await expect(permissionsCard(page)).toContainText('No permissions');
    await expect(page.getByTestId('user-role-assign')).toBeFocused();
    expect(api.roleWrites).toHaveLength(1);
    expect(api.roleWrites[0]!.method).toBe('DELETE');
    expect(api.roleWrites[0]!.path).toBe(`${USERS_API}/${MAYA}/roles/${SUPPORT.id}`);
  });

  test('A Role held since is 409 inline: the card reads the Roles again and the select no longer offers it', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW, '?tab=roles');

    await rolesCard(page).getByRole('button', { name: 'Assign' }).first().click();
    await expect(assignModal(page).getByLabel('Role').locator('option')).toHaveText(['Choose a role', 'Billing', 'Support']);
    await assignModal(page).getByLabel('Role').selectOption({ label: 'Billing' });
    // Assigned elsewhere since the tab read: the server answers 409 user_role_taken.
    api.state.userRoles[NEW] = [BILLING.id];
    await page.getByTestId('assign-user-role-submit').click();

    await expect(assignModal(page)).toContainText('This user already has that role.');
    await expect(assignModal(page).getByLabel('Role')).toBeFocused();
    await expect(assignModal(page).getByLabel('Role').locator('option')).toHaveText(['Choose a role', 'Support']);
    await expect(page.getByTestId('user-role-name')).toHaveText(['Billing']);
    expect(api.roleWrites).toHaveLength(1);
  });

  test('A Role gone since is 404 inline once the User reads as there: the Roles are read again without it', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, NEW, '?tab=roles');

    await rolesCard(page).getByRole('button', { name: 'Assign' }).first().click();
    await assignModal(page).getByLabel('Role').selectOption({ label: 'Billing' });
    // Deleted since the modal read the Roles: the assignment is 404, and the User's Roles read again are there.
    api.state.tenantRoles = [SUPPORT];
    await page.getByTestId('assign-user-role-submit').click();

    await expect(assignModal(page)).toContainText('That role no longer exists. Choose another.');
    await expect(assignModal(page).getByLabel('Role').locator('option')).toHaveText(['Choose a role', 'Support']);
    await expect(assignModal(page).getByLabel('Role')).toBeFocused();
    await expect(page.getByTestId('assign-user-role-failed')).toHaveCount(0);

    // A re-check that fails itself says nothing of the Role: the failure banner, the choice kept.
    await assignModal(page).getByLabel('Role').selectOption({ label: 'Support' });
    api.state.assignAnswer = (route) => problem(route, 404, 'not_found');
    api.state.rolesReadAnswer = (route) => route.fulfill({ status: 503 });
    await page.getByTestId('assign-user-role-submit').click();
    await expect(page.getByTestId('assign-user-role-failed')).toContainText("Couldn't assign the role.");
    await expect(assignModal(page).getByLabel('Role')).toHaveValue(SUPPORT.id);
    await expect(assignModal(page)).not.toContainText('That role no longer exists.');
  });

  test('The 50-Role limit shows inline, and "No roles to assign." links to Roles when the User holds every Role', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: EDITOR });
    await openUser(page, MAYA, '?tab=roles');

    await page.getByTestId('user-role-assign').click();
    await expect(assignModal(page).getByLabel('Role').locator('option')).toHaveText(['Choose a role', 'Billing']);
    api.state.assignAnswer = (route) =>
      route.fulfill({
        status: 400,
        contentType: 'application/problem+json',
        body: JSON.stringify({ code: 'user_role_invalid', traceId: TRACE, errors: [{ field: 'roles', index: null, reason: 'too_many' }] }),
      });
    await assignModal(page).getByLabel('Role').selectOption({ label: 'Billing' });
    await page.getByTestId('assign-user-role-submit').click();
    await expect(assignModal(page)).toContainText('This user already has 50 roles. Remove one first.');
    await expect(assignModal(page).getByLabel('Role')).toBeFocused();
    await page.keyboard.press('Escape');
    await expect(assignModal(page)).toHaveCount(0);

    // Holding every Role, the modal offers none.
    api.state.userRoles[MAYA] = [SUPPORT.id, BILLING.id];
    await page.reload();
    await page.getByTestId('user-role-assign').click();
    await expect(page.getByTestId('assign-user-role-none')).toContainText('No roles to assign.');
    await expect(page.getByTestId('assign-user-role-submit')).toHaveCount(0);
    await page.getByTestId('assign-user-role-roles-link').click();
    await expect(page).toHaveURL(new RegExp(`/tenants/${TENANT}/roles$`));
  });

  test('"No roles to assign." when the Tenant has no Roles at all', async ({ page }) => {
    await answerApi(page, { tenantCapabilities: EDITOR, tenantRoles: [] });
    await openUser(page, NEW, '?tab=roles');

    await rolesCard(page).getByRole('button', { name: 'Assign' }).first().click();
    await expect(page.getByTestId('assign-user-role-none')).toContainText('No roles to assign.');
    await expect(page.getByTestId('assign-user-role-submit')).toHaveCount(0);
    await expect(page.getByTestId('assign-user-role-roles-link')).toHaveAttribute('href', `/tenants/${TENANT}/roles`);
  });

  test("A refused read of the User's Roles is the forbidden page, as on the Role pages", async ({ page }) => {
    const api = await answerApi(page);
    api.state.rolesReadAnswer = (route) => problem(route, 403, 'access_denied');
    // Not openUser: the User page gives way to the forbidden page as soon as the tab's read is refused.
    await page.goto(`${USERS}/${MAYA}?tab=roles`);

    await expect(page.getByTestId('forbidden')).toBeVisible();
    await expect(page.getByTestId('forbidden-reference')).toContainText(TRACE);
    await expect(page.getByTestId('user-roles')).toHaveCount(0);
  });
});

test.describe('History (Story 7.6)', () => {
  const LIMITED = "Raw detail is limited by role, and yours can't see it.";
  const history = (page: Page) => page.getByTestId('user-history');
  const historyRows = (page: Page) => history(page).getByRole('table').locator('tbody tr');
  const drawer = (page: Page) => page.getByTestId('log-event');
  const isOpen = (page: Page) => drawer(page).evaluate((element) => (element as HTMLDialogElement).open);

  test("a Viewer sees the User's events by its usr_ ID, and a row's drawer has the summary and the limited note, never the detail", async ({ page }) => {
    const api = await answerApi(page);
    await openUser(page, MAYA);

    await expect(page.getByRole('tab')).toHaveText(['Details', 'Sessions & devices', 'Roles & permissions', 'History']);
    await tab(page, 'History').click();
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}\\?tab=history$`));
    await expect(history(page).getByRole('table').locator('thead th')).toHaveText(['Time (UTC)', 'Type', 'Description', 'Application']);
    await expect(historyRows(page)).toHaveCount(3);
    await expect(historyRows(page).first()).toContainText('2026-12-06 09:00:03');
    await expect(historyRows(page).first().locator('[data-badge="code"]')).toHaveText('sessions.session.started');
    await expect(historyRows(page).first().locator('[data-gk-row-link]')).toHaveText("A User's Session started.");
    await expect(historyRows(page).first()).toContainText(CLIENT_REF);
    expect(api.logReads).toHaveLength(1);
    expect(api.logReads[0]!.get('user')).toBe(MAYA);
    expect(api.logReads[0]!.get('cursor')).toBeNull();

    await historyRows(page).first().locator('td').first().click();
    await expect.poll(() => isOpen(page)).toBe(true);
    expect(api.eventReads).toEqual([api.state.history[0]!.id]);
    await expect(historyRows(page).first()).toHaveAttribute('aria-current', 'true');
    await expect(drawer(page).getByText(LIMITED)).toBeVisible();
    await expect(drawer(page).locator('[data-badge="code"]')).toHaveText('sessions.session.started');
    await expect(drawer(page).locator('dl dt')).toHaveText(['Time (UTC)', 'Actor', 'Target', 'User', 'Application']);
    await expect(drawer(page).locator('[data-event-raw]')).toHaveCount(0);
    await expect(drawer(page).getByRole('button', { name: /JSON/ })).toHaveCount(0);
    const html = await page.evaluate(() => document.documentElement.outerHTML);
    for (const planted of [HASH, DETAIL.ipAddress, DETAIL.userAgent, DETAIL.email]) expect(html).not.toContain(planted);

    // Esc closes it, and the drawer isn't kept in the URL.
    await page.keyboard.press('Escape');
    await expect.poll(() => isOpen(page)).toBe(false);
    await expect(page).toHaveURL(new RegExp(`${USERS}/${MAYA}\\?tab=history$`));

    // The tab survives a reload.
    await page.reload();
    await expect(tab(page, 'History')).toHaveAttribute('aria-selected', 'true');
    await expect(historyRows(page)).toHaveCount(3);
  });

  test("an Editor's row, opened from the keyboard, shows the raw JSON with Copy JSON and the detail rows", async ({ page, context }) => {
    await context.grantPermissions(['clipboard-read', 'clipboard-write']);
    const api = await answerApi(page, { tenantCapabilities: EDITOR, raw: true });
    await openUser(page, MAYA, '?tab=history');
    const event = api.state.history[1]!;

    const link = historyRows(page).nth(1).locator('[data-gk-row-link]');
    await link.focus();
    await page.keyboard.press('Enter');
    await expect.poll(() => isOpen(page)).toBe(true);
    expect(api.eventReads).toEqual([event.id]);
    await expect(drawer(page).locator('dl dt')).toHaveText(['Time (UTC)', 'Actor', 'Target', 'User', 'Application', 'IP address', 'User-Agent', 'Email']);
    const viewer = drawer(page).getByRole('region', { name: 'Raw event' });
    await expect(viewer).toContainText(HASH);
    await expect(viewer).toContainText(DETAIL.email);
    await expect(drawer(page).getByText(LIMITED)).toHaveCount(0);

    await drawer(page).getByRole('button', { name: 'Copy JSON' }).click();
    await expect(drawer(page).getByRole('button', { name: 'Copied JSON' })).toBeVisible();
    const copied = JSON.parse(await page.evaluate(() => navigator.clipboard.readText()));
    expect(copied).toEqual(opened(event, true).raw);

    await drawer(page).getByRole('button', { name: 'Close' }).click();
    await expect.poll(() => isOpen(page)).toBe(false);
  });

  test('a User with no events shows "No events yet"', async ({ page }) => {
    await answerApi(page, { history: [] });
    await openUser(page, NEW, '?tab=history');

    await expect(history(page)).toContainText('No events yet');
    await expect(page.getByTestId('user-history-load-more')).toHaveCount(0);
  });

  test("a failed read is a banner with the server's reference and Retry, which reads again", async ({ page }) => {
    const api = await answerApi(page);
    api.state.logsAnswer = (route) => problem(route, 503, 'unavailable');
    await openUser(page, MAYA, '?tab=history');

    const failed = page.getByTestId('user-history-failed');
    await expect(failed).toContainText(TRACE);
    expect(api.logReads).toHaveLength(1);

    api.state.logsAnswer = null;
    await failed.getByRole('button', { name: 'Retry' }).click();
    await expect(historyRows(page)).toHaveCount(3);
    await expect(failed).toHaveCount(0);
    expect(api.logReads).toHaveLength(2);
    expect(api.logReads[1]!.get('user')).toBe(MAYA);
  });

  test('more than 50 events: Load more sends the cursor and appends the next page; a failure offers Retry', async ({ page }) => {
    const api = await answerApi(page, { history: historyEvents(62) });
    await openUser(page, MAYA, '?tab=history');

    await expect(historyRows(page)).toHaveCount(50);
    const load = page.getByTestId('user-history-load-more');
    api.state.logsAnswer = (route) => route.fulfill({ status: 503 });
    await load.click();
    const failed = page.getByTestId('user-history-more-failed');
    await expect(failed).toBeVisible();
    await expect(historyRows(page)).toHaveCount(50);

    api.state.logsAnswer = null;
    await failed.getByRole('button', { name: 'Retry' }).click();
    await expect(historyRows(page)).toHaveCount(62);
    await expect(load).toHaveCount(0);
    const last = api.logReads[api.logReads.length - 1]!;
    expect(last.get('user')).toBe(MAYA);
    expect(last.get('cursor')).toBe(api.state.history[49]!.id);
  });

  test('without tenant.logs.read there is no History tab and no Log read', async ({ page }) => {
    const api = await answerApi(page, { tenantCapabilities: VIEWER.filter((c) => c !== 'tenant.logs.read') });
    await openUser(page, MAYA, '?tab=history');

    await expect(page.getByRole('tab')).toHaveText(['Details', 'Sessions & devices', 'Roles & permissions']);
    await expect(history(page)).toHaveCount(0);
    expect(api.logReads).toHaveLength(0);
  });

  for (const scheme of ['light', 'dark'] as const) {
    test(`axe finds no violations on the History tab, ${scheme}: the events, the drawer and "No events yet"`, async ({ page }) => {
      await page.emulateMedia({ colorScheme: scheme });
      await answerApi(page, { tenantCapabilities: EDITOR, raw: true });

      await openUser(page, MAYA, '?tab=history');
      await expect(historyRows(page)).toHaveCount(3);
      expect(await axe(page), 'events').toEqual([]);

      await historyRows(page).first().locator('td').first().click();
      await expect(drawer(page).locator('[data-event-raw]')).toHaveCount(1);
      expect(await axe(page), 'drawer').toEqual([]);
      await page.keyboard.press('Escape');
      await expect.poll(() => isOpen(page)).toBe(false);
    });
  }

  test('axe finds no violations on an empty History tab', async ({ page }) => {
    await answerApi(page, { history: [] });
    await openUser(page, NEW, '?tab=history');
    await expect(history(page)).toContainText('No events yet');
    expect(await axe(page)).toEqual([]);
  });
});
