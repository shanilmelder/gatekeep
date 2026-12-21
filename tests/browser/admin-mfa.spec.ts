// Story 6.4: the Multi-factor auth page, its Require MFA control and Factors, its header Save and lowering's confirming
// modal, in the built Admin Dashboard served by the built Host.Admin (admin-host.mjs) under its real CSP, from localhost,
// since WebAuthn takes no IP address as an RP ID. The Admin API is answered by route interception; the lowering's sheet by
// a Chromium virtual authenticator over CDP, as in admin-tenant-delete.spec.ts. The server's rules (Owner only, the fresh
// assertion for Always to Never, one event per change, the 400s) are MfaPolicyApiTests'; here, what the page makes of the
// answers.

import AxeBuilder from '@axe-core/playwright';
import { generateKeyPairSync, randomBytes } from 'node:crypto';
import { expect, test, type CDPSession, type Page, type Request, type Route } from '@playwright/test';
import { watchCsp } from './csp-watch';

const SESSION = '/api/v1/deployment/session';
const CAPABILITIES = '/api/v1/deployment/capabilities';
const MY_TENANTS = '/api/v1/deployment/my-tenants';
const COMPLETE = '/api/v1/deployment/assertions/complete';
const CSRF = 'M'.repeat(43);
const ADMIN_ID = '01900000-0000-7000-8000-000000000604';
const TENANT = `ten_${'a'.repeat(25)}a`;
const PAGE = `/tenants/${TENANT}/mfa`;
const MFA = `/api/v1/tenants/${TENANT}/settings/mfa`;
const BEGIN = `/api/v1/tenants/${TENANT}/assertions`;
const LABEL = `/api/v1/tenants/${TENANT}/label`;
const TRACE = 'c'.repeat(32);
const ACTION = 'tenant.mfa_policy.manage';

const TENANT_VIEWER = ['tenant.configuration.read', 'tenant.users.read', 'tenant.logs.read'];
const TENANT_EDITOR = [...TENANT_VIEWER, 'tenant.log_detail.read', 'tenant.applications.manage', 'tenant.settings.manage', 'tenant.connections.toggle'];
const TENANT_OWNER = [...TENANT_EDITOR, 'tenant.label.manage', 'tenant.password_policy.manage', 'tenant.mfa_policy.manage'];

const PROMPT = "Confirm it's you with your security key or passkey.";
const CANCELLED = 'Confirmation cancelled. Nothing was changed.';
const REFUSED = "That credential wasn't recognised.";

type Policy = 'never' | 'always';
interface Settings {
  policy: Policy;
  factors: { totp: boolean; securityKey: boolean };
  /** Story 6.9a: stored under Always too, where it counts for nothing. */
  emailRecovery: boolean;
}

/** Whether email recovery counts: only under Never. */
const recoveryCounts = (settings: Settings) => settings.policy === 'never' && settings.emailRecovery;

const json = (route: Route, status: number, body: unknown) => route.fulfill({ status, contentType: 'application/json', body: JSON.stringify(body) });
const problem = (route: Route, status: number, code: string) =>
  route.fulfill({ status, contentType: 'application/problem+json', body: JSON.stringify({ code, traceId: TRACE }) });

interface State {
  capabilities: string[];
  settings: Settings;
  /** Whether a passed complete left a grant for the action in this Tenant. */
  grant: boolean;
  /** Replaces the read's answer, such as with a 503. */
  readAnswer: ((route: Route) => Promise<void>) | null;
  /** Replaces the complete's answer, such as with a 400. */
  completeAnswer: ((route: Route) => Promise<void>) | null;
  /** Holds each begin until released, so the sheet's prompt stays in view. */
  holdBegin: Promise<void> | null;
}

/**
 * The Admin API, for an Owner of a Dev Tenant with Never and both Factors unless a test says otherwise. The save follows
 * the server: lowering Always to Never needs the grant, which it uses up; anything else stores what it was sent.
 */
async function answerApi(page: Page, baseURL: string, initial: Partial<State> = {}) {
  const log: string[] = [];
  const requests: Request[] = [];
  const state: State = {
    capabilities: TENANT_OWNER,
    settings: { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: false },
    grant: false,
    readAnswer: null,
    completeAnswer: null,
    holdBegin: null,
    ...initial,
  };
  await page.route(
    (url) => url.pathname.startsWith('/api/'),
    async (route) => {
      const request = route.request();
      const method = request.method();
      const pathname = new URL(request.url()).pathname;
      log.push(`${method} ${pathname}`);
      requests.push(request);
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
      if (pathname === MFA && method === 'GET') return state.readAnswer ? state.readAnswer(route) : json(route, 200, state.settings);
      if (pathname === MFA && method === 'PUT') {
        const body = request.postDataJSON() as Omit<Settings, 'emailRecovery'> & { emailRecovery?: boolean };
        // Left out, email recovery keeps its stored value.
        const sent: Settings = { ...body, emailRecovery: body.emailRecovery ?? state.settings.emailRecovery };
        const lowers = (state.settings.policy === 'always' && sent.policy === 'never') || (!recoveryCounts(state.settings) && recoveryCounts(sent));
        if (lowers) {
          if (!state.grant) return problem(route, 403, 'fresh_assertion_required');
          state.grant = false;
        }
        state.settings = sent;
        return json(route, 200, state.settings);
      }
      if (pathname === BEGIN) {
        if (state.holdBegin) await state.holdBegin;
        return json(route, 200, {
          challenge: randomBytes(32).toString('base64url'),
          rpId: new URL(baseURL).hostname,
          timeout: 300000,
          userVerification: 'required',
          allowCredentials: [],
        });
      }
      if (pathname === COMPLETE) {
        if (state.completeAnswer) return state.completeAnswer(route);
        state.grant = true;
        return route.fulfill({ status: 204 });
      }
      return route.fulfill({ status: 404 });
    },
  );
  return { log, requests, state, count: (entry: string) => log.filter((line) => line === entry).length };
}

/** A virtual CTAP2 authenticator holding the Admin's resident credential, verifying and presenting by itself. */
async function authenticator(page: Page, rpId: string) {
  const cdp: CDPSession = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'usb',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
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
  /** An authenticator that can't verify the user ends the ceremony with NotAllowedError, as a cancel does. */
  const cancelling = (on: boolean) => cdp.send('WebAuthn.setUserVerified', { authenticatorId, isUserVerified: !on });
  return { cancelling };
}

async function axe(page: Page) {
  // Only finite animations settle: a pending button's spinner runs until the request answers.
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
const policy = (page: Page, name: 'Never' | 'Always') => page.getByRole('radiogroup', { name: 'Require MFA' }).getByRole('radio', { name });
const totp = (page: Page) => page.getByTestId('mfa-totp');
const securityKey = (page: Page) => page.getByTestId('mfa-security-key');
const save = (page: Page) => page.getByTestId('mfa-save');
const emailRecovery = (page: Page) => page.getByTestId('mfa-email-recovery');
const recoveryDialog = (page: Page) => page.getByRole('dialog', { name: 'Allow email recovery?' });
const lowerDialog = (page: Page) => page.getByRole('dialog', { name: 'Stop requiring MFA?' });
const confirmLower = (page: Page) => lowerDialog(page).getByRole('button', { name: 'Stop requiring MFA' });
const puts = (api: { requests: Request[] }) => api.requests.filter((r) => r.method() === 'PUT' && new URL(r.url()).pathname === MFA);

test.use({ viewport: { width: 1280, height: 900 } });
watchCsp(test);

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`Multi-factor auth in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('the page has Never and Always only, two Factor rows and Save in the header, with no statistics', async ({ page, baseURL }) => {
      await answerApi(page, baseURL!);

      await page.goto(PAGE);

      await expect(heading(page)).toHaveText('Multi-factor authentication');
      const radios = page.getByRole('radiogroup', { name: 'Require MFA' }).getByRole('radio');
      await expect(radios).toHaveText(['Never', 'Always']);
      await expect(policy(page, 'Never')).toHaveAttribute('aria-checked', 'true');
      await expect(page.getByRole('group', { name: 'Authenticator app (TOTP)' })).toContainText('Any RFC 6238 app');
      await expect(page.getByRole('group', { name: 'Security keys (WebAuthn)' })).toContainText('Roaming FIDO2 keys');
      await expect(page.getByRole('switch')).toHaveCount(3);
      await expect(page.getByRole('group', { name: 'Email recovery for Passkey-only Users' })).toContainText(
        'Users with only a Passkey can recover by email after a 24-hour delay.',
      );
      await expect(emailRecovery(page)).toHaveAttribute('aria-checked', 'false');
      await expect(totp(page)).toHaveAttribute('aria-checked', 'true');
      await expect(securityKey(page)).toHaveAttribute('aria-checked', 'true');
      await expect(page.getByTestId('mfa-page')).not.toContainText(/%|adaptive|override|step-up|remember browser/i);
      await expect(save(page)).toBeVisible();
      expect(await axe(page)).toEqual([]);
    });

    test('the lowering modal names the action and the Tenant', async ({ page, baseURL }) => {
      await answerApi(page, baseURL!, { settings: { policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: false } });

      await page.goto(PAGE);
      await policy(page, 'Never').click();
      await save(page).click();

      await expect(lowerDialog(page)).toBeVisible();
      await expect(lowerDialog(page)).toContainText('Alpha will no longer require a second factor at sign-in.');
      expect(await axe(page)).toEqual([]);
    });
  });
}

test.describe('saving', () => {
  test('an Owner raises to Always and saves: one PUT with the page Tenant and CSRF, no confirmation, then "Changes saved"', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!);

    await page.goto(PAGE);
    await policy(page, 'Always').click();
    await save(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(policy(page, 'Always')).toHaveAttribute('aria-checked', 'true');
    const sent = puts(api);
    expect(sent.map((r) => r.postDataJSON())).toEqual([{ policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: false }]);
    expect(await sent[0]!.headerValue('x-gatekeep-csrf')).toBe(CSRF);
    expect(await sent[0]!.headerValue('x-gatekeep-tenant')).toBe(TENANT);
    await expect(lowerDialog(page)).toHaveCount(0);
    expect(api.count(`POST ${BEGIN}`)).toBe(0);
  });

  test('a Factor toggled off saves with only that Factor changed', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!, { settings: { policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: false } });

    await page.goto(PAGE);
    await totp(page).click();
    await save(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(totp(page)).toHaveAttribute('aria-checked', 'false');
    expect(puts(api).map((r) => r.postDataJSON())).toEqual([{ policy: 'always', factors: { totp: false, securityKey: true }, emailRecovery: false }]);
    expect(api.count(`POST ${BEGIN}`)).toBe(0);
  });

  test('a refused save keeps the choices and says nothing was changed, with its reference', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!);
    await page.route(MFA, (route) => (route.request().method() === 'PUT' ? problem(route, 503, 'unavailable') : route.fallback()));

    await page.goto(PAGE);
    await securityKey(page).click();
    await save(page).click();

    await expect(page.getByTestId('mfa-save-failed')).toContainText("Couldn't save your changes. Nothing was changed.");
    await expect(page.getByTestId('mfa-save-failed')).toContainText(TRACE);
    await expect(securityKey(page)).toHaveAttribute('aria-checked', 'false');
    await expect(toast(page)).toHaveCount(0);
  });
});

test.describe('lowering', () => {
  const ALWAYS: Settings = { policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: false };

  test('confirmed: the modal confirms inside itself on the Tenant begin, then saves Never once with "Changes saved"', async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    let release!: () => void;
    const api = await answerApi(page, baseURL!, { settings: ALWAYS, holdBegin: new Promise<void>((resolve) => (release = resolve)) });

    await page.goto(PAGE);
    await policy(page, 'Never').click();
    await save(page).click();
    // Nothing is sent before the modal's confirm.
    expect(puts(api)).toHaveLength(0);
    await confirmLower(page).click();

    // The sheet's status is inside the same modal.
    await expect(lowerDialog(page).getByTestId('fresh-assertion-prompt')).toHaveText(PROMPT);
    release();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(lowerDialog(page)).toHaveCount(0);
    await expect(policy(page, 'Never')).toHaveAttribute('aria-checked', 'true');
    // Sent twice: refused for want of a grant, then with it.
    expect(puts(api).map((r) => r.postDataJSON())).toEqual([
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: false },
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: false },
    ]);
    const begin = api.requests.find((r) => new URL(r.url()).pathname === BEGIN)!;
    expect(begin.postDataJSON()).toEqual({ action: ACTION, target: null });
    expect(api.state.settings.policy).toBe('never');
  });

  test('cancelled at the modal: nothing is sent and Always stays saved', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!, { settings: ALWAYS });

    await page.goto(PAGE);
    await policy(page, 'Never').click();
    await save(page).click();
    await lowerDialog(page).getByRole('button', { name: 'Cancel' }).click();

    await expect(lowerDialog(page)).toHaveCount(0);
    expect(puts(api)).toHaveLength(0);
    expect(api.count(`POST ${BEGIN}`)).toBe(0);
    expect(api.state.settings.policy).toBe('always');
    await expect(toast(page)).toHaveCount(0);
  });

  test('a cancelled sheet says so in the same modal, and nothing is saved', async ({ page, baseURL }) => {
    const { cancelling } = await authenticator(page, new URL(baseURL!).hostname);
    await cancelling(true);
    const api = await answerApi(page, baseURL!, { settings: ALWAYS });

    await page.goto(PAGE);
    await policy(page, 'Never').click();
    await save(page).click();
    await confirmLower(page).click();

    await expect(lowerDialog(page).getByTestId('fresh-assertion-failed')).toHaveText(CANCELLED);
    expect(puts(api)).toHaveLength(1);
    expect(api.count(`POST ${COMPLETE}`)).toBe(0);
    expect(api.state.settings.policy).toBe('always');
    await expect(toast(page)).toHaveCount(0);
  });

  test('a refused confirmation says so in the same modal, and nothing is saved', async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, baseURL!, { settings: ALWAYS, completeAnswer: (route) => problem(route, 400, 'signin_refused') });

    await page.goto(PAGE);
    await policy(page, 'Never').click();
    await save(page).click();
    await confirmLower(page).click();

    await expect(lowerDialog(page).getByTestId('fresh-assertion-failed')).toHaveText(REFUSED);
    expect(puts(api)).toHaveLength(1);
    expect(api.state.settings.policy).toBe('always');
    await expect(toast(page)).toHaveCount(0);
  });
});

test.describe('email recovery', () => {
  const NEVER_ON: Settings = { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: true };
  const ALWAYS_ON: Settings = { policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: true };

  test('the switch shows under Never only: hidden under Always, and shown again once Never is chosen', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!, { settings: ALWAYS_ON });

    await page.goto(PAGE);
    await expect(policy(page, 'Always')).toHaveAttribute('aria-checked', 'true');
    await expect(page.getByTestId('mfa-settings')).toBeVisible();
    await expect(emailRecovery(page)).toHaveCount(0);
    await expect(page.getByRole('switch')).toHaveCount(2);

    // The stored value is kept while it is hidden.
    await policy(page, 'Never').click();
    await expect(emailRecovery(page)).toHaveAttribute('aria-checked', 'true');
    await policy(page, 'Always').click();
    await expect(emailRecovery(page)).toHaveCount(0);
  });

  test('allowing it under Never opens the modal and confirms inside it: refused for want of a grant, then saved with "Changes saved"', async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, baseURL!);

    await page.goto(PAGE);
    await emailRecovery(page).click();
    await save(page).click();

    await expect(recoveryDialog(page)).toBeVisible();
    await expect(recoveryDialog(page)).toContainText(
      'Users of Alpha with only a Passkey will be able to recover by email after a 24-hour delay.',
    );
    await expect(lowerDialog(page)).toHaveCount(0);
    expect(puts(api)).toHaveLength(0);
    await recoveryDialog(page).getByRole('button', { name: 'Allow email recovery' }).click();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(recoveryDialog(page)).toHaveCount(0);
    await expect(emailRecovery(page)).toHaveAttribute('aria-checked', 'true');
    expect(puts(api).map((r) => r.postDataJSON())).toEqual([
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: true },
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: true },
    ]);
    const begin = api.requests.find((r) => new URL(r.url()).pathname === BEGIN)!;
    expect(begin.postDataJSON()).toEqual({ action: ACTION, target: null });
    expect(api.state.settings.emailRecovery).toBe(true);
  });

  test('cancelled at the modal: nothing is sent and it stays off', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!);

    await page.goto(PAGE);
    await emailRecovery(page).click();
    await save(page).click();
    await recoveryDialog(page).getByRole('button', { name: 'Cancel' }).click();

    await expect(recoveryDialog(page)).toHaveCount(0);
    expect(puts(api)).toHaveLength(0);
    expect(api.state.settings.emailRecovery).toBe(false);
  });

  test('turning it off is no lowering: one PUT, no modal, no confirmation', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!, { settings: NEVER_ON });

    await page.goto(PAGE);
    await expect(emailRecovery(page)).toHaveAttribute('aria-checked', 'true');
    await emailRecovery(page).click();
    await save(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(recoveryDialog(page)).toHaveCount(0);
    expect(puts(api).map((r) => r.postDataJSON())).toEqual([
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: false },
    ]);
    expect(api.count(`POST ${BEGIN}`)).toBe(0);
  });

  test('under Always a Factor change keeps the stored value, with no modal', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!, { settings: ALWAYS_ON });

    await page.goto(PAGE);
    await totp(page).click();
    await save(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    expect(puts(api).map((r) => r.postDataJSON())).toEqual([
      { policy: 'always', factors: { totp: false, securityKey: true }, emailRecovery: true },
    ]);
    expect(api.count(`POST ${BEGIN}`)).toBe(0);
  });

  test('Always to Never with it stored on is a lowering: the Stop requiring MFA modal says it, confirms, and saves it on', async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, baseURL!, { settings: ALWAYS_ON });

    await page.goto(PAGE);
    await policy(page, 'Never').click();
    await save(page).click();

    await expect(lowerDialog(page)).toBeVisible();
    await expect(lowerDialog(page)).toContainText('Email recovery for Passkey-only Users will also be on.');
    expect(puts(api)).toHaveLength(0);
    await confirmLower(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(lowerDialog(page)).toHaveCount(0);
    await expect(policy(page, 'Never')).toHaveAttribute('aria-checked', 'true');
    await expect(emailRecovery(page)).toHaveAttribute('aria-checked', 'true');
    // Sent twice: refused for want of a grant, then with it.
    expect(puts(api).map((r) => r.postDataJSON())).toEqual([
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: true },
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: true },
    ]);
    expect(api.state.settings).toEqual(NEVER_ON);
  });

  test('stored off, Always to Never says nothing of email recovery', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!, { settings: { ...ALWAYS_ON, emailRecovery: false } });

    await page.goto(PAGE);
    await policy(page, 'Never').click();
    await save(page).click();

    await expect(lowerDialog(page)).toBeVisible();
    await expect(lowerDialog(page)).not.toContainText('Email recovery');
  });

  test('switched on under Never and then hidden by choosing Always: the save sends the stored value, with no modal', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!);

    await page.goto(PAGE);
    await emailRecovery(page).click();
    await policy(page, 'Always').click();
    await save(page).click();

    await expect(toast(page)).toHaveText('Changes saved');
    await expect(recoveryDialog(page)).toHaveCount(0);
    expect(puts(api).map((r) => r.postDataJSON())).toEqual([
      { policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: false },
    ]);
    expect(api.count(`POST ${BEGIN}`)).toBe(0);
    expect(api.state.settings.emailRecovery).toBe(false);
  });

  test('Always made elsewhere before allowing it: the settings are read again and shown, nothing is sent', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!);

    await page.goto(PAGE);
    await expect(policy(page, 'Never')).toHaveAttribute('aria-checked', 'true');
    await emailRecovery(page).click();
    // Another Owner raised it to Always since this page read it.
    api.state.settings = { policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: false };
    await save(page).click();

    await expect(policy(page, 'Always')).toHaveAttribute('aria-checked', 'true');
    await expect(emailRecovery(page)).toHaveCount(0);
    await expect(recoveryDialog(page)).toHaveCount(0);
    await expect(lowerDialog(page)).toHaveCount(0);
    expect(api.count(`GET ${MFA}`)).toBe(2);
    expect(puts(api)).toHaveLength(0);
    expect(api.state.settings.policy).toBe('always');
  });

  test('allowed elsewhere under Never since the read: the save opens no modal and sends nothing more', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!);

    await page.goto(PAGE);
    await emailRecovery(page).click();
    api.state.settings = NEVER_ON;
    await save(page).click();

    await expect(emailRecovery(page)).toHaveAttribute('aria-checked', 'true');
    await expect(recoveryDialog(page)).toHaveCount(0);
    expect(api.count(`GET ${MFA}`)).toBe(2);
    expect(puts(api)).toHaveLength(0);
  });

  test('an Editor sees the switch read-only', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!, { capabilities: TENANT_EDITOR, settings: NEVER_ON });

    await page.goto(PAGE);

    await expect(emailRecovery(page)).toBeDisabled();
    await expect(emailRecovery(page)).toHaveAttribute('aria-checked', 'true');
  });
});

test.describe('review', () => {
  test('Always made elsewhere: the plain save is answered fresh_assertion_required, the settings are read again and the modal opens', async ({ page, baseURL }) => {
    await authenticator(page, new URL(baseURL!).hostname);
    const api = await answerApi(page, baseURL!);
    await page.goto(PAGE);
    await expect(policy(page, 'Never')).toHaveAttribute('aria-checked', 'true');

    // Another Owner raised it to Always since this page read it.
    api.state.settings = { policy: 'always', factors: { totp: true, securityKey: true }, emailRecovery: false };
    await policy(page, 'Never').click();
    await save(page).click();

    await expect(lowerDialog(page)).toBeVisible();
    await expect(page.getByTestId('mfa-save-failed')).toHaveCount(0);
    await expect(page.getByTestId('mfa-forbidden')).toHaveCount(0);
    expect(api.count(`GET ${MFA}`)).toBe(2);
    await confirmLower(page).click();
    await expect(toast(page)).toHaveText('Changes saved');
    expect(api.count(`POST ${BEGIN}`)).toBe(1);
    expect(api.state.settings.policy).toBe('never');
  });

  test('a save answered 409 tenant_not_active says the Tenant is not active', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!);
    await page.route(MFA, (route) => (route.request().method() === 'PUT' ? problem(route, 409, 'tenant_not_active') : route.fallback()));

    await page.goto(PAGE);
    await policy(page, 'Always').click();
    await save(page).click();

    await expect(page.getByTestId('mfa-not-active')).toBeVisible();
    await expect(toast(page)).toHaveCount(0);
  });

  test('a save answered 403 access_denied says the action is refused, with no toast', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!);
    await page.route(MFA, (route) => (route.request().method() === 'PUT' ? problem(route, 403, 'access_denied') : route.fallback()));

    await page.goto(PAGE);
    await policy(page, 'Always').click();
    await save(page).click();

    await expect(page.getByTestId('mfa-forbidden')).toBeVisible();
    await expect(toast(page)).toHaveCount(0);
  });

  test('a read the server refuses shows the forbidden page', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!, { readAnswer: (route) => problem(route, 403, 'access_denied') });

    await page.goto(PAGE);

    await expect(page.getByTestId('forbidden')).toBeVisible();
    await expect(page.getByTestId('mfa-page')).toHaveCount(0);
  });
});

test.describe('read-only', () => {
  test('an Editor sees the controls read-only with "Tenant Owner only" and no Save', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!, { capabilities: TENANT_EDITOR });

    await page.goto(PAGE);

    await expect(page.getByTestId('mfa-owner-only')).toHaveText('Tenant Owner only');
    await expect(policy(page, 'Always')).toBeDisabled();
    await expect(totp(page)).toBeDisabled();
    await expect(securityKey(page)).toBeDisabled();
    await expect(save(page)).toHaveCount(0);
    await expect(page.getByTestId('tenant-view-only')).toHaveCount(0);
    expect(puts(api)).toHaveLength(0);
  });

  test('a Viewer gets the view-only banner, read-only controls and no Save', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!, { capabilities: TENANT_VIEWER });

    await page.goto(PAGE);

    await expect(page.getByTestId('tenant-view-only')).toHaveText('You have view-only access to this Tenant.');
    await expect(policy(page, 'Never')).toBeDisabled();
    await expect(totp(page)).toBeDisabled();
    await expect(save(page)).toHaveCount(0);
    expect(puts(api)).toHaveLength(0);
  });

  test('a failed read shows the load-failed banner, and Retry reads again', async ({ page, baseURL }) => {
    const api = await answerApi(page, baseURL!, { readAnswer: (route) => problem(route, 503, 'unavailable') });

    await page.goto(PAGE);

    const failed = page.getByTestId('mfa-load-failed');
    await expect(failed).toContainText(TRACE);
    await expect(save(page)).toHaveCount(0);
    api.state.readAnswer = null;
    await failed.getByRole('button', { name: 'Retry' }).click();

    await expect(failed).toHaveCount(0);
    await expect(policy(page, 'Never')).toHaveAttribute('aria-checked', 'true');
    await expect(save(page)).toBeVisible();
  });
});

test.describe('sidebar', () => {
  test('Multi-factor auth sits in the Security group after Signing keys, current on its page', async ({ page, baseURL }) => {
    await answerApi(page, baseURL!);

    await page.goto(PAGE);

    const group = nav(page).getByRole('button', { name: 'Security' });
    await expect(group).toHaveAttribute('aria-expanded', 'true');
    await expect(group).toHaveAttribute('data-current', '');
    const link = nav(page).getByRole('link', { name: 'Multi-factor auth' });
    await expect(link).toHaveAttribute('href', PAGE);
    await expect(link).toHaveAttribute('aria-current', 'page');
    const links = await nav(page).getByRole('link').evaluateAll((elements) => elements.map((element) => element.textContent?.trim()));
    expect(links.indexOf('Multi-factor auth')).toBe(links.indexOf('Signing keys') + 1);
  });
});
