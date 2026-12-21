// Story 6.5a: first-Factor enrolment under an Always MFA policy, on the built Hosted Login bundle served as Host.Hosted
// serves it (hosted-step-server.mjs), its requests stubbed as Host.Hosted answers them: the enrolment email check ("Confirm
// it's your email") with its `code-input` (numeric, one-time-code, a paste accepted and its spaces stripped, never sent on its
// own), its three errors with the attempts left, and "Send a new code" after its countdown; the Factor choice ("Secure your
// account") with its Passkey `method-row`, which leads to the required Passkey offer; and that offer with no "Not now",
// creating a Passkey with a virtual authenticator and going on to "Save your recovery codes". Each in light and dark, with
// axe and the CSP watch. Served at localhost, since an IP address is never a WebAuthn RP ID. Expected text comes from the
// catalogue's defaults. Story 6.5b: the Factor choice's "Authenticator app" row, and "Scan with your app": its setup asked
// for once, the QR dark on white in either scheme with its text alternative, the setup key in groups of 4 copied unspaced,
// "Open in authenticator app" on a narrow viewport, a wrong code keeping the same QR and key, and the right one going on to
// "Save your recovery codes". Story 6.6: the Factor choice's "Security key" row, and "Use your security key": its key icon and
// copy, a roaming virtual authenticator with no resident key or user verification answering a security key's options (which
// carry `authenticatorAttachment`) and going on to "Save your recovery codes", a cancelled sheet staying with no error, the
// browser's excluded-credential answer and the server's both showing "This key is already set up.", and any other failure
// "That key didn't work. Try again.". Story 6.7a: "Enter your code", the authenticator app challenge after the password: its
// copy and `code-input`, an empty field sending nothing, a wrong code showing "That code is incorrect.", a code over the limit
// the limited answer, and the right one following the redirect. Story 6.7b: the security key and Passkey challenges and "Choose
// another method": "Use your security key" with its options asked for ahead, listing only the User's key, a virtual roaming key
// holding it asserting with no user verification and following the redirect, a cancelled sheet staying with no error and any
// other failure "That key didn't work. Try again."; "Try another method" only for a User holding another method, leading to
// "Choose another method" with the held methods in order (one the client has no row for left out), and a row leading to that
// method's challenge; a retired challenge's "Too many attempts." on the key's card; and "Use your passkey"'s copy, with a failed
// sheet showing "That passkey didn't work. Try again or use another method.". Story 6.8a: "Choose another method"'s "Recovery
// code" row, last, leading to "Use a recovery code": its copy and `code-input-recovery` field (code type, no autocomplete,
// capitalized as typed), an empty field sending nothing, a wrong code showing "That code isn't valid." on the field, and the
// right one, typed in lower case without its hyphen, following the redirect; and a retired challenge's "Too many attempts." on
// the field. Story 6.8b: Login's "Use a recovery code", for a Passkey-only account: the link on Login, opening the
// email-and-code screen with the email typed kept, its copy and `code-input-recovery` field, an empty code sending nothing, a
// wrong code showing "That code isn't valid." on the code field with the email kept, the right one going on to the required
// Passkey creation, and "Back to login"; the link after "Sign up" while sign-up is open and after a refused email, and none
// in a browser without WebAuthn. Story 6.9b: "No codes? Recover by email" on that screen only where the Tenant allows email
// recovery, going back to Login, posting the email typed and opening Forgot password with it, or with no email typed stopping at
// Login.

import { generateKeyPairSync } from 'node:crypto';
import AxeBuilder from '@axe-core/playwright';
import { expect, test, type CDPSession, type Page, type Request } from '@playwright/test';
import { watchCsp } from './csp-watch';

watchCsp(test);

/** The catalogue's defaults (packages/ui/src/messages.tsx) these steps show. */
const text = {
  codeTitle: "Confirm it's your email",
  codeBody: 'We sent a 6-digit code to known@example.com.',
  codeLabel: 'Verification code',
  continue: 'Continue',
  resend: 'Send a new code',
  codeSent: 'New code sent',
  incorrect4: 'That code is incorrect. 4 attempts left.',
  incorrect1: 'That code is incorrect. 1 attempt left.',
  expired: 'This code has expired. Request a new one.',
  exhausted: 'Too many attempts. Try again later, or use another method.',
  choiceTitle: 'Secure your account',
  choiceBody: 'Northwind requires a second step at sign-in.',
  passkeyRow: 'Passkey',
  passkeyRowSubtitle: 'Recommended · phishing-resistant',
  totpRow: 'Authenticator app',
  totpRowSubtitle: '6-digit codes',
  totpTitle: 'Scan with your app',
  totpBody: 'Use any authenticator app, then enter the code.',
  totpQr: "QR code for your authenticator app. Can't scan it? Use the setup key below.",
  setupKey: 'Setup key',
  copySetupKey: 'Copy setup key',
  openApp: 'Open in authenticator app',
  verify: 'Verify & continue',
  totpIncorrect: 'That code is incorrect.',
  securityKeyRow: 'Security key',
  securityKeyRowSubtitle: 'Use a USB or NFC key',
  securityKeyTitle: 'Use your security key',
  securityKeyBody: 'Insert your key and touch it when it flashes.',
  securityKeyUse: 'Use security key',
  securityKeyRegistered: 'This key is already set up.',
  securityKeyFailed: "That key didn't work. Try again.",
  passkeyTitle: 'Create a passkey',
  create: 'Create passkey',
  notNow: 'Not now',
  failed: "That passkey didn't work. Try again or use another method.",
  recoveryCodesTitle: 'Save your recovery codes',
  mfaTitle: 'Enter your code',
  mfaBody: 'Enter the 6-digit code from your authenticator app.',
  mfaVerify: 'Verify',
  mfaTryAnother: 'Try another method',
  mfaChoiceTitle: 'Choose another method',
  mfaSecurityKeyTitle: 'Use your security key',
  mfaSecurityKeyBody: 'Insert your key and touch it when it flashes.',
  mfaSecurityKeyUse: 'Use security key',
  mfaPasskeyTitle: 'Use your passkey',
  mfaPasskeyBody: 'Confirm with your fingerprint, face or screen lock.',
  mfaPasskeyUse: 'Use passkey',
  recoveryCodeRow: 'Recovery code',
  recoveryCodeRowSubtitle: 'Use one of the codes you saved',
  mfaRecoveryCodeTitle: 'Use a recovery code',
  mfaRecoveryCodeBody: 'Enter one of the recovery codes you saved.',
  mfaRecoveryCodeLabel: 'Recovery code',
  mfaRecoveryCodeHelper: 'Format: XXXX-XXXX',
  mfaRecoveryCodeInvalid: "That code isn't valid.",
  genericErrorTitle: 'Something went wrong',
  loginTitle: 'Welcome back',
  emailLabel: 'Email address',
  loginRecoveryCode: 'Use a recovery code',
  recoveryLoginTitle: 'Use a recovery code',
  recoveryLoginBody: 'Enter your email and one of the recovery codes you saved.',
  backToLogin: 'Back to login',
  recoverByEmail: 'No codes? Recover by email',
  forgotTitle: 'Forgot your password?',
};

/** The harness's values (hosted-step-server.mjs). */
const TENANT = 'Northwind';
const ENROLMENT_CODE_CSRF = 'fixture-csrf-enrolment-code';
const ENROLMENT_CHOICE_CSRF = 'fixture-csrf-enrolment-choice';
const PASSKEY_REQUIRED_CSRF = 'fixture-csrf-passkey-required';
const PASSKEY_CHALLENGE = Buffer.alloc(32, 7).toString('base64url');
const ENROLMENT_CODE = '246810';
const EXPIRED_CODE = '000000';
const EXHAUSTED_CODE = '999999';
const LAST_ATTEMPT_CODE = '111111';
const LIMITED_CODE = '429429';
const ENROLMENT_TOTP_CSRF = 'fixture-csrf-enrolment-totp';
const TOTP_SETUP_KEY = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
const TOTP_CODE = '135790';
const SECURITY_KEY_CSRF = 'fixture-csrf-security-key';
const SECURITY_KEY_CHALLENGE = Buffer.alloc(32, 8).toString('base64url');
const MFA_TOTP_CSRF = 'fixture-csrf-mfa-totp';
const MFA_CODE = '246802';
const MFA_SECURITY_KEY_CSRF = 'fixture-csrf-mfa-security-key';
const MFA_KEY_CHALLENGE = Buffer.alloc(32, 10).toString('base64url');
const MFA_KEY_CREDENTIAL = Buffer.alloc(16, 12);
const MFA_RECOVERY_CODE_CSRF = 'fixture-csrf-mfa-recovery-code';
const MFA_RECOVERY_CODE = 'K7QM-2XRP';
const LOGIN_CSRF = 'fixture-csrf-token';
const RECOVERY_LOGIN_CSRF = 'fixture-csrf-recovery-login';
const RECOVERY_LOGIN_CODE = 'H3TW-9PLC';
const PASSWORD_CSRF = 'fixture-csrf-password';

const card = (page: Page) => page.locator('[data-hosted-card]');
const heading = (page: Page) => page.getByRole('heading', { level: 1 });
const codeField = (page: Page) => page.getByRole('textbox', { name: text.codeLabel });
const isApi = (pathname: string) => (request: { method(): string; url(): string }) =>
  request.method() === 'POST' && new URL(request.url()).pathname === pathname;
const apiPost = (page: Page, pathname: string) => page.waitForRequest(isApi(pathname));

/** Every fetch the page makes from now on. */
function fetches(page: Page) {
  const seen: Request[] = [];
  page.on('request', (request) => {
    if (request.resourceType() === 'fetch' || request.resourceType() === 'xhr') seen.push(request);
  });
  return seen;
}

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

/** Types `code` and submits it with Continue, returning the request it sent. */
async function submitCode(page: Page, code: string) {
  await codeField(page).fill(code);
  const posted = apiPost(page, '/login/api/enrolment/email-code');
  await card(page).getByRole('button', { name: text.continue }).click();
  return posted;
}

/** A virtual CTAP2 authenticator that verifies the user and presents automatically, as hosted-passkey.spec.ts adds. */
async function addAuthenticator(page: Page): Promise<{ cdp: CDPSession; id: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'internal',
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, id: authenticatorId };
}

/** Story 6.6: a virtual roaming key over USB with no resident key or user verification, presenting automatically. */
async function addSecurityKey(page: Page): Promise<{ cdp: CDPSession; id: string }> {
  const cdp = await page.context().newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: {
      protocol: 'ctap2',
      transport: 'usb',
      hasResidentKey: false,
      hasUserVerification: false,
      automaticPresenceSimulation: true,
    },
  });
  return { cdp, id: authenticatorId };
}

/** The browser's sheet ending as `name` does, before the page's scripts run, so the outcome doesn't wait on a person. */
async function sheetEndsWith(page: Page, name: string) {
  await page.addInitScript((errorName) => {
    Object.defineProperty(navigator.credentials, 'create', {
      configurable: true,
      value: () => Promise.reject(new DOMException('The sheet ended.', errorName)),
    });
  }, name);
}

/** Story 6.7b: the browser's sheet for an assertion ending as `name` does, before the page's scripts run. */
async function assertionEndsWith(page: Page, name: string) {
  await page.addInitScript((errorName) => {
    Object.defineProperty(navigator.credentials, 'get', {
      configurable: true,
      value: () => Promise.reject(new DOMException('The sheet ended.', errorName)),
    });
  }, name);
}

/**
 * Story 6.7b: a virtual roaming key over USB with no resident key or user verification, presenting automatically, holding the
 * User's security key the stubbed options list (not discoverable, so it returns no user handle).
 */
async function addHeldSecurityKey(page: Page) {
  const { cdp, id } = await addSecurityKey(page);
  const { privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  await cdp.send('WebAuthn.addCredential', {
    authenticatorId: id,
    credential: {
      credentialId: MFA_KEY_CREDENTIAL.toString('base64'),
      isResidentCredential: false,
      rpId: 'localhost',
      privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64'),
      signCount: 0,
    },
  });
}

/** The required offer's card: the copy, Create passkey, and no "Not now". */
async function expectRequiredOffer(page: Page) {
  await expect(heading(page)).toHaveText(text.passkeyTitle);
  await expect(card(page).getByRole('button', { name: text.create })).toBeVisible();
  await expect(card(page).getByRole('button', { name: text.notNow })).toHaveCount(0);
  await expect(card(page).getByTestId('passkey-not-now')).toHaveCount(0);
}

for (const scheme of ['light', 'dark'] as const) {
  test.describe(`The enrolment email check in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The card: its heading, the address, the code field, Continue and "Send a new code" counting down, focus on its heading', async ({ page }) => {
      const seen = fetches(page);
      const response = await open(page, 'enrolment_code');
      expect(response.status()).toBe(200);

      await expect(heading(page)).toHaveText(text.codeTitle);
      await expect(card(page)).toContainText(text.codeBody);
      const field = codeField(page);
      await expect(field).toBeVisible();
      await expect(field).toHaveValue('');
      await expect(field).toHaveAttribute('inputmode', 'numeric');
      await expect(field).toHaveAttribute('autocomplete', 'one-time-code');
      await expect(card(page).getByRole('button', { name: text.continue })).toBeVisible();
      const resend = page.getByTestId('enrolment-code-resend-button');
      await expect(resend).toHaveText(text.resend);
      await expect(resend).toHaveAttribute('aria-disabled', 'true');
      await expect(page.getByTestId('enrolment-code-resend-countdown')).toBeVisible();
      await expect(page).toHaveTitle(`${text.codeTitle} – ${TENANT}`);
      await expect(heading(page)).toBeFocused();
      // The step asks for nothing as it shows.
      expect(seen).toEqual([]);
      await expectAxe(page);

      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    });

    test('A pasted code is accepted with its spaces stripped, never sent on its own, and Continue goes to the Factor choice', async ({ page, context }) => {
      await context.grantPermissions(['clipboard-read', 'clipboard-write']);
      await open(page, 'enrolment_code');
      const seen = fetches(page);

      const field = codeField(page);
      await field.focus();
      await page.evaluate(() => navigator.clipboard.writeText('246 810'));
      await page.keyboard.press('ControlOrMeta+V');
      await expect(field).toHaveValue(ENROLMENT_CODE);
      // Typed spaces are stripped too.
      await field.fill('');
      await field.pressSequentially(' 24 68 10 ');
      await expect(field).toHaveValue(ENROLMENT_CODE);
      // A full code sends nothing until Continue or Enter.
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);

      const posted = apiPost(page, '/login/api/enrolment/email-code');
      await field.press('Enter');
      const request = await posted;
      expect(request.postDataJSON()).toEqual({ stepVersion: 3, code: ENROLMENT_CODE });
      expect(request.headers()['x-gatekeep-csrf']).toBe(ENROLMENT_CODE_CSRF);

      await expect(heading(page)).toHaveText(text.choiceTitle);
      expect(seen.map((r) => new URL(r.url()).pathname)).toEqual(['/login/api/enrolment/email-code']);
    });

    test('An empty field sends nothing', async ({ page }) => {
      await open(page, 'enrolment_code');
      const seen = fetches(page);
      await card(page).getByRole('button', { name: text.continue }).click();
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);
      await expect(heading(page)).toHaveText(text.codeTitle);
    });

    test('A wrong code shows the attempts left on the field, which is emptied and focused', async ({ page }) => {
      await open(page, 'enrolment_code');

      expect((await submitCode(page, '123456')).postDataJSON()).toEqual({ stepVersion: 3, code: '123456' });
      const field = codeField(page);
      await expect(card(page)).toContainText(text.incorrect4);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(field).toHaveAccessibleDescription(text.incorrect4);
      await expect(field).toHaveValue('');
      await expect(field).toBeFocused();
      await expect(page).toHaveTitle(`Error: ${text.codeTitle} – ${TENANT}`);
      await expectAxe(page);

      await submitCode(page, LAST_ATTEMPT_CODE);
      await expect(card(page)).toContainText(text.incorrect1);
      await expect(card(page)).not.toContainText(text.incorrect4);
    });

    test('An expired code and too many attempts each show their own message', async ({ page }) => {
      await open(page, 'enrolment_code');

      await submitCode(page, EXPIRED_CODE);
      await expect(codeField(page)).toHaveAccessibleDescription(text.expired);
      await expectAxe(page);

      await submitCode(page, EXHAUSTED_CODE);
      await expect(codeField(page)).toHaveAccessibleDescription(text.exhausted);
      await expect(card(page)).not.toContainText(text.expired);
      await expectAxe(page);
    });

    test('A wrong code over the limit shows the limited answer', async ({ page }) => {
      await open(page, 'enrolment_code');
      await submitCode(page, LIMITED_CODE);
      await expect(heading(page)).toHaveText(text.genericErrorTitle);
    });

    test('"Send a new code" waits out its countdown, then asks again and announces "New code sent" once', async ({ page }) => {
      await page.clock.install();
      await open(page, 'enrolment_code');

      const resend = page.getByTestId('enrolment-code-resend-button');
      const countdown = page.getByTestId('enrolment-code-resend-countdown');
      await expect(resend).toHaveAttribute('aria-disabled', 'true');
      // The countdown is outside every live region.
      expect(await countdown.evaluate((element) => element.closest('[role="status"], [role="alert"], [aria-live]') === null)).toBe(true);

      // A click while it counts down does nothing, and focus stays.
      const seen = fetches(page);
      await resend.focus();
      // Playwright treats aria-disabled as disabled and would wait for it: the click is forced, as a user's would land.
      await resend.click({ force: true });
      await expect(resend).toBeFocused();
      expect(seen).toEqual([]);

      await page.clock.runFor(30_000);
      await expect(resend).not.toHaveAttribute('aria-disabled', 'true');
      await expect(countdown).toHaveCount(0);
      const resent = apiPost(page, '/login/api/enrolment/email-code/resend');
      await resend.click();
      const request = await resent;
      expect(request.postDataJSON()).toEqual({ stepVersion: 3 });
      expect(request.headers()['x-gatekeep-csrf']).toBe(ENROLMENT_CODE_CSRF);
      await expect(resend).toHaveAttribute('aria-disabled', 'true');
      // "New code sent" is written into its status region a moment after the answer, so it is announced.
      await page.clock.runFor(200);
      await expect(page.getByRole('status').filter({ hasText: text.codeSent })).toHaveCount(1);
      await expect(heading(page)).toHaveText(text.codeTitle);
      await expectAxe(page);
    });
  });

  test.describe(`The Factor choice in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The card: its heading, the Tenant body, a Passkey, a security key and an authenticator app row, each whole row a button', async ({ page }) => {
      const response = await open(page, 'enrolment_choice');
      expect(response.status()).toBe(200);

      await expect(heading(page)).toHaveText(text.choiceTitle);
      await expect(card(page)).toContainText(text.choiceBody);
      // The method the client has no row for is left out.
      const buttons = card(page).getByRole('button');
      await expect(buttons).toHaveCount(3);
      // Story 6.6: the Tenant allows security keys, so its row follows the Passkey's.
      const key = card(page).getByRole('button', { name: text.securityKeyRow });
      await expect(key).toHaveAccessibleName(new RegExp(`^${text.securityKeyRow}\\s*${text.securityKeyRowSubtitle}$`));
      await expect(buttons.nth(1)).toContainText(text.securityKeyRow);
      // Story 6.5b: the Tenant allows TOTP, so its row comes last.
      const totp = card(page).getByRole('button', { name: text.totpRow });
      await expect(totp).toHaveAccessibleName(new RegExp(`^${text.totpRow}\\s*${text.totpRowSubtitle}$`));
      await expect(buttons.nth(2)).toContainText(text.totpRow);
      // Named by its visible text, title then subtitle (WCAG 2.5.3, axe label-content-name-mismatch).
      const row = card(page).getByRole('button', { name: text.passkeyRow });
      await expect(row).toBeVisible();
      await expect(row).toHaveAccessibleName(new RegExp(`^${text.passkeyRow}\\s*${text.passkeyRowSubtitle}$`));
      await expect(row).toContainText(text.passkeyRowSubtitle);
      await expect(row).toHaveAttribute('type', 'button');
      await expect(page).toHaveTitle(`${text.choiceTitle} – ${TENANT}`);
      await expect(heading(page)).toBeFocused();
      await expectAxe(page);

      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    });

    test('Choosing the Passkey posts the choice and shows the required Passkey offer, with no "Not now"', async ({ page }) => {
      await open(page, 'enrolment_choice');

      const chosen = apiPost(page, '/login/api/enrolment/choose');
      // The row is chosen from the keyboard, as a button is.
      await card(page).getByRole('button', { name: text.passkeyRow }).focus();
      await page.keyboard.press('Enter');
      const request = await chosen;
      expect(request.postDataJSON()).toEqual({ stepVersion: 4, method: 'passkey' });
      expect(request.headers()['x-gatekeep-csrf']).toBe(ENROLMENT_CHOICE_CSRF);

      await expectRequiredOffer(page);
      await expectAxe(page);
    });
  });

  test.describe(`The required Passkey offer in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The card has Create passkey and no "Not now"', async ({ page }) => {
      const response = await open(page, 'passkey_required');
      expect(response.status()).toBe(200);

      await expectRequiredOffer(page);
      await expect(page).toHaveTitle(`${text.passkeyTitle} – ${TENANT}`);
      await expect(heading(page)).toBeFocused();
      await expectAxe(page);
    });

    test('Create passkey with a virtual authenticator posts the credential and goes on to "Save your recovery codes"', async ({ page }) => {
      await addAuthenticator(page);
      const prefetch = page.waitForResponse((response) => isApi('/login/api/passkey/options')(response.request()));
      await open(page, 'passkey_required');
      const optionsRequest = (await prefetch).request();
      expect(optionsRequest.postDataJSON()).toEqual({ stepVersion: 4 });
      expect(optionsRequest.headers()['x-gatekeep-csrf']).toBe(PASSKEY_REQUIRED_CSRF);

      const created = apiPost(page, '/login/api/passkey');
      await card(page).getByRole('button', { name: text.create }).click();
      const body = (await created).postDataJSON();
      expect(body.stepVersion).toBe(4);
      expect(body.credential.type).toBe('public-key');
      const client = JSON.parse(Buffer.from(body.credential.response.clientDataJSON, 'base64url').toString('utf8'));
      expect(client).toMatchObject({ type: 'webauthn.create', challenge: PASSKEY_CHALLENGE });

      await expect(heading(page)).toHaveText(text.recoveryCodesTitle);
    });

    test('A cancelled sheet returns to the card, still with no "Not now"', async ({ page }) => {
      await sheetEndsWith(page, 'NotAllowedError');
      const prefetch = page.waitForResponse((response) => isApi('/login/api/passkey/options')(response.request()));
      await open(page, 'passkey_required');
      await prefetch;

      const refetched = page.waitForResponse((response) => isApi('/login/api/passkey/options')(response.request()));
      await card(page).getByRole('button', { name: text.create }).click();
      await refetched;
      await expect(card(page).getByRole('button', { name: text.create })).not.toHaveAttribute('aria-busy', 'true');
      await expectRequiredOffer(page);
      await expect(card(page).getByRole('alert')).toHaveCount(0);
      await expectAxe(page);
    });

    test('A sheet that fails another way shows the error, still with no "Not now"', async ({ page }) => {
      await sheetEndsWith(page, 'InvalidStateError');
      const prefetch = page.waitForResponse((response) => isApi('/login/api/passkey/options')(response.request()));
      await open(page, 'passkey_required');
      await prefetch;

      await card(page).getByRole('button', { name: text.create }).click();
      await expect(card(page).getByRole('alert')).toHaveText(text.failed);
      await expectRequiredOffer(page);
      await expect(page).toHaveTitle(`Error: ${text.passkeyTitle} – ${TENANT}`);
      await expectAxe(page);
    });
  });

  test.describe(`A security key's enrolment in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    /** The step's options request, fetched ahead as the card shows. */
    const prefetched = (page: Page) => page.waitForResponse((response) => isApi('/login/api/enrolment/security-key/options')(response.request()));

    test('Choosing the security key posts the choice and shows "Use your security key"', async ({ page }) => {
      await open(page, 'enrolment_choice');

      const chosen = apiPost(page, '/login/api/enrolment/choose');
      await card(page).getByRole('button', { name: text.securityKeyRow }).click();
      const request = await chosen;
      expect(request.postDataJSON()).toEqual({ stepVersion: 4, method: 'security_key' });
      expect(request.headers()['x-gatekeep-csrf']).toBe(ENROLMENT_CHOICE_CSRF);

      await expect(heading(page)).toHaveText(text.securityKeyTitle);
    });

    test('The card: the key icon, its heading and body, and "Use security key"', async ({ page }) => {
      const options = prefetched(page);
      const response = await open(page, 'enrolment_security_key');
      expect(response.status()).toBe(200);
      const optionsRequest = (await options).request();
      expect(optionsRequest.postDataJSON()).toEqual({ stepVersion: 5 });
      expect(optionsRequest.headers()['x-gatekeep-csrf']).toBe(SECURITY_KEY_CSRF);

      await expect(heading(page)).toHaveText(text.securityKeyTitle);
      await expect(card(page)).toContainText(text.securityKeyBody);
      // The icon is decorative: the heading carries the meaning.
      const icon = card(page).getByTestId('security-key-icon');
      await expect(icon).toBeVisible();
      await expect(icon).toHaveAttribute('aria-hidden', 'true');
      await expect(card(page).getByRole('button')).toHaveCount(1);
      await expect(card(page).getByRole('button', { name: text.securityKeyUse })).toBeVisible();
      await expect(card(page).getByRole('alert')).toHaveCount(0);
      await expect(page).toHaveTitle(`${text.securityKeyTitle} – ${TENANT}`);
      await expect(heading(page)).toBeFocused();
      await expectAxe(page);

      await page.setViewportSize({ width: 320, height: 640 });
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
    });

    test('A roaming key with no resident key or user verification posts its credential and goes on to "Save your recovery codes"', async ({ page }) => {
      await addSecurityKey(page);
      // The options the page hands the browser, as navigator.credentials.create sees them.
      await page.addInitScript(() => {
        const create = navigator.credentials.create.bind(navigator.credentials);
        Object.defineProperty(navigator.credentials, 'create', {
          configurable: true,
          value: (options: CredentialCreationOptions) => {
            (window as unknown as { gkSelection: unknown }).gkSelection = options.publicKey?.authenticatorSelection;
            return create(options);
          },
        });
      });
      const options = prefetched(page);
      await open(page, 'enrolment_security_key');
      await options;

      const registered = apiPost(page, '/login/api/enrolment/security-key');
      await card(page).getByRole('button', { name: text.securityKeyUse }).click();
      const body = (await registered).postDataJSON();
      expect(body.stepVersion).toBe(5);
      expect(body.credential.type).toBe('public-key');
      const client = JSON.parse(Buffer.from(body.credential.response.clientDataJSON, 'base64url').toString('utf8'));
      expect(client).toMatchObject({ type: 'webauthn.create', challenge: SECURITY_KEY_CHALLENGE });
      expect(await page.evaluate(() => (window as unknown as { gkSelection: unknown }).gkSelection)).toEqual({
        residentKey: 'discouraged',
        userVerification: 'discouraged',
        authenticatorAttachment: 'cross-platform',
      });

      await expect(heading(page)).toHaveText(text.recoveryCodesTitle);
    });

    for (const name of ['NotAllowedError', 'AbortError']) {
      test(`A sheet that ends with ${name} returns to the card with no error and sends nothing`, async ({ page }) => {
        await sheetEndsWith(page, name);
        const options = prefetched(page);
        await open(page, 'enrolment_security_key');
        await options;
        const seen = fetches(page);

        const refetched = prefetched(page);
        await card(page).getByRole('button', { name: text.securityKeyUse }).click();
        await refetched;
        await expect(card(page).getByRole('button', { name: text.securityKeyUse })).not.toHaveAttribute('aria-busy', 'true');
        await expect(heading(page)).toHaveText(text.securityKeyTitle);
        await expect(card(page).getByRole('alert')).toHaveCount(0);
        await expect(page).toHaveTitle(`${text.securityKeyTitle} – ${TENANT}`);
        // Only the next card's options are asked for: no credential is sent.
        expect(seen.map((r) => new URL(r.url()).pathname)).not.toContain('/login/api/enrolment/security-key');
        await expectAxe(page);
      });
    }

    test("The browser's excluded-credential answer shows \"This key is already set up.\" and sends nothing", async ({ page }) => {
      await sheetEndsWith(page, 'InvalidStateError');
      const options = prefetched(page);
      await open(page, 'enrolment_security_key');
      await options;
      const seen = fetches(page);

      await card(page).getByRole('button', { name: text.securityKeyUse }).click();
      await expect(card(page).getByRole('alert')).toHaveText(text.securityKeyRegistered);
      await expect(page).toHaveTitle(`Error: ${text.securityKeyTitle} – ${TENANT}`);
      expect(seen.map((r) => new URL(r.url()).pathname)).not.toContain('/login/api/enrolment/security-key');
      await expectAxe(page);
    });

    test('A sheet that fails another way shows "That key didn\'t work. Try again."', async ({ page }) => {
      await sheetEndsWith(page, 'SecurityError');
      const options = prefetched(page);
      await open(page, 'enrolment_security_key');
      await options;

      await card(page).getByRole('button', { name: text.securityKeyUse }).click();
      await expect(card(page).getByRole('alert')).toHaveText(text.securityKeyFailed);
      await expect(heading(page)).toHaveText(text.securityKeyTitle);
      await expectAxe(page);
    });

    for (const [fixture, message] of [
      ['enrolment_security_key_registered', text.securityKeyRegistered],
      ['enrolment_security_key_refusing', text.securityKeyFailed],
    ] as const) {
      test(`The server's ${fixture.endsWith('registered') ? 'already-registered' : 'refused'} answer shows its message`, async ({ page }) => {
        await addSecurityKey(page);
        const options = prefetched(page);
        await open(page, fixture);
        await options;

        const registered = apiPost(page, '/login/api/enrolment/security-key');
        await card(page).getByRole('button', { name: text.securityKeyUse }).click();
        await registered;
        await expect(card(page).getByRole('alert')).toHaveText(message);
        await expect(heading(page)).toHaveText(text.securityKeyTitle);
        await expect(page).toHaveTitle(`Error: ${text.securityKeyTitle} – ${TENANT}`);
        await expectAxe(page);
      });
    }
  });

  test.describe(`An authenticator app's enrolment in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    /** The QR's two colours as drawn: its background rect's fill and its path's. */
    const qrColours = (page: Page) =>
      page.getByRole('img', { name: text.totpQr }).evaluate((svg) => ({
        light: getComputedStyle(svg.querySelector('rect')!).fill,
        dark: getComputedStyle(svg.querySelector('path')!).fill,
      }));

    test('Choosing the authenticator app posts the choice and shows "Scan with your app"', async ({ page }) => {
      await open(page, 'enrolment_choice');

      const chosen = apiPost(page, '/login/api/enrolment/choose');
      const revealed = apiPost(page, '/login/api/enrolment/totp');
      await card(page).getByRole('button', { name: text.totpRow }).click();
      const request = await chosen;
      expect(request.postDataJSON()).toEqual({ stepVersion: 4, method: 'totp' });
      expect(request.headers()['x-gatekeep-csrf']).toBe(ENROLMENT_CHOICE_CSRF);

      await expect(heading(page)).toHaveText(text.totpTitle);
      expect((await revealed).postDataJSON()).toEqual({ stepVersion: 5 });
      await expect(page.getByRole('img', { name: text.totpQr })).toBeVisible();
    });

    test('The card: steps, the QR on white, the setup key in groups of 4, the code field and Verify & continue', async ({ page }) => {
      const seen = fetches(page);
      const response = await open(page, 'enrolment_totp');
      expect(response.status()).toBe(200);

      await expect(heading(page)).toHaveText(text.totpTitle);
      await expect(card(page)).toContainText(text.totpBody);
      await expect(page.getByTestId('enrolment-totp-steps').getByRole('listitem')).toHaveCount(3);
      // The setup is asked for once, with the step's CSRF token, and never held in the step.
      const qr = page.getByRole('img', { name: text.totpQr });
      await expect(qr).toBeVisible();
      expect(seen.map((r) => new URL(r.url()).pathname)).toEqual(['/login/api/enrolment/totp']);
      expect(seen[0].headers()['x-gatekeep-csrf']).toBe(ENROLMENT_TOTP_CSRF);
      expect(await page.evaluate(() => document.getElementById('gk-step')?.textContent ?? '')).not.toContain(TOTP_SETUP_KEY);
      // Dark modules on white, whatever the scheme.
      expect(await qrColours(page)).toEqual({ light: 'rgb(255, 255, 255)', dark: 'rgb(0, 0, 0)' });

      const key = page.getByRole('group', { name: text.setupKey });
      await expect(key).toBeVisible();
      await expect(page.getByTestId('enrolment-totp-key-value')).toHaveText('JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP');
      await expect(key.getByRole('button', { name: text.copySetupKey })).toBeVisible();
      // "Open in authenticator app" is for a phone, where the app may be on this device.
      await expect(page.getByRole('link', { name: text.openApp })).toBeHidden();

      const field = codeField(page);
      await expect(field).toHaveValue('');
      await expect(field).toHaveAttribute('autocomplete', 'one-time-code');
      await expect(card(page).getByRole('button', { name: text.verify })).toBeVisible();
      await expect(page).toHaveTitle(`${text.totpTitle} – ${TENANT}`);
      await expectAxe(page);

      await page.setViewportSize({ width: 320, height: 640 });
      const link = page.getByRole('link', { name: text.openApp });
      await expect(link).toBeVisible();
      expect(await link.getAttribute('href')).toMatch(new RegExp(`^otpauth://totp/Northwind:known%40example\\.com\\?secret=${TOTP_SETUP_KEY}&`));
      expect(await page.evaluate(() => document.documentElement.scrollWidth)).toBeLessThanOrEqual(320);
      await expectAxe(page);
    });

    for (const fixture of ['enrolment_totp_reveal_failing', 'enrolment_totp_reveal_malformed']) {
      test(`A reveal that ${fixture.endsWith('failing') ? 'fails' : 'answers a malformed setup'} shows Generic error with nothing to scan`, async ({ page }) => {
        const revealed = page.waitForResponse((response) => isApi('/login/api/enrolment/totp')(response.request()));
        await page.goto(`/login/?fixture=${fixture}`);
        await revealed;

        await expect(heading(page)).toHaveText(text.genericErrorTitle);
        await expect(page.getByRole('img', { name: text.totpQr })).toHaveCount(0);
        await expect(page.getByRole('group', { name: text.setupKey })).toHaveCount(0);
        await expect(page.getByRole('button', { name: text.verify })).toHaveCount(0);
        await expect(page.getByText('not a key')).toHaveCount(0);
        await expectAxe(page);
      });
    }

    test('Copy copies the setup key unspaced', async ({ page, context }) => {
      await context.grantPermissions(['clipboard-read', 'clipboard-write']);
      await open(page, 'enrolment_totp');
      await page.getByRole('group', { name: text.setupKey }).getByRole('button', { name: text.copySetupKey }).click();
      await expect.poll(() => page.evaluate(() => navigator.clipboard.readText())).toBe(TOTP_SETUP_KEY);
    });

    test('A wrong code shows the error and keeps the same QR and key; the right one goes on to "Save your recovery codes"', async ({ page }) => {
      await open(page, 'enrolment_totp');
      const qr = page.getByRole('img', { name: text.totpQr });
      await expect(qr).toBeVisible();
      const drawn = await qr.locator('path').getAttribute('d');
      const seen = fetches(page);

      // An empty field sends nothing.
      await card(page).getByRole('button', { name: text.verify }).click();
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);

      const field = codeField(page);
      await field.fill('123456');
      const wrong = apiPost(page, '/login/api/enrolment/totp/confirm');
      await card(page).getByRole('button', { name: text.verify }).click();
      const request = await wrong;
      expect(request.postDataJSON()).toEqual({ stepVersion: 5, code: '123456' });
      expect(request.headers()['x-gatekeep-csrf']).toBe(ENROLMENT_TOTP_CSRF);

      await expect(field).toHaveAccessibleDescription(text.totpIncorrect);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(field).toHaveValue('');
      await expect(page).toHaveTitle(`Error: ${text.totpTitle} – ${TENANT}`);
      // The same QR and key, not asked for again.
      expect(await qr.locator('path').getAttribute('d')).toBe(drawn);
      await expect(page.getByTestId('enrolment-totp-key-value')).toHaveText('JBSW Y3DP EHPK 3PXP JBSW Y3DP EHPK 3PXP');
      expect(seen.map((r) => new URL(r.url()).pathname)).toEqual(['/login/api/enrolment/totp/confirm']);
      await expectAxe(page);

      await field.fill(TOTP_CODE);
      const right = apiPost(page, '/login/api/enrolment/totp/confirm');
      await field.press('Enter');
      expect((await right).postDataJSON()).toEqual({ stepVersion: 5, code: TOTP_CODE });
      await expect(heading(page)).toHaveText(text.recoveryCodesTitle);
    });
  });

  test.describe(`The authenticator app challenge in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('The card: its copy, the code field and Verify', async ({ page }) => {
      const seen = fetches(page);
      const response = await open(page, 'mfa_totp');
      expect(response.status()).toBe(200);

      await expect(heading(page)).toHaveText(text.mfaTitle);
      await expect(card(page)).toContainText(text.mfaBody);
      const field = codeField(page);
      await expect(field).toHaveValue('');
      await expect(field).toHaveAttribute('inputmode', 'numeric');
      await expect(field).toHaveAttribute('autocomplete', 'one-time-code');
      await expect(card(page).getByRole('button', { name: text.mfaVerify, exact: true })).toBeVisible();
      await expect(page).toHaveTitle(`${text.mfaTitle} – ${TENANT}`);
      // Nothing is asked for as it shows: the challenge reveals nothing.
      expect(seen).toEqual([]);
      await expectAxe(page);
    });

    test('A wrong code shows "That code is incorrect."; the right one follows the redirect', async ({ page }) => {
      await open(page, 'mfa_totp');
      const seen = fetches(page);
      const verify = card(page).getByRole('button', { name: text.mfaVerify, exact: true });

      // An empty field sends nothing.
      await verify.click();
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);

      const field = codeField(page);
      await field.fill('123456');
      const wrong = apiPost(page, '/login/api/mfa/totp');
      await verify.click();
      const request = await wrong;
      expect(request.postDataJSON()).toEqual({ stepVersion: 3, code: '123456' });
      expect(request.headers()['x-gatekeep-csrf']).toBe(MFA_TOTP_CSRF);

      await expect(field).toHaveAccessibleDescription(text.totpIncorrect);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(field).toHaveValue('');
      await expect(page).toHaveTitle(`Error: ${text.mfaTitle} – ${TENANT}`);
      await expectAxe(page);

      await field.fill(MFA_CODE);
      const right = apiPost(page, '/login/api/mfa/totp');
      await field.press('Enter');
      expect((await right).postDataJSON()).toEqual({ stepVersion: 3, code: MFA_CODE });
      await page.waitForURL((url) => url.pathname === '/login/' && url.searchParams.get('fixture') === 'generic_error');
      await expect(heading(page)).toHaveText(text.genericErrorTitle);
    });

    test('A code over the limit shows the limited answer', async ({ page }) => {
      await open(page, 'mfa_totp');
      await codeField(page).fill(LIMITED_CODE);
      const limited = page.waitForResponse((response) => isApi('/login/api/mfa/totp')(response.request()));
      await card(page).getByRole('button', { name: text.mfaVerify, exact: true }).click();
      expect((await limited).status()).toBe(429);
      await expect(heading(page)).toHaveText(text.genericErrorTitle);
      await expectAxe(page);
    });
  });

  test.describe(`The security key and Passkey challenges in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    test('"Use your security key": its icon, copy and "Try another method", its options asked for ahead listing only the User\'s key', async ({ page }) => {
      const options = apiPost(page, '/login/api/mfa/security-key/options');
      const response = await open(page, 'mfa_security_key');
      expect(response.status()).toBe(200);

      await expect(heading(page)).toHaveText(text.mfaSecurityKeyTitle);
      await expect(card(page)).toContainText(text.mfaSecurityKeyBody);
      await expect(page.getByTestId('security-key-icon')).toBeVisible();
      await expect(card(page).getByRole('button', { name: text.mfaSecurityKeyUse })).toBeVisible();
      await expect(card(page).getByRole('button', { name: text.mfaTryAnother })).toBeVisible();
      await expect(page).toHaveTitle(`${text.mfaSecurityKeyTitle} – ${TENANT}`);
      const request = await options;
      expect(request.postDataJSON()).toEqual({ stepVersion: 3 });
      expect(request.headers()['x-gatekeep-csrf']).toBe(MFA_SECURITY_KEY_CSRF);
      await expectAxe(page);
    });

    test('A User holding only a key sees no "Try another method"', async ({ page }) => {
      await open(page, 'mfa_security_key_only');
      await expect(heading(page)).toHaveText(text.mfaSecurityKeyTitle);
      await expect(card(page).getByRole('button', { name: text.mfaTryAnother })).toHaveCount(0);
      await expect(page.getByTestId('mfa-try-another')).toHaveCount(0);
      await expectAxe(page);
    });

    test('A retired challenge shows "Too many attempts. Try again later, or use another method." on the key\'s card', async ({ page }) => {
      await open(page, 'mfa_security_key_exhausted');
      await expect(heading(page)).toHaveText(text.mfaSecurityKeyTitle);
      await expect(page.getByTestId('mfa-security-key-error')).toHaveText(text.exhausted);
      await expect(page).toHaveTitle(`Error: ${text.mfaSecurityKeyTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('A failed Passkey sheet shows "That passkey didn\'t work. Try again or use another method."', async ({ page }) => {
      await assertionEndsWith(page, 'SecurityError');
      const options = page.waitForResponse((response) => isApi('/login/api/mfa/passkey/options')(response.request()));
      await open(page, 'mfa_passkey');
      await options;
      await card(page).getByRole('button', { name: text.mfaPasskeyUse }).click();
      await expect(page.getByTestId('mfa-passkey-error')).toHaveText(text.failed);
      await expect(page).toHaveTitle(`Error: ${text.mfaPasskeyTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('The User\'s key asserts with no user verification and the redirect is followed', async ({ page }) => {
      await addHeldSecurityKey(page);
      const options = page.waitForResponse((response) => isApi('/login/api/mfa/security-key/options')(response.request()));
      await open(page, 'mfa_security_key');
      await options;
      const asserted = apiPost(page, '/login/api/mfa/security-key');
      await card(page).getByRole('button', { name: text.mfaSecurityKeyUse }).click();
      const request = await asserted;
      const body = request.postDataJSON();
      expect(body.stepVersion).toBe(3);
      expect(body.credential.rawId).toBe(MFA_KEY_CREDENTIAL.toString('base64url'));
      const client = JSON.parse(Buffer.from(body.credential.response.clientDataJSON, 'base64url').toString('utf8'));
      expect(client.type).toBe('webauthn.get');
      expect(client.challenge).toBe(MFA_KEY_CHALLENGE);
      // A key holding no discoverable credential returns no user handle; the server knows the User from the transaction.
      expect(body.credential.response.userHandle).toBeNull();
      expect(request.headers()['x-gatekeep-csrf']).toBe(MFA_SECURITY_KEY_CSRF);
      await page.waitForURL((url) => url.pathname === '/login/' && url.searchParams.get('fixture') === 'generic_error');
      await expect(heading(page)).toHaveText(text.genericErrorTitle);
    });

    test('A cancelled sheet stays with no error and sends nothing; any other failure shows "That key didn\'t work. Try again."', async ({ page }) => {
      await assertionEndsWith(page, 'NotAllowedError');
      const options = page.waitForResponse((response) => isApi('/login/api/mfa/security-key/options')(response.request()));
      await open(page, 'mfa_security_key');
      await options;
      const seen = fetches(page);
      await card(page).getByRole('button', { name: text.mfaSecurityKeyUse }).click();
      await expect(heading(page)).toHaveText(text.mfaSecurityKeyTitle);
      await expect(page.getByRole('alert')).toHaveCount(0);
      // The card shown again asks for fresh options, as the challenge was spent, but never posts an assertion.
      await page.waitForTimeout(300);
      expect(seen.filter((request) => new URL(request.url()).pathname === '/login/api/mfa/security-key')).toEqual([]);
      await expect(page).toHaveTitle(`${text.mfaSecurityKeyTitle} – ${TENANT}`);
    });

    test('A failed sheet shows "That key didn\'t work. Try again."', async ({ page }) => {
      await assertionEndsWith(page, 'SecurityError');
      const options = page.waitForResponse((response) => isApi('/login/api/mfa/security-key/options')(response.request()));
      await open(page, 'mfa_security_key');
      await options;
      await card(page).getByRole('button', { name: text.mfaSecurityKeyUse }).click();
      await expect(page.getByTestId('mfa-security-key-error')).toHaveText(text.securityKeyFailed);
      await expect(page).toHaveTitle(`Error: ${text.mfaSecurityKeyTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('"Try another method" lists the held methods in order; a row leads to that method\'s challenge', async ({ page }) => {
      await open(page, 'mfa_security_key');
      const choose = apiPost(page, '/login/api/mfa/choose');
      await card(page).getByRole('button', { name: text.mfaTryAnother }).click();
      expect((await choose).postDataJSON()).toEqual({ stepVersion: 3, method: null });

      await expect(heading(page)).toHaveText(text.mfaChoiceTitle);
      await expect(page).toHaveTitle(`${text.mfaChoiceTitle} – ${TENANT}`);
      // One row per method, in order, the Recovery Code last (Story 6.8a); the method this client has no row for is left out.
      const rows = card(page).getByRole('button');
      await expect(rows).toHaveCount(4);
      await expect(rows.nth(0)).toHaveAccessibleName(new RegExp(`^${text.passkeyRow}\\s*${text.passkeyRowSubtitle}$`));
      await expect(rows.nth(1)).toHaveAccessibleName(new RegExp(`^${text.securityKeyRow}\\s*${text.securityKeyRowSubtitle}$`));
      await expect(rows.nth(2)).toHaveAccessibleName(new RegExp(`^${text.totpRow}\\s*${text.totpRowSubtitle}$`));
      await expect(rows.nth(3)).toHaveAccessibleName(new RegExp(`^${text.recoveryCodeRow}\\s*${text.recoveryCodeRowSubtitle}$`));
      await expectAxe(page);

      const chosen = apiPost(page, '/login/api/mfa/choose');
      await rows.nth(2).click();
      expect((await chosen).postDataJSON()).toEqual({ stepVersion: 4, method: 'totp' });
      await expect(heading(page)).toHaveText(text.mfaTitle);
      await expect(card(page).getByRole('button', { name: text.mfaTryAnother })).toBeVisible();
      await expectAxe(page);
    });

    test('"Use your passkey": its copy and "Try another method"', async ({ page }) => {
      const response = await open(page, 'mfa_passkey');
      expect(response.status()).toBe(200);
      await expect(heading(page)).toHaveText(text.mfaPasskeyTitle);
      await expect(card(page)).toContainText(text.mfaPasskeyBody);
      await expect(card(page).getByRole('button', { name: text.mfaPasskeyUse })).toBeVisible();
      await expect(card(page).getByRole('button', { name: text.mfaTryAnother })).toBeVisible();
      await expect(page).toHaveTitle(`${text.mfaPasskeyTitle} – ${TENANT}`);
      await expectAxe(page);
    });
  });

  test.describe(`A Recovery Code at the MFA challenge in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    const recoveryField = (page: Page) => page.getByRole('textbox', { name: text.mfaRecoveryCodeLabel });

    test('"Recovery code" at "Choose another method" leads to "Use a recovery code": its copy, field and Verify', async ({ page }) => {
      await open(page, 'mfa_choice');
      const row = card(page).getByRole('button').last();
      await expect(row).toHaveAccessibleName(new RegExp(`^${text.recoveryCodeRow}\\s*${text.recoveryCodeRowSubtitle}$`));
      const chosen = apiPost(page, '/login/api/mfa/choose');
      await row.click();
      expect((await chosen).postDataJSON()).toEqual({ stepVersion: 4, method: 'recovery_code' });

      await expect(heading(page)).toHaveText(text.mfaRecoveryCodeTitle);
      await expect(card(page)).toContainText(text.mfaRecoveryCodeBody);
      await expect(page).toHaveTitle(`${text.mfaRecoveryCodeTitle} – ${TENANT}`);
      const field = recoveryField(page);
      await expect(field).toHaveValue('');
      await expect(field).toHaveAccessibleDescription(text.mfaRecoveryCodeHelper);
      // `code-input-recovery`: never offered a one-time code or a saved value, nor corrected by the device; capitalized as typed.
      await expect(field).toHaveAttribute('autocomplete', 'off');
      await expect(field).toHaveAttribute('autocapitalize', 'characters');
      await expect(field).toHaveAttribute('spellcheck', 'false');
      await expect(field).toHaveAttribute('inputmode', 'text');
      expect(await field.evaluate((element) => getComputedStyle(element).fontFamily)).toMatch(/mono/i);
      await expect(card(page).getByRole('button', { name: text.mfaVerify, exact: true })).toBeVisible();
      await expect(card(page).getByRole('button', { name: text.mfaTryAnother })).toBeVisible();
      await expectAxe(page);
    });

    test('A wrong code shows "That code isn\'t valid."; the right one, however typed, follows the redirect', async ({ page }) => {
      const response = await open(page, 'mfa_recovery_code');
      expect(response.status()).toBe(200);
      const seen = fetches(page);
      const verify = card(page).getByRole('button', { name: text.mfaVerify, exact: true });

      // An empty field sends nothing.
      await verify.click();
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);

      const field = recoveryField(page);
      await field.fill('AAAA-AAAA');
      const wrong = apiPost(page, '/login/api/mfa/recovery-code');
      await verify.click();
      const request = await wrong;
      expect(request.postDataJSON()).toEqual({ stepVersion: 5, code: 'AAAA-AAAA' });
      expect(request.headers()['x-gatekeep-csrf']).toBe(MFA_RECOVERY_CODE_CSRF);

      await expect(field).toHaveAccessibleDescription(text.mfaRecoveryCodeInvalid);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(field).toHaveValue('');
      await expect(page).toHaveTitle(`Error: ${text.mfaRecoveryCodeTitle} – ${TENANT}`);
      await expectAxe(page);

      // The server normalizes case, hyphens and spaces: the code is sent as typed.
      const typed = MFA_RECOVERY_CODE.replace('-', ' ').toLowerCase();
      await field.fill(typed);
      const right = apiPost(page, '/login/api/mfa/recovery-code');
      await field.press('Enter');
      expect((await right).postDataJSON()).toEqual({ stepVersion: 5, code: typed });
      await page.waitForURL((url) => url.pathname === '/login/' && url.searchParams.get('fixture') === 'generic_error');
      await expect(heading(page)).toHaveText(text.genericErrorTitle);
    });

    test('"Try another method" at "Use a recovery code" opens "Choose another method"', async ({ page }) => {
      await open(page, 'mfa_recovery_code');
      const choose = apiPost(page, '/login/api/mfa/choose');
      await card(page).getByRole('button', { name: text.mfaTryAnother }).click();
      expect((await choose).postDataJSON()).toEqual({ stepVersion: 5, method: null });
      await expect(heading(page)).toHaveText(text.mfaChoiceTitle);
    });

    test('A retired challenge shows "Too many attempts. Try again later, or use another method." on the code field', async ({ page }) => {
      const response = await open(page, 'mfa_recovery_code_exhausted');
      expect(response.status()).toBe(200);
      await expect(heading(page)).toHaveText(text.mfaRecoveryCodeTitle);
      const field = recoveryField(page);
      await expect(field).toHaveAccessibleDescription(text.exhausted);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(page).toHaveTitle(`Error: ${text.mfaRecoveryCodeTitle} – ${TENANT}`);
      await expect(card(page).getByRole('button', { name: text.mfaTryAnother })).toBeVisible();
      await expectAxe(page);
    });
  });

  test.describe(`Login's "Use a recovery code" in ${scheme}`, () => {
    test.use({ colorScheme: scheme });

    const emailField = (page: Page) => page.getByRole('textbox', { name: text.emailLabel });
    const recoveryField = (page: Page) => page.getByRole('textbox', { name: text.mfaRecoveryCodeLabel });

    test('"Use a recovery code" at Login opens the email-and-code screen, the email typed kept: its copy, fields and actions', async ({ page }) => {
      await open(page, 'login');
      const link = card(page).getByRole('button', { name: text.loginRecoveryCode });
      await expect(link).toBeVisible();
      await expectAxe(page);
      await emailField(page).fill('passkey.only@example.com');

      const started = apiPost(page, '/login/api/recovery-login/start');
      await link.click();
      const request = await started;
      expect(request.postDataJSON()).toEqual({ stepVersion: 1 });
      expect(request.headers()['x-gatekeep-csrf']).toBe(LOGIN_CSRF);

      await expect(heading(page)).toHaveText(text.recoveryLoginTitle);
      await expect(card(page)).toContainText(text.recoveryLoginBody);
      await expect(page).toHaveTitle(`${text.recoveryLoginTitle} – ${TENANT}`);
      await expect(emailField(page)).toHaveValue('passkey.only@example.com');
      await expect(emailField(page)).toHaveAttribute('autocomplete', 'email');
      const field = recoveryField(page);
      await expect(field).toHaveValue('');
      await expect(field).toHaveAccessibleDescription(text.mfaRecoveryCodeHelper);
      // `code-input-recovery`, as at the challenge: never offered a saved value, nor corrected by the device.
      await expect(field).toHaveAttribute('autocomplete', 'off');
      await expect(field).toHaveAttribute('autocapitalize', 'characters');
      await expect(field).toHaveAttribute('spellcheck', 'false');
      expect(await field.evaluate((element) => getComputedStyle(element).fontFamily)).toMatch(/mono/i);
      await expect(card(page).getByRole('button')).toHaveText([text.continue, text.backToLogin]);
      // Story 6.9b: "No codes? Recover by email" shows only where the Tenant allows email recovery; this step says it doesn't.
      await expect(card(page)).not.toContainText(/recover by email/i);
      await expect(card(page).getByTestId('recovery-login-by-email')).toHaveCount(0);
      await expectAxe(page);
    });

    test('"No codes? Recover by email", where the Tenant allows it, opens Forgot password with the email typed', async ({ page }) => {
      const response = await open(page, 'recovery_login_email');
      expect(response.status()).toBe(200);
      const byEmail = card(page).getByRole('button', { name: text.recoverByEmail });
      await expect(byEmail).toBeVisible();
      await expect(card(page).getByRole('button')).toHaveText([text.continue, text.recoverByEmail, text.backToLogin]);
      await expectAxe(page);

      const posts: Request[] = [];
      page.on('request', (request) => {
        if (request.method() === 'POST' && new URL(request.url()).pathname !== '/login/api/passkey-signin/options') posts.push(request);
      });
      await emailField(page).fill('known@example.com');
      await byEmail.click();

      await expect(heading(page)).toHaveText(text.forgotTitle);
      await expect(emailField(page)).toHaveValue('known@example.com');
      await expect(page).toHaveTitle(`${text.forgotTitle} – ${TENANT}`);
      // The requests the page would make itself: Back to Login, Login's Continue with the email typed, "Forgot password?".
      expect(posts.map((request) => new URL(request.url()).pathname)).toEqual([
        '/login/api/recovery-login/back',
        '/login/api/identifier',
        '/login/api/reset/open',
      ]);
      expect(posts[0]!.postDataJSON()).toEqual({ stepVersion: 2 });
      expect(posts[0]!.headers()['x-gatekeep-csrf']).toBe(RECOVERY_LOGIN_CSRF);
      expect(posts[1]!.postDataJSON()).toEqual({ stepVersion: 1, email: 'known@example.com' });
      expect(posts[1]!.headers()['x-gatekeep-csrf']).toBe(LOGIN_CSRF);
      expect(posts[2]!.postDataJSON()).toEqual({ stepVersion: 2 });
      expect(posts[2]!.headers()['x-gatekeep-csrf']).toBe(PASSWORD_CSRF);
      await expectAxe(page);
    });

    test('"No codes? Recover by email" with no email typed goes back to Login only', async ({ page }) => {
      await open(page, 'recovery_login_email');
      const posts: string[] = [];
      page.on('request', (request) => {
        const pathname = new URL(request.url()).pathname;
        if (request.method() === 'POST' && pathname !== '/login/api/passkey-signin/options') posts.push(pathname);
      });
      await card(page).getByRole('button', { name: text.recoverByEmail }).click();

      await expect(heading(page)).toHaveText(text.loginTitle);
      await page.waitForTimeout(300);
      expect(posts).toEqual(['/login/api/recovery-login/back']);
    });

    test('A wrong code shows "That code isn\'t valid." with the email kept; the right one, however typed, asks for a new Passkey', async ({ page }) => {
      const response = await open(page, 'recovery_login');
      expect(response.status()).toBe(200);
      const seen = fetches(page);
      const proceed = card(page).getByRole('button', { name: text.continue, exact: true });
      await emailField(page).fill('passkey.only@example.com');

      // An empty code sends nothing.
      await proceed.click();
      await page.waitForTimeout(300);
      expect(seen).toEqual([]);

      const field = recoveryField(page);
      await field.fill('AAAA-AAAA');
      const wrong = apiPost(page, '/login/api/recovery-login');
      await proceed.click();
      const request = await wrong;
      expect(request.postDataJSON()).toEqual({ stepVersion: 2, email: 'passkey.only@example.com', code: 'AAAA-AAAA' });
      expect(request.headers()['x-gatekeep-csrf']).toBe(RECOVERY_LOGIN_CSRF);

      await expect(field).toHaveAccessibleDescription(text.mfaRecoveryCodeInvalid);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(field).toBeFocused();
      await expect(field).toHaveValue('');
      await expect(emailField(page)).toHaveValue('passkey.only@example.com');
      await expect(page).toHaveTitle(`Error: ${text.recoveryLoginTitle} – ${TENANT}`);
      await expectAxe(page);

      // The server normalizes case, hyphens and spaces: the code is sent as typed.
      const typed = RECOVERY_LOGIN_CODE.replace('-', ' ').toLowerCase();
      await field.fill(typed);
      const right = apiPost(page, '/login/api/recovery-login');
      await field.press('Enter');
      expect((await right).postDataJSON()).toEqual({ stepVersion: 2, email: 'passkey.only@example.com', code: typed });
      await expectRequiredOffer(page);
      await expectAxe(page);
    });

    test('A refused code\'s step shows "That code isn\'t valid." on the code field, the email filled in', async ({ page }) => {
      const response = await open(page, 'recovery_login_invalid');
      expect(response.status()).toBe(200);
      await expect(heading(page)).toHaveText(text.recoveryLoginTitle);
      await expect(emailField(page)).toHaveValue('passkey.only@example.com');
      const field = recoveryField(page);
      await expect(field).toHaveAccessibleDescription(text.mfaRecoveryCodeInvalid);
      await expect(field).toHaveAttribute('aria-invalid', 'true');
      await expect(page).toHaveTitle(`Error: ${text.recoveryLoginTitle} – ${TENANT}`);
      await expectAxe(page);
    });

    test('"Use a recovery code" follows "Sign up" while sign-up is open, and stays after a refused email', async ({ page }) => {
      await open(page, 'login_signup');
      await expect(card(page).getByRole('button')).toHaveText([text.continue, 'Sign in with a passkey', 'Sign up', text.loginRecoveryCode]);
      await expectAxe(page);

      await open(page, 'login');
      await emailField(page).fill('nope');
      const identified = apiPost(page, '/login/api/identifier');
      await card(page).getByRole('button', { name: text.continue, exact: true }).click();
      await identified;
      await expect(emailField(page)).toHaveAttribute('aria-invalid', 'true');
      await expect(card(page).getByRole('button', { name: text.loginRecoveryCode })).toBeVisible();
      await expect(card(page).getByRole('button')).toHaveText([text.continue, 'Sign in with a passkey', text.loginRecoveryCode]);
    });

    test('A browser without WebAuthn shows no "Use a recovery code", since a recovery ends in a new Passkey', async ({ page }) => {
      await page.addInitScript(() => {
        delete (window as unknown as { PublicKeyCredential?: unknown }).PublicKeyCredential;
      });
      await open(page, 'login');
      await expect(heading(page)).toHaveText(text.loginTitle);
      await expect(card(page).getByRole('button')).toHaveText([text.continue]);
      await expect(card(page).getByRole('button', { name: text.loginRecoveryCode })).toHaveCount(0);
    });

    test('"Back to login" at "Use a recovery code" returns to Login', async ({ page }) => {
      await open(page, 'recovery_login');
      const back = apiPost(page, '/login/api/recovery-login/back');
      await card(page).getByRole('button', { name: text.backToLogin }).click();
      const request = await back;
      expect(request.postDataJSON()).toEqual({ stepVersion: 2 });
      expect(request.headers()['x-gatekeep-csrf']).toBe(RECOVERY_LOGIN_CSRF);
      await expect(heading(page)).toHaveText(text.loginTitle);
    });
  });
}
