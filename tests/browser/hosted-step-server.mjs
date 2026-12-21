// Story 4.1: serves the built Hosted Login bundle (apps/hosted-login/dist) the way Host.Hosted does,
// for hosted-step.spec.ts and the hosted-login surface tests. The browser tests run before the
// isolation stage, which has the database a real Host.Hosted needs, so this stands in for it: the
// same two-marker injection into index.html (<!--gk-head--> becomes the theme link, <!--gk-step-->
// the step's JSON data block, with <, >, &, U+2028 and U+2029 escaped), the same <html> tag, the
// default theme stylesheet with the same selectors at /login/theme/{hash}.css, the bundle's assets
// under /login/assets/, the exact AD-21 headers on every response and no-store on step pages.
// HostedStepTests proves the real host sends exactly this shape.
//
// Any other path is a step page. ?fixture= picks its step: generic_error (the default), hostile (a
// Tenant name that tries to close the block), unknown (an unknown step name), broken (unparsable
// JSON), missing (no data block at all), login (Story 4.2's Login step), login_kept (Login with
// the email kept from a restart), or a redirect step to another origin, which the client must never
// follow: redirect_protocol_relative, redirect_absolute, redirect_backslash or redirect_tab.
//
// Story 4.2: Hosted Login's two API requests are stubbed, as Host.Hosted answers them, each refusing
// a request without the fixture's CSRF token or this server's exact Origin with 403:
// - POST /login/api/identifier: "nope" gets Login with the email_invalid field error, redirect@example.com
//   a redirect step to /login/?fixture=generic_error, unavailable@example.com Generic error temporarily_unavailable
//   (as with no database Connection enabled), and any other email the Password step for it (Story 4.9).
// - POST /login/api/transaction/extend: Login with a fresh 30-minute life.
//
// Story 4.7: sign-up's fixtures and requests, for hosted-signup.spec.ts: login_signup (Login with "Sign up"), signup
// and signup_excellent (Signup under a Good or Excellent policy), verify_email, email_verified_app and
// email_verified_close, link_expired and link_sent. The stubbed requests answer as Host.Hosted does:
// - POST /login/api/signup/open: Signup with the email typed; /login/api/signup/back: Login with the email kept.
// - POST /login/api/signup: "aaaaaaaaaaaa" gets Signup naming the classes rule, anything else Email verification
//   required for the email typed.
// - POST /login/api/verification/resend: Email verification required, resent; /login/api/verification/continue: the
//   same step with not_verified_yet.
// - POST /login/api/verification/new-link: the neutral confirmation, with the link-bound CSRF token in place of the
//   transaction's.
// - POST /login/api/transaction/extend from Signup or Email verification required: that same step with a fresh life.
//
// Story 4.8: signup_terms is Signup with the Tenant's terms URL. POST /login/api/signup for terms@example.com answers
// Signup with terms_required unless acceptTerms is true, as Host.Hosted does with a terms URL set; the password
// "rate-limited" gets a 429 Generic error temporarily_unavailable, as a rate-limited sign-up does. signup_terms_late is
// Signup for terms@example.com with no terms URL yet, so the client sends acceptTerms false and the server's
// terms_required, with the URL, is what shows the row; signup_terms_hostile has a terms URL that isn't https.
//
// Story 4.9: password and password_long are the Password step, for known@example.com and for an address too long to fit
// one line at 320px. The stubbed requests answer as Host.Hosted does:
// - POST /login/api/password: the password Correct-Horse-7battery gets a redirect step to /login/?fixture=generic_error,
//   "rate-limited" a 429 Generic error temporarily_unavailable, and any other the Password step with incorrect.
// - POST /login/api/password/back: Login with the email kept.
// - POST /login/api/transaction/extend from the Password step: that same step with a fresh life.
//
// Story 4.11: reset's fixtures and requests, for hosted-reset.spec.ts: forgot_password, reset_link_sent (the neutral
// confirmation with "Back to login"), reset_password (a usable reset link's page, opened with ?token=), reset_link_expired
// (Link expired for a reset link), password_changed_login and password_changed_close. The stubbed requests answer as
// Host.Hosted does:
// - POST /login/api/reset/open: Forgot password for known@example.com.
// - POST /login/api/reset: "nope" gets Forgot password with email_invalid, any other address the same confirmation.
// - POST /login/api/reset/back: Login with the email kept.
// - POST /login/api/reset/complete, with the reset-link CSRF token: another token gets Link expired; a confirmation that
//   differs gets Reset password with password_mismatch, "aaaaaaaaaaaa" Reset password naming the classes rule, anything
//   else Password changed with "You can close this page.".
// - POST /login/api/reset/new-link, with the reset-link CSRF token: the neutral confirmation.
// - POST /login/api/transaction/extend from Forgot password or the reset confirmation: that same step with a fresh life.
//
// Story 4.13: logout's fixtures and request, for hosted-logout.spec.ts: logout (the confirmation for an end-session request
// with no parameters), logout_redirect (the confirmation for one with a valid hint, the Application's registered logout URL
// and a state), logged_out (a completed logout with no redirect) and logged_out_redirect (one with a redirect to the
// Application), and the logged_out_hostile_* fixtures (redirectTo a javascript: or data: URL, one with userinfo or an embedded
// tab, which the client must never open). Their values are hosted-logout-fixture.mjs's, which the spec imports. The
// stubbed request answers as Host.Hosted does:
// - POST /login/api/logout, with the Session-bound logout CSRF token: logged_out, its redirectTo the registered logout URL
//   with the state when the parameters posted back are logout_redirect's, else null.
//
// Story 5.3: a setup link's fixtures and request, for hosted-setup.spec.ts: set_password (a usable setup link's page, opened
// at /login/verify-email with ?token=, as the verification email's link is) and setup_link_expired (Link expired for an
// unusable setup link: no link kept, so no "Send a new link"). Password changed's data carries setup, false for a reset's.
// The stubbed request answers as Host.Hosted does:
// - POST /login/api/setup/complete, with the setup-link CSRF token: another token gets Link expired with no link; a
//   confirmation that differs gets Set password with password_mismatch, "aaaaaaaaaaaa" Set password naming the classes
//   rule, anything else Password changed with setup and "You can close this page.".
//
// Story 5.4: blocked is Blocked account, with no action. POST /login/api/password with BLOCKED_PASSWORD answers it, as
// Host.Hosted does for the correct password of a blocked User.
//
// Story 6.1: passkey is the Passkey offer after a verified email, and passkey_refusing the same offer from a transaction whose
// create the server refuses whatever is sent (as for a credential already registered). The stubbed requests answer as
// Host.Hosted does:
// - POST /login/api/passkey/options: the offer carrying creation options for RP localhost, with PASSKEY_CHALLENGE.
// - POST /login/api/passkey: a credential whose client data is a webauthn.create for PASSKEY_CHALLENGE at this server's
//   origin, with an attestation object, gets a redirect step to /login/?fixture=generic_error; anything else, and
//   anything from passkey_refusing, the offer with passkey_failed.
// - POST /login/api/passkey/skip: the same redirect step.
// - POST /login/api/transaction/extend from the offer: the offer with a fresh life.
//
// Story 6.2: recovery_codes is "Save your recovery codes" after a first Passkey. The step holds no code. The stubbed requests
// answer as Host.Hosted does:
// - POST /login/api/recovery-codes: { codes: RECOVERY_CODES }, the one answer that is not a step.
// - POST /login/api/recovery-codes/confirm: with saved true, a redirect step to /login/?fixture=generic_error; otherwise the
//   step again with recovery_codes_unsaved.
// - POST /login/api/transaction/extend from the step: the step with a fresh life.
// recovery_codes_reveal_failing is the same step whose reveal answers 503 Generic error (temporarily_unavailable), as a key
// custody failure does, and recovery_codes_reveal_malformed one whose reveal answers a codes array that isn't a set.
//
// Story 6.3: Passkey sign-in at Login. login_passkey_refusing is Login from a transaction whose sign-in the server refuses
// whatever is sent (as for an unknown credential). The stubbed requests answer as Host.Hosted does:
// - POST /login/api/passkey-signin/options: Login carrying request options for RP localhost, with PASSKEY_SIGNIN_CHALLENGE,
//   user verification required and no credential listed, alike for every caller.
// - POST /login/api/passkey-signin: an assertion whose client data is a webauthn.get for PASSKEY_SIGNIN_CHALLENGE at this
//   server's origin, with authenticator data, a signature and a user handle, gets a redirect step to
//   /login/?fixture=generic_error; anything else, and anything from login_passkey_refusing, Login with passkey_failed.
// - POST /login/api/transaction/extend from login_passkey_refusing: that Login with a fresh life.
//
// Story 6.5a: first-Factor enrolment under an Always MFA policy. enrolment_code is the enrolment email check after a
// password, for known@example.com; enrolment_choice the Factor choice listing the Passkey (and a method this client has no
// row for, which it leaves out); passkey_required the Passkey offer with required true. The stubbed requests answer as
// Host.Hosted does:
// - POST /login/api/enrolment/email-code: ENROLMENT_CODE gets the Factor choice; EXPIRED_CODE the step with code_expired,
//   EXHAUSTED_CODE with code_attempts_exhausted, LAST_ATTEMPT_CODE with code_incorrect and 1 attempt left, LIMITED_CODE a
//   429 Generic error temporarily_unavailable, and any other code the step with code_incorrect and 4 attempts left.
// - POST /login/api/enrolment/email-code/resend: the step, resent.
// - POST /login/api/enrolment/choose: passkey gets the required Passkey offer; anything else the choice again.
// - POST /login/api/passkey/options from the required offer: the required offer carrying creation options.
// - POST /login/api/passkey from the required offer: a credential created here gets "Save your recovery codes"; anything
//   else the required offer with passkey_failed. POST /login/api/passkey/skip from it: the required offer again (refused).
// - POST /login/api/transaction/extend from any of the three: that same step with a fresh life.
//
// Story 6.5b: an authenticator app's enrolment. The Factor choice also lists totp; enrolment_totp is "Scan with your app".
// - POST /login/api/enrolment/choose: totp gets "Scan with your app".
// - POST /login/api/enrolment/totp from it: the setup (TOTP_SETUP_KEY, its otpauth URI and a QR path), the same every time,
//   as the server holds one seed per transaction.
// - POST /login/api/enrolment/totp/confirm from it: TOTP_CODE gets "Save your recovery codes"; any other code the step with
//   code_incorrect.
// - POST /login/api/transaction/extend from it: the step with a fresh life.
// enrolment_totp_reveal_failing's reveal answers 503 Generic error temporarily_unavailable, as a custody failure does, and
// enrolment_totp_reveal_malformed's a setup whose key and QR path aren't in their shapes.
//
// Story 6.6: a security key's enrolment. The Factor choice also lists security_key, between the Passkey and totp;
// enrolment_security_key is "Use your security key".
// - POST /login/api/enrolment/choose: security_key gets "Use your security key".
// - POST /login/api/enrolment/security-key/options from it: the step carrying a security key's creation options (cross-platform,
//   no resident key, user verification discouraged) for RP localhost, with SECURITY_KEY_CHALLENGE.
// - POST /login/api/enrolment/security-key from it: a credential whose client data is a webauthn.create for
//   SECURITY_KEY_CHALLENGE at this server's origin gets "Save your recovery codes"; anything else the step with
//   security_key_failed. From enrolment_security_key_registered, any credential gets the step with security_key_registered,
//   as a key the Tenant already holds does; from enrolment_security_key_refusing, the step with security_key_failed.
// - POST /login/api/transaction/extend from any of them: that step with a fresh life.
//
// Story 6.7a: the authenticator app challenge after the password; mfa_totp is "Enter your code".
// - POST /login/api/mfa/totp from it: MFA_CODE gets the redirect; LIMITED_CODE the limited 429 Generic error
//   temporarily_unavailable; any other code the step with code_incorrect, as a wrong, reused or malformed code alike.
// - POST /login/api/transaction/extend from it: the step with a fresh life.
//
// Story 6.7b: the security key and Passkey challenges and "Choose another method". mfa_security_key is "Use your security key"
// for a User holding all three methods (with "Try another method"); mfa_security_key_only for one holding only a key (without
// it); mfa_totp_other is "Enter your code" with "Try another method"; mfa_choice lists passkey, security_key and totp (and a
// method this client has no row for, which it leaves out); mfa_passkey is "Use your passkey"; mfa_security_key_exhausted is
// "Use your security key" with code_attempts_exhausted, as a retired challenge renders it.
// - POST /login/api/mfa/totp from mfa_totp_other: MFA_CODE gets the redirect; any other code that step with code_incorrect,
//   keeping its CSRF token and "Try another method".
// - POST /login/api/mfa/choose from any of them: a null method gets mfa_choice; passkey, security_key or totp that method's
//   challenge, with "Try another method"; anything else 400 Generic error method_unavailable.
// - POST /login/api/mfa/security-key/options: the step carrying request options for RP localhost with MFA_KEY_CHALLENGE, user
//   verification discouraged and MFA_KEY_CREDENTIAL_ID listed (usb). POST /login/api/mfa/passkey/options: MFA_PASSKEY_CHALLENGE,
//   required, MFA_PASSKEY_CREDENTIAL_ID listed (internal).
// - POST /login/api/mfa/security-key and /login/api/mfa/passkey: an assertion of the listed credential whose client data is a
//   webauthn.get for the challenge at this server's origin, with authenticator data and a signature (a user handle optional),
//   gets the redirect; anything else the step with security_key_failed or passkey_failed.
// - POST /login/api/transaction/extend from any of them: that step with a fresh life.
//
// Story 6.8a: a Recovery Code at the MFA challenge. mfa_choice also lists recovery_code; mfa_recovery_code is "Use a recovery
// code", with "Try another method"; mfa_recovery_code_exhausted is the same with code_attempts_exhausted, as a retired
// challenge renders it.
// - POST /login/api/mfa/choose with recovery_code: mfa_recovery_code.
// - POST /login/api/mfa/recovery-code from it: MFA_RECOVERY_CODE, in any case and with or without its hyphen or spaces, gets the
//   redirect; any other code the step with recovery_code_invalid.
// - POST /login/api/transaction/extend from it: the step with a fresh life.
//
// Story 6.8b: Login's "Use a recovery code", for a Passkey-only account. Every Login fixture shows the link; recovery_login is
// the email-and-code screen, recovery_login_invalid the same with recovery_code_invalid.
// - POST /login/api/recovery-login/start from Login: recovery_login, with no email (the page keeps the one typed).
// - POST /login/api/recovery-login from it: RECOVERY_LOGIN_CODE, in any case and with or without its hyphen or spaces, gets the
//   required Passkey creation (passkey_required); any other code the step with recovery_code_invalid.
// - POST /login/api/recovery-login/back from it: Login.
// - POST /login/api/transaction/extend from it: the step with a fresh life.
//
// Story 6.9b: email recovery for a Passkey-only account. recovery_login carries emailRecovery false; recovery_login_email is the
// same screen where the Tenant allows email recovery, with "No codes? Recover by email".
// - POST /login/api/recovery-login/reset from it, with RECOVERY_LOGIN_CSRF: Forgot password carrying the email posted (none when
//   empty); any other CSRF token Login. email_recovery_offer,
// email_recovery_cancel and email_recovery_enrol are the three link pages, each opened with its link in ?token= and carrying its
// own link-bound CSRF token; email_recovery_link_expired is the Link expired every unusable one gets, with no link kept, so no
// "Send a new link". The stubbed requests answer as Host.Hosted does, each refusing any other CSRF token with 403:
// - POST /login/api/email-recovery/start, with the offer's token: EMAIL_RECOVERY_OFFER_LINK gets "Your recovery starts in 24
//   hours."; EMAIL_RECOVERY_LIMITED_LINK the limited 429 Generic error temporarily_unavailable; any other link Link expired.
// - POST /login/api/email-recovery/cancel, with the cancel page's token: EMAIL_RECOVERY_CANCEL_LINK gets "Recovery cancelled.";
//   any other link Link expired.
// - POST /login/api/email-recovery/passkey/options, with the enrol page's token: EMAIL_RECOVERY_ENROL_LINK gets the page
//   carrying creation options for RP localhost with EMAIL_RECOVERY_CHALLENGE; any other link Link expired.
// - POST /login/api/email-recovery/passkey, with the enrol page's token: EMAIL_RECOVERY_ENROL_LINK and a credential whose client
//   data is a webauthn.create for EMAIL_RECOVERY_CHALLENGE at this server's origin get { codes: RECOVERY_CODES }, the reveal that
//   is not a step; anything else Link expired.
//
//   node hosted-step-server.mjs <port>

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, statSync } from 'node:fs';
import { createServer } from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { tokens } from '@gatekeep/design-tokens';
import { APP_LOGOUT_URL, HOSTILE_LOGOUT_TARGETS, ID_TOKEN_HINT, LOGOUT_CSRF, LOGOUT_STATE } from './hosted-logout-fixture.mjs';

const [port] = process.argv.slice(2);
if (!port) {
  console.error('usage: node hosted-step-server.mjs <port>');
  process.exit(2);
}

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const dist = path.join(root, 'apps', 'hosted-login', 'dist');
if (!existsSync(path.join(dist, 'index.html'))) {
  console.error('apps/hosted-login/dist/index.html is missing: build the apps first (pnpm -r build).');
  process.exit(1);
}

export const HEAD_MARKER = '<!--gk-head-->';
export const STEP_MARKER = '<!--gk-step-->';
const HTML_TAG = '<html lang="en" data-gk-surface="hosted" data-gk-scheme="auto">';

/**
 * The AD-21 header values, read from their one definition, src/Adapters/Hosting/SecurityHeaders.cs,
 * so the policy under test can't drift from the hosts'. Each constant's string literals, joined.
 */
function readSecurityHeaders() {
  const source = readFileSync(path.join(root, 'src', 'Adapters', 'Hosting', 'SecurityHeaders.cs'), 'utf8');
  const constant = (name) => {
    const declaration = new RegExp(`public const string ${name}\\s*=((?:\\s*"[^"]*"\\s*\\+?)+);`).exec(source);
    const literals = declaration ? [...declaration[1].matchAll(/"([^"]*)"/g)].map((match) => match[1]) : [];
    if (literals.length === 0) {
      console.error(`SecurityHeaders.${name} isn't in src/Adapters/Hosting/SecurityHeaders.cs.`);
      process.exit(1);
    }
    return literals.join('');
  };
  return {
    'Content-Security-Policy': constant('ContentSecurityPolicy'),
    'Referrer-Policy': constant('ReferrerPolicy'),
    'X-Frame-Options': constant('FrameOptions'),
    'X-Content-Type-Options': constant('ContentTypeOptions'),
  };
}

const securityHeaders = readSecurityHeaders();

/** The default theme, as Tenancy's ThemeStylesheet writes it: the same selectors, from the same tokens. */
function themeCss() {
  const names = Object.keys(tokens.schemes.light);
  const rule = (indent, selectors, scheme) =>
    `${indent}${selectors} {\n${indent}  color-scheme: ${scheme};\n` +
    names.map((name) => `${indent}  --gk-${name === 'sh' ? 'elevation-sh' : `color-${name}`}: ${tokens.schemes[scheme][name]};\n`).join('') +
    `${indent}}\n`;
  return (
    '/* Hosted Login theme: the Tenant\'s design tokens (AD-21, AD-22). */\n' +
    rule('', '[data-gk-theme][data-gk-theme],\n[data-gk-theme] [data-gk-scheme],\n[data-gk-theme][data-gk-scheme="light"],\n[data-gk-theme] [data-gk-scheme="light"]', 'light') +
    rule('', '[data-gk-theme][data-gk-scheme="dark"],\n[data-gk-theme] [data-gk-scheme="dark"]', 'dark') +
    '@media (prefers-color-scheme: dark) {\n' +
    rule('  ', '[data-gk-theme][data-gk-scheme="auto"],\n  [data-gk-theme] [data-gk-scheme="auto"]', 'dark') +
    '}\n'
  );
}

const theme = themeCss();
const themeHref = `/login/theme/${createHash('sha256').update(theme, 'utf8').digest('hex').slice(0, 16)}.css`;

const genericError = (tenant) => ({
  step: 'generic_error',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant, code: 'invalid_request', traceId: '4bf92f3577b34da6a3ce929d0e0e4736' },
  csrfToken: null,
});

/** The fixture transaction's CSRF token, which the stubbed API requires. */
export const CSRF = 'fixture-csrf-token';

/** A sign-in transaction's sliding life, as SecurityLimits.SignInTransactionLifetime: 30 minutes. */
const LIFE = 1800;

const login = (email = null, error = null, expiresInSeconds = LIFE, signupEnabled = false, csrfToken = CSRF, passkeyOptions = null) => ({
  step: 'login',
  stepVersion: 1,
  expiresInSeconds,
  data: { tenant: 'Northwind', email, error, signupEnabled, passkeyOptions },
  csrfToken,
});

/**
 * Story 4.7: Signup's and Email verification required's CSRF tokens. A real transaction has one token for every step;
 * the harness gives each its own, so "Keep going" (POST /login/api/transaction/extend, whose body is empty) answers the
 * step it was posted from, as Host.Hosted does.
 */
export const SIGNUP_CSRF = 'fixture-csrf-signup';
export const VERIFY_CSRF = 'fixture-csrf-verify';

/** Story 4.9: the Password step's CSRF token, its own for the same reason. */
export const PASSWORD_CSRF = 'fixture-csrf-password';

/** Story 4.9: the password the stubbed Log in accepts. */
export const CORRECT_PASSWORD = 'Correct-Horse-7battery';

/** Story 5.4: the password the stubbed Log in answers Blocked account for: a blocked User's correct one. */
export const BLOCKED_PASSWORD = 'Blocked-Horse-7battery';

/** Story 4.9: an address too long for one line of the identifier chip at 320px. */
export const LONG_EMAIL = 'a.very.long.first.name.and.a.very.long.last.name.for.wrapping@subdomain.northwind-example.com';

/** Story 4.11: Forgot password's and the reset confirmation's CSRF tokens, each its own for "Keep going". */
export const FORGOT_CSRF = 'fixture-csrf-forgot';
export const RESET_SENT_CSRF = 'fixture-csrf-reset-sent';

/** Story 4.11: the reset-link-bound CSRF token Reset password and a reset link's Link expired carry. */
export const RESET_CSRF = 'fixture-reset-csrf-token';

/** Story 4.11: the reset link the reset_password page is opened with, in its ?token=. */
export const RESET_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB';

/** Story 5.3: the setup-link-bound CSRF token Set password carries, derived as a reset link's is. */
export const SETUP_CSRF = 'fixture-setup-csrf-token';

/** Story 5.3: the setup link the set_password page is opened with, in its ?token=. */
export const SETUP_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC';

/** Story 4.7: the link-bound CSRF token Link expired's "Send a new link" carries. */
export const LINK_CSRF = 'fixture-link-csrf-token';

/** Story 4.7: the expired link's own value, which Link expired keeps for "Send a new link". */
export const LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA';

/** Story 4.8: the Tenant's terms URL the signup_terms fixture links to. */
export const TERMS_URL = 'https://northwind.example/terms';

const signup = (email = null, strength = 'good', error = null, rules = [], termsUrl = null) => ({
  step: 'signup',
  stepVersion: 2,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', email, policy: { minLength: 12, strength }, error, rules, termsUrl },
  csrfToken: SIGNUP_CSRF,
});

const password = (email = 'known@example.com', error = null) => ({
  step: 'password',
  stepVersion: 2,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', email, error },
  csrfToken: PASSWORD_CSRF,
});

const verifyEmail = (email = 'new.user@example.com', resent = false, error = null) => ({
  step: 'verify_email',
  stepVersion: 3,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', email, resent, error },
  csrfToken: VERIFY_CSRF,
});

const emailVerified = (location) => ({
  step: 'email_verified',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', continueTo: location === null ? 'close' : 'app', location },
  csrfToken: null,
});

const linkSent = { step: 'link_sent', stepVersion: 1, expiresInSeconds: null, data: { tenant: 'Northwind' }, csrfToken: null };

/** Story 4.11: reset's steps. */
const forgotPassword = (email = 'known@example.com', error = null) => ({
  step: 'forgot_password',
  stepVersion: 3,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', email, error },
  csrfToken: FORGOT_CSRF,
});

const resetLinkSent = {
  step: 'link_sent',
  stepVersion: 4,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', back: true },
  csrfToken: RESET_SENT_CSRF,
};

const resetPassword = (error = null, rules = []) => ({
  step: 'reset_password',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', email: 'known@example.com', policy: { minLength: 12, strength: 'good' }, error, rules },
  csrfToken: RESET_CSRF,
});

const resetLinkExpired = {
  step: 'link_expired',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', token: RESET_LINK, purpose: 'reset' },
  csrfToken: RESET_CSRF,
};

const passwordChanged = (continueTo, setup = false) => ({
  step: 'password_changed',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', continueTo, setup },
  csrfToken: null,
});

/** Story 5.3: a setup link's steps. */
const setPassword = (error = null, rules = []) => ({
  step: 'set_password',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', email: 'invited@example.com', policy: { minLength: 12, strength: 'good' }, error, rules },
  csrfToken: SETUP_CSRF,
});

const setupLinkExpired = {
  step: 'link_expired',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', token: null, purpose: 'verification' },
  csrfToken: null,
};

/** Story 4.13: logout's steps. */
const logout = (idTokenHint = null, postLogoutRedirectUri = null, state = null, clientId = null) => ({
  step: 'logout',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', idTokenHint, postLogoutRedirectUri, state, clientId },
  csrfToken: LOGOUT_CSRF,
});

const loggedOut = (redirectTo = null) => ({
  step: 'logged_out',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', redirectTo },
  csrfToken: null,
});

/** Story 6.1: the Passkey offer's CSRF tokens: one whose create is checked, and one whose create is always refused. */
export const PASSKEY_CSRF = 'fixture-csrf-passkey';
export const PASSKEY_REFUSE_CSRF = 'fixture-csrf-passkey-refuse';

/** Story 6.1: the challenge the stubbed options carry, as base64url: 32 bytes. */
export const PASSKEY_CHALLENGE = Buffer.alloc(32, 7).toString('base64url');

/** Story 6.1: the creation options Host.Hosted's options request answers with, for an RP the browser accepts here. */
const passkeyOptions = {
  rp: { id: 'localhost', name: 'Northwind' },
  user: { id: Buffer.from('fixture-user-handle-0000000000001').toString('base64url'), name: 'new.user@example.com', displayName: 'new.user@example.com' },
  challenge: PASSKEY_CHALLENGE,
  pubKeyCredParams: [
    { type: 'public-key', alg: -7 },
    { type: 'public-key', alg: -257 },
  ],
  timeout: 300000,
  attestation: 'none',
  authenticatorSelection: { residentKey: 'required', userVerification: 'required' },
  excludeCredentials: [],
};

const passkey = (error = null, options = null, csrfToken = PASSKEY_CSRF, required = false) => ({
  step: 'passkey',
  stepVersion: 4,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error, options, required },
  csrfToken,
});

/** Story 6.5a: the enrolment email check's, the Factor choice's and the required Passkey offer's CSRF tokens. */
export const ENROLMENT_CODE_CSRF = 'fixture-csrf-enrolment-code';
export const ENROLMENT_CHOICE_CSRF = 'fixture-csrf-enrolment-choice';
export const PASSKEY_REQUIRED_CSRF = 'fixture-csrf-passkey-required';

/** Story 6.5a: the codes the stubbed check answers each way for. */
export const ENROLMENT_CODE = '246810';
export const EXPIRED_CODE = '000000';
export const EXHAUSTED_CODE = '999999';
export const LAST_ATTEMPT_CODE = '111111';
export const LIMITED_CODE = '429429';

const enrolmentCode = (error = null, attemptsLeft = null, resent = false) => ({
  step: 'enrolment_code',
  stepVersion: 3,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', email: 'known@example.com', error, attemptsLeft, resent },
  csrfToken: ENROLMENT_CODE_CSRF,
});

const enrolmentChoice = () => ({
  step: 'enrolment_choice',
  stepVersion: 4,
  expiresInSeconds: LIFE,
  // A method the client has no row for yet is listed too: it is left out. Story 6.5b: the Tenant allows TOTP. Story 6.6: and
  // security keys, listed between the two.
  data: { tenant: 'Northwind', methods: ['passkey', 'security_key', 'totp', 'carrier_pigeon'] },
  csrfToken: ENROLMENT_CHOICE_CSRF,
});

/** Story 6.5b: "Scan with your app"'s CSRF token, its setup key, the code it accepts, and the setup it reveals. */
export const ENROLMENT_TOTP_CSRF = 'fixture-csrf-enrolment-totp';
export const ENROLMENT_TOTP_FAIL_CSRF = 'fixture-csrf-enrolment-totp-fail';
export const ENROLMENT_TOTP_MALFORMED_CSRF = 'fixture-csrf-enrolment-totp-malformed';
export const TOTP_SETUP_KEY = 'JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP';
export const TOTP_CODE = '135790';
export const TOTP_SETUP = Object.freeze({
  setupKey: TOTP_SETUP_KEY,
  otpauthUri: `otpauth://totp/Northwind:known%40example.com?secret=${TOTP_SETUP_KEY}&issuer=Northwind&digits=6&period=30`,
  // A 21-module symbol's three finder patterns inside a 4-module quiet zone: drawn as the server draws, not a scannable code.
  qr: {
    size: 29,
    path: [
      [4, 4], [22, 4], [4, 22],
    ]
      .map(([x, y]) => `M${x} ${y}h7v1h-7zM${x} ${y + 6}h7v1h-7zM${x} ${y + 1}h1v5h-1zM${x + 6} ${y + 1}h1v5h-1zM${x + 2} ${y + 2}h3v3h-3z`)
      .join(''),
  },
});

const enrolmentTotp = (error = null, csrfToken = ENROLMENT_TOTP_CSRF) => ({
  step: 'enrolment_totp',
  stepVersion: 5,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error },
  csrfToken,
});

/** Story 6.7a: "Enter your code"'s CSRF token and the code it accepts. */
export const MFA_TOTP_CSRF = 'fixture-csrf-mfa-totp';
export const MFA_CODE = '246802';

const mfaTotp = (error = null) => ({
  step: 'mfa_totp',
  stepVersion: 3,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error },
  csrfToken: MFA_TOTP_CSRF,
});

/** Story 6.7b: the MFA challenges' and "Choose another method"'s CSRF tokens. */
export const MFA_SECURITY_KEY_CSRF = 'fixture-csrf-mfa-security-key';
export const MFA_SECURITY_KEY_ONLY_CSRF = 'fixture-csrf-mfa-security-key-only';
export const MFA_PASSKEY_CSRF = 'fixture-csrf-mfa-passkey';
export const MFA_CHOICE_CSRF = 'fixture-csrf-mfa-choice';
export const MFA_TOTP_OTHER_CSRF = 'fixture-csrf-mfa-totp-other';

/** Story 6.8a: "Use a recovery code"'s CSRF token and the code it accepts. */
export const MFA_RECOVERY_CODE_CSRF = 'fixture-csrf-mfa-recovery-code';
export const MFA_RECOVERY_CODE = 'K7QM-2XRP';

/** Story 6.8b: Login's "Use a recovery code"'s CSRF token and the code it accepts. */
export const RECOVERY_LOGIN_CSRF = 'fixture-csrf-recovery-login';
export const RECOVERY_LOGIN_CODE = 'H3TW-9PLC';

const MFA_CSRFS = [MFA_SECURITY_KEY_CSRF, MFA_SECURITY_KEY_ONLY_CSRF, MFA_PASSKEY_CSRF, MFA_CHOICE_CSRF, MFA_TOTP_OTHER_CSRF, MFA_RECOVERY_CODE_CSRF];

/** Story 6.7b: the challenges the stubbed request options carry, and the credentials they list, as base64url. */
export const MFA_KEY_CHALLENGE = Buffer.alloc(32, 10).toString('base64url');
export const MFA_PASSKEY_CHALLENGE = Buffer.alloc(32, 11).toString('base64url');
export const MFA_KEY_CREDENTIAL_ID = Buffer.alloc(16, 12).toString('base64url');
export const MFA_PASSKEY_CREDENTIAL_ID = Buffer.alloc(16, 13).toString('base64url');

const mfaKeyOptions = {
  challenge: MFA_KEY_CHALLENGE,
  rpId: 'localhost',
  timeout: 300000,
  userVerification: 'discouraged',
  allowCredentials: [{ type: 'public-key', id: MFA_KEY_CREDENTIAL_ID, transports: ['usb'] }],
};

const mfaPasskeyOptions = {
  challenge: MFA_PASSKEY_CHALLENGE,
  rpId: 'localhost',
  timeout: 300000,
  userVerification: 'required',
  allowCredentials: [{ type: 'public-key', id: MFA_PASSKEY_CREDENTIAL_ID, transports: ['internal'] }],
};

const mfaTotpOther = (error = null) => ({ ...mfaTotp(error), data: { tenant: 'Northwind', error, otherMethods: true }, csrfToken: MFA_TOTP_OTHER_CSRF });

const mfaSecurityKey = (error = null, options = null, csrfToken = MFA_SECURITY_KEY_CSRF) => ({
  step: 'mfa_security_key',
  stepVersion: 3,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error, otherMethods: csrfToken !== MFA_SECURITY_KEY_ONLY_CSRF, options },
  csrfToken,
});

const mfaPasskey = (error = null, options = null) => ({
  step: 'mfa_passkey',
  stepVersion: 4,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error, otherMethods: true, options },
  csrfToken: MFA_PASSKEY_CSRF,
});

const mfaChoice = () => ({
  step: 'mfa_choice',
  stepVersion: 4,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', methods: ['passkey', 'security_key', 'totp', 'recovery_code', 'carrier_pigeon'] },
  csrfToken: MFA_CHOICE_CSRF,
});

const mfaRecoveryCode = (error = null) => ({
  step: 'mfa_recovery_code',
  stepVersion: 5,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error, otherMethods: true },
  csrfToken: MFA_RECOVERY_CODE_CSRF,
});

const recoveryLogin = (email = null, error = null, emailRecovery = false) => ({
  step: 'recovery_login',
  stepVersion: 2,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', email, error, emailRecovery },
  csrfToken: RECOVERY_LOGIN_CSRF,
});

/** Story 6.9b: the email recovery link pages' link-bound CSRF tokens, and the links each page is opened with in ?token=. */
export const EMAIL_RECOVERY_OFFER_CSRF = 'fixture-email-recovery-offer-csrf';
export const EMAIL_RECOVERY_CANCEL_CSRF = 'fixture-email-recovery-cancel-csrf';
export const EMAIL_RECOVERY_ENROL_CSRF = 'fixture-email-recovery-enrol-csrf';
export const EMAIL_RECOVERY_OFFER_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD';
export const EMAIL_RECOVERY_CANCEL_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE';
export const EMAIL_RECOVERY_ENROL_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF';
export const EMAIL_RECOVERY_LIMITED_LINK = 'ten_aaaaaaaaaaaaaaaaaaaaaaaaaa.GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG';

/** Story 6.9b: the challenge the enrol page's stubbed options carry, as base64url: 32 bytes. */
export const EMAIL_RECOVERY_CHALLENGE = Buffer.alloc(32, 14).toString('base64url');

const emailRecoveryPage = (step, csrfToken = null) => ({ step, stepVersion: 1, expiresInSeconds: null, data: { tenant: 'Northwind' }, csrfToken });

const emailRecoveryEnrol = (options = null) => ({
  step: 'email_recovery_enrol',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', options },
  csrfToken: EMAIL_RECOVERY_ENROL_CSRF,
});

/** Story 6.9b: every refusal on the email recovery routes: Link expired with no link kept. */
const emailRecoveryLinkExpired = {
  step: 'link_expired',
  stepVersion: 1,
  expiresInSeconds: null,
  data: { tenant: 'Northwind', token: null, purpose: 'verification' },
  csrfToken: null,
};

/** Story 6.8a: a typed code as the server normalizes it: upper case, hyphens and spaces gone. */
const normalizedRecoveryCode = (code) => (typeof code === 'string' ? code.replace(/[-\s]/g, '').toUpperCase() : '');

/** Story 6.7b: whether a posted credential is an assertion of `credentialId` for `challenge` at `origin`; a user handle may be absent. */
function assertedAtMfa(credential, origin, challenge, credentialId) {
  if (typeof credential !== 'object' || credential === null || credential.type !== 'public-key' || credential.rawId !== credentialId) return false;
  const response = credential.response;
  if (typeof response !== 'object' || response === null) return false;
  if (![response.authenticatorData, response.signature].every((value) => typeof value === 'string' && value !== '')) return false;
  try {
    const client = JSON.parse(Buffer.from(String(response.clientDataJSON), 'base64url').toString('utf8'));
    return client.type === 'webauthn.get' && client.challenge === challenge && client.origin === origin;
  } catch {
    return false;
  }
}

const passkeyRequired = (error = null, options = null) => passkey(error, options, PASSKEY_REQUIRED_CSRF, true);

/**
 * Story 6.6: "Use your security key"'s CSRF tokens: one whose registration is checked, one whose registration is always the
 * Tenant's duplicate, and one whose registration is always refused.
 */
export const SECURITY_KEY_CSRF = 'fixture-csrf-security-key';
export const SECURITY_KEY_REGISTERED_CSRF = 'fixture-csrf-security-key-registered';
export const SECURITY_KEY_REFUSE_CSRF = 'fixture-csrf-security-key-refuse';
const SECURITY_KEY_CSRFS = [SECURITY_KEY_CSRF, SECURITY_KEY_REGISTERED_CSRF, SECURITY_KEY_REFUSE_CSRF];

/** Story 6.6: the challenge a security key's stubbed options carry, as base64url: 32 bytes. */
export const SECURITY_KEY_CHALLENGE = Buffer.alloc(32, 8).toString('base64url');

/** Story 6.6: a security key's creation options, as Host.Hosted's options request answers. */
const securityKeyOptions = {
  ...passkeyOptions,
  challenge: SECURITY_KEY_CHALLENGE,
  authenticatorSelection: { residentKey: 'discouraged', userVerification: 'discouraged', authenticatorAttachment: 'cross-platform' },
};

const enrolmentSecurityKey = (error = null, options = null, csrfToken = SECURITY_KEY_CSRF) => ({
  step: 'enrolment_security_key',
  stepVersion: 5,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error, options },
  csrfToken,
});

/** Story 6.1: whether a posted credential is a creation for the stubbed challenge at `origin`; from Story 6.6, for `challenge`. */
function createdHere(credential, origin, challenge = PASSKEY_CHALLENGE) {
  if (typeof credential !== 'object' || credential === null || credential.type !== 'public-key') return false;
  const response = credential.response;
  if (typeof response !== 'object' || response === null || typeof response.attestationObject !== 'string' || response.attestationObject === '') return false;
  try {
    const client = JSON.parse(Buffer.from(String(response.clientDataJSON), 'base64url').toString('utf8'));
    return client.type === 'webauthn.create' && client.challenge === challenge && client.origin === origin;
  } catch {
    return false;
  }
}

/** Story 6.3: the CSRF token of Login whose Passkey sign-in is always refused. */
export const LOGIN_PASSKEY_REFUSE_CSRF = 'fixture-csrf-login-passkey-refuse';

/** Story 6.3: the challenge the stubbed sign-in options carry, as base64url: 32 bytes. */
export const PASSKEY_SIGNIN_CHALLENGE = Buffer.alloc(32, 9).toString('base64url');

/** Story 6.3: the request options Host.Hosted's sign-in options request answers with, for an RP the browser accepts here. */
const passkeySignInOptions = {
  challenge: PASSKEY_SIGNIN_CHALLENGE,
  rpId: 'localhost',
  timeout: 300000,
  userVerification: 'required',
  allowCredentials: [],
};

/** Story 6.3: whether a posted credential is an assertion for the stubbed sign-in challenge at `origin`. */
function assertedHere(credential, origin) {
  if (typeof credential !== 'object' || credential === null || credential.type !== 'public-key') return false;
  const response = credential.response;
  if (typeof response !== 'object' || response === null) return false;
  if (![response.authenticatorData, response.signature, response.userHandle].every((value) => typeof value === 'string' && value !== '')) return false;
  try {
    const client = JSON.parse(Buffer.from(String(response.clientDataJSON), 'base64url').toString('utf8'));
    return client.type === 'webauthn.get' && client.challenge === PASSKEY_SIGNIN_CHALLENGE && client.origin === origin;
  } catch {
    return false;
  }
}

/** Story 6.2: "Save your recovery codes"' CSRF token, and those of the steps whose reveal fails or answers a malformed set. */
export const RECOVERY_CSRF = 'fixture-csrf-recovery-codes';
export const RECOVERY_FAIL_CSRF = 'fixture-csrf-recovery-codes-fail';
export const RECOVERY_MALFORMED_CSRF = 'fixture-csrf-recovery-codes-malformed';

/** Story 6.2: the codes the stubbed reveal answers with, in order. */
export const RECOVERY_CODES = Object.freeze([
  '0A1B-2C3D',
  '4E5F-6G7H',
  '8J9K-MNPQ',
  'RSTV-WXYZ',
  'Z9Y8-X7W6',
  'V5T4-S3R2',
  'Q1P0-NMKJ',
  'HGFE-DCBA',
]);

const recoveryCodes = (error = null, csrfToken = RECOVERY_CSRF) => ({
  step: 'recovery_codes',
  stepVersion: 6,
  expiresInSeconds: LIFE,
  data: { tenant: 'Northwind', error },
  csrfToken,
});

/** Story 5.4: Blocked account, with no transaction step and no CSRF token. */
const blocked = { step: 'blocked', stepVersion: 1, expiresInSeconds: null, data: { tenant: 'Northwind' }, csrfToken: null };

/** Each fixture's data block text, before escaping; null leaves the block out. */
const fixtures = {
  login: JSON.stringify(login()),
  login_kept: JSON.stringify(login('kept@example.com')),
  login_signup: JSON.stringify(login(null, null, LIFE, true)),
  login_passkey_refusing: JSON.stringify(login(null, null, LIFE, false, LOGIN_PASSKEY_REFUSE_CSRF)),
  signup: JSON.stringify(signup('new.user@example.com')),
  signup_excellent: JSON.stringify(signup('new.user@example.com', 'excellent')),
  signup_terms: JSON.stringify(signup('terms@example.com', 'good', null, [], TERMS_URL)),
  signup_terms_late: JSON.stringify(signup('terms@example.com')),
  signup_terms_hostile: JSON.stringify(signup('terms@example.com', 'good', null, [], 'javascript:alert(1)')),
  verify_email: JSON.stringify(verifyEmail()),
  password: JSON.stringify(password()),
  password_long: JSON.stringify(password(LONG_EMAIL)),
  email_verified_app: JSON.stringify(emailVerified('/login/?fixture=generic_error')),
  email_verified_close: JSON.stringify(emailVerified(null)),
  link_expired: JSON.stringify({
    step: 'link_expired',
    stepVersion: 1,
    expiresInSeconds: null,
    data: { tenant: 'Northwind', token: LINK },
    csrfToken: LINK_CSRF,
  }),
  link_sent: JSON.stringify(linkSent),
  forgot_password: JSON.stringify(forgotPassword()),
  reset_link_sent: JSON.stringify(resetLinkSent),
  reset_password: JSON.stringify(resetPassword()),
  reset_link_expired: JSON.stringify(resetLinkExpired),
  password_changed_login: JSON.stringify(passwordChanged('login')),
  password_changed_close: JSON.stringify(passwordChanged('close')),
  set_password: JSON.stringify(setPassword()),
  setup_link_expired: JSON.stringify(setupLinkExpired),
  blocked: JSON.stringify(blocked),
  passkey: JSON.stringify(passkey()),
  passkey_refusing: JSON.stringify(passkey(null, null, PASSKEY_REFUSE_CSRF)),
  recovery_codes: JSON.stringify(recoveryCodes()),
  enrolment_code: JSON.stringify(enrolmentCode()),
  enrolment_choice: JSON.stringify(enrolmentChoice()),
  passkey_required: JSON.stringify(passkeyRequired()),
  enrolment_totp: JSON.stringify(enrolmentTotp()),
  enrolment_totp_reveal_failing: JSON.stringify(enrolmentTotp(null, ENROLMENT_TOTP_FAIL_CSRF)),
  enrolment_totp_reveal_malformed: JSON.stringify(enrolmentTotp(null, ENROLMENT_TOTP_MALFORMED_CSRF)),
  enrolment_security_key: JSON.stringify(enrolmentSecurityKey()),
  mfa_totp: JSON.stringify(mfaTotp()),
  mfa_totp_other: JSON.stringify(mfaTotpOther()),
  mfa_security_key: JSON.stringify(mfaSecurityKey()),
  mfa_security_key_only: JSON.stringify(mfaSecurityKey(null, null, MFA_SECURITY_KEY_ONLY_CSRF)),
  mfa_security_key_exhausted: JSON.stringify(mfaSecurityKey('code_attempts_exhausted')),
  mfa_passkey: JSON.stringify(mfaPasskey()),
  mfa_choice: JSON.stringify(mfaChoice()),
  mfa_recovery_code: JSON.stringify(mfaRecoveryCode()),
  mfa_recovery_code_exhausted: JSON.stringify(mfaRecoveryCode('code_attempts_exhausted')),
  recovery_login: JSON.stringify(recoveryLogin()),
  recovery_login_invalid: JSON.stringify(recoveryLogin('passkey.only@example.com', 'recovery_code_invalid')),
  recovery_login_email: JSON.stringify(recoveryLogin(null, null, true)),
  email_recovery_offer: JSON.stringify(emailRecoveryPage('email_recovery_offer', EMAIL_RECOVERY_OFFER_CSRF)),
  email_recovery_cancel: JSON.stringify(emailRecoveryPage('email_recovery_cancel', EMAIL_RECOVERY_CANCEL_CSRF)),
  email_recovery_enrol: JSON.stringify(emailRecoveryEnrol()),
  email_recovery_link_expired: JSON.stringify(emailRecoveryLinkExpired),
  enrolment_security_key_registered: JSON.stringify(enrolmentSecurityKey(null, null, SECURITY_KEY_REGISTERED_CSRF)),
  enrolment_security_key_refusing: JSON.stringify(enrolmentSecurityKey(null, null, SECURITY_KEY_REFUSE_CSRF)),
  recovery_codes_reveal_failing: JSON.stringify(recoveryCodes(null, RECOVERY_FAIL_CSRF)),
  recovery_codes_reveal_malformed: JSON.stringify(recoveryCodes(null, RECOVERY_MALFORMED_CSRF)),
  logout: JSON.stringify(logout()),
  logout_redirect: JSON.stringify(logout(ID_TOKEN_HINT, APP_LOGOUT_URL, LOGOUT_STATE)),
  logged_out: JSON.stringify(loggedOut()),
  logged_out_redirect: JSON.stringify(loggedOut(`${APP_LOGOUT_URL}?state=${LOGOUT_STATE}`)),
  ...Object.fromEntries(Object.entries(HOSTILE_LOGOUT_TARGETS).map(([name, target]) => [name, JSON.stringify(loggedOut(target))])),
  ...Object.fromEntries(
    Object.entries({
      redirect_protocol_relative: '//evil.example/x',
      redirect_absolute: 'https://evil.example',
      redirect_backslash: '/\\evil.example',
      redirect_tab: '/\t/evil.example',
    }).map(([name, location]) => [
      name,
      JSON.stringify({ step: 'redirect', stepVersion: 2, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location }, csrfToken: null }),
    ]),
  ),
  generic_error: JSON.stringify(genericError('Northwind')),
  hostile: JSON.stringify(genericError('</script><b>x')),
  unknown: JSON.stringify({ ...genericError('Northwind'), step: 'nope' }),
  broken: '{"step": "generic_error", ',
  missing: null,
};

/** JSON safe inside a script element, as StepPageTemplate.EscapeForScript makes it. */
const escapeForScript = (json) =>
  json.replace(/[<>&\u2028\u2029]/g, (character) => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);

const index = readFileSync(path.join(dist, 'index.html'), 'utf8');
for (const marker of [HEAD_MARKER, STEP_MARKER]) {
  if (index.split(marker).length !== 2) {
    console.error(`apps/hosted-login/dist/index.html must hold ${marker} once.`);
    process.exit(1);
  }
}

function stepPage(fixture) {
  const json = fixtures[fixture];
  const block = json === null ? '' : `<script type="application/json" id="gk-step">${escapeForScript(json)}</script>`;
  return index
    .replace(/<html(?:\s[^>]*)?>/i, HTML_TAG)
    .replace(HEAD_MARKER, `<link rel="stylesheet" href="${themeHref}">`)
    .replace(STEP_MARKER, block);
}

/** The stubbed API's answer to one request, as Host.Hosted's /login/api endpoints answer. */
function answer(pathname, body, csrf, origin) {
  if (pathname === '/login/api/transaction/extend') {
    if (csrf === PASSKEY_CSRF || csrf === PASSKEY_REFUSE_CSRF) return passkey(null, null, csrf);
    if (csrf === ENROLMENT_CODE_CSRF) return enrolmentCode();
    if (csrf === ENROLMENT_CHOICE_CSRF) return enrolmentChoice();
    if (csrf === PASSKEY_REQUIRED_CSRF) return passkeyRequired();
    if (csrf === ENROLMENT_TOTP_CSRF || csrf === ENROLMENT_TOTP_FAIL_CSRF || csrf === ENROLMENT_TOTP_MALFORMED_CSRF) return enrolmentTotp(null, csrf);
    if (SECURITY_KEY_CSRFS.includes(csrf)) return enrolmentSecurityKey(null, null, csrf);
    if (csrf === MFA_TOTP_CSRF) return mfaTotp();
    if (csrf === MFA_TOTP_OTHER_CSRF) return mfaTotpOther();
    if (csrf === MFA_SECURITY_KEY_CSRF || csrf === MFA_SECURITY_KEY_ONLY_CSRF) return mfaSecurityKey(null, null, csrf);
    if (csrf === MFA_PASSKEY_CSRF) return mfaPasskey();
    if (csrf === MFA_CHOICE_CSRF) return mfaChoice();
    if (csrf === MFA_RECOVERY_CODE_CSRF) return mfaRecoveryCode();
    if (csrf === RECOVERY_LOGIN_CSRF) return recoveryLogin();
    if (csrf === RECOVERY_CSRF || csrf === RECOVERY_FAIL_CSRF || csrf === RECOVERY_MALFORMED_CSRF) return recoveryCodes(null, csrf);
    if (csrf === SIGNUP_CSRF) return signup('new.user@example.com');
    if (csrf === VERIFY_CSRF) return verifyEmail();
    if (csrf === PASSWORD_CSRF) return password();
    if (csrf === FORGOT_CSRF) return forgotPassword();
    if (csrf === RESET_SENT_CSRF) return resetLinkSent;
    if (csrf === LOGIN_PASSKEY_REFUSE_CSRF) return login(null, null, LIFE, false, csrf);
    return login();
  }
  const email = typeof body.email === 'string' ? body.email.trim() : '';
  switch (pathname) {
    case '/login/api/signup/open':
      return signup(email === '' ? null : email);
    case '/login/api/signup/back':
      return login('new.user@example.com', null, LIFE, true);
    case '/login/api/signup':
      if (email === 'terms@example.com' && body.acceptTerms !== true) return signup(email, 'good', 'terms_required', [], TERMS_URL);
      return body.password === 'aaaaaaaaaaaa' ? signup(email, 'good', 'password_rule', ['classes']) : verifyEmail(email);
    case '/login/api/verification/resend':
      return verifyEmail('new.user@example.com', true);
    case '/login/api/verification/continue':
      return verifyEmail('new.user@example.com', false, 'not_verified_yet');
    case '/login/api/verification/new-link':
      return linkSent;
    case '/login/api/password':
      if (body.password === BLOCKED_PASSWORD) return blocked;
      return body.password === CORRECT_PASSWORD
        ? { step: 'redirect', stepVersion: 3, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null }
        : password('known@example.com', 'incorrect');
    case '/login/api/password/back':
      return login('known@example.com');
    case '/login/api/reset/open':
      return forgotPassword();
    case '/login/api/reset':
      return email === 'nope' ? forgotPassword(email, 'email_invalid') : resetLinkSent;
    case '/login/api/reset/back':
      return login('known@example.com');
    case '/login/api/reset/complete':
      if (body.token !== RESET_LINK) return resetLinkExpired;
      if (body.password !== body.confirm) return resetPassword('password_mismatch');
      return body.password === 'aaaaaaaaaaaa' ? resetPassword('password_rule', ['classes']) : passwordChanged('close');
    case '/login/api/reset/new-link':
      return linkSent;
    case '/login/api/setup/complete':
      if (body.token !== SETUP_LINK) return setupLinkExpired;
      if (body.password !== body.confirm) return setPassword('password_mismatch');
      return body.password === 'aaaaaaaaaaaa' ? setPassword('password_rule', ['classes']) : passwordChanged('close', true);
    case '/login/api/passkey/options':
      return csrf === PASSKEY_REQUIRED_CSRF ? passkeyRequired(null, passkeyOptions) : passkey(null, passkeyOptions, csrf);
    case '/login/api/passkey':
      // Story 6.5a: a required Passkey created ends the enrolment, and its first enrolment shows the Recovery Codes.
      if (csrf === PASSKEY_REQUIRED_CSRF) return createdHere(body.credential, origin) ? recoveryCodes() : passkeyRequired('passkey_failed');
      return csrf !== PASSKEY_REFUSE_CSRF && createdHere(body.credential, origin)
        ? { step: 'redirect', stepVersion: 5, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null }
        : passkey('passkey_failed', null, csrf);
    case '/login/api/passkey/skip':
      // Story 6.5a: a required Passkey can't be skipped: the same offer again.
      if (csrf === PASSKEY_REQUIRED_CSRF) return passkeyRequired();
      return { step: 'redirect', stepVersion: 5, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null };
    case '/login/api/passkey-signin/options':
      return login(null, null, LIFE, false, csrf, passkeySignInOptions);
    case '/login/api/passkey-signin':
      return csrf !== LOGIN_PASSKEY_REFUSE_CSRF && assertedHere(body.credential, origin)
        ? { step: 'redirect', stepVersion: 2, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null }
        : login(null, 'passkey_failed', LIFE, false, csrf);
    case '/login/api/recovery-codes':
      return csrf === RECOVERY_MALFORMED_CSRF ? { codes: ['0A1B-2C3D', 'not a code'] } : { codes: [...RECOVERY_CODES] };
    case '/login/api/recovery-codes/confirm':
      return body.saved === true
        ? { step: 'redirect', stepVersion: 7, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null }
        : recoveryCodes('recovery_codes_unsaved', csrf);
    case '/login/api/enrolment/email-code':
      if (body.code === ENROLMENT_CODE) return enrolmentChoice();
      if (body.code === EXPIRED_CODE) return enrolmentCode('code_expired');
      if (body.code === EXHAUSTED_CODE) return enrolmentCode('code_attempts_exhausted');
      return enrolmentCode('code_incorrect', body.code === LAST_ATTEMPT_CODE ? 1 : 4);
    case '/login/api/enrolment/email-code/resend':
      return enrolmentCode(null, null, true);
    case '/login/api/enrolment/choose':
      if (body.method === 'totp') return enrolmentTotp();
      if (body.method === 'security_key') return enrolmentSecurityKey();
      return body.method === 'passkey' ? passkeyRequired() : enrolmentChoice();
    case '/login/api/enrolment/totp':
      if (csrf === ENROLMENT_TOTP_MALFORMED_CSRF) return { setupKey: 'not a key', otpauthUri: TOTP_SETUP.otpauthUri, qr: { size: 29, path: '<script>' } };
      return csrf === ENROLMENT_TOTP_CSRF ? { ...TOTP_SETUP, qr: { ...TOTP_SETUP.qr } } : login();
    case '/login/api/enrolment/totp/confirm':
      return body.code === TOTP_CODE ? recoveryCodes() : enrolmentTotp('code_incorrect');
    case '/login/api/enrolment/security-key/options':
      return SECURITY_KEY_CSRFS.includes(csrf) ? enrolmentSecurityKey(null, securityKeyOptions, csrf) : login();
    case '/login/api/enrolment/security-key':
      if (!SECURITY_KEY_CSRFS.includes(csrf)) return login();
      if (csrf === SECURITY_KEY_REGISTERED_CSRF) return enrolmentSecurityKey('security_key_registered', null, csrf);
      return csrf === SECURITY_KEY_CSRF && createdHere(body.credential, origin, SECURITY_KEY_CHALLENGE)
        ? recoveryCodes()
        : enrolmentSecurityKey('security_key_failed', null, csrf);
    case '/login/api/mfa/totp':
      if (csrf !== MFA_TOTP_CSRF && csrf !== MFA_TOTP_OTHER_CSRF) return login();
      if (body.code === MFA_CODE) {
        return { step: 'redirect', stepVersion: 4, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null };
      }
      return csrf === MFA_TOTP_OTHER_CSRF ? mfaTotpOther('code_incorrect') : mfaTotp('code_incorrect');
    case '/login/api/mfa/security-key/options':
      return csrf === MFA_SECURITY_KEY_CSRF || csrf === MFA_SECURITY_KEY_ONLY_CSRF ? mfaSecurityKey(null, mfaKeyOptions, csrf) : login();
    case '/login/api/mfa/security-key':
      if (csrf !== MFA_SECURITY_KEY_CSRF && csrf !== MFA_SECURITY_KEY_ONLY_CSRF) return login();
      return assertedAtMfa(body.credential, origin, MFA_KEY_CHALLENGE, MFA_KEY_CREDENTIAL_ID)
        ? { step: 'redirect', stepVersion: 4, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null }
        : mfaSecurityKey('security_key_failed', null, csrf);
    case '/login/api/mfa/passkey/options':
      return csrf === MFA_PASSKEY_CSRF ? mfaPasskey(null, mfaPasskeyOptions) : login();
    case '/login/api/mfa/passkey':
      if (csrf !== MFA_PASSKEY_CSRF) return login();
      return assertedAtMfa(body.credential, origin, MFA_PASSKEY_CHALLENGE, MFA_PASSKEY_CREDENTIAL_ID)
        ? { step: 'redirect', stepVersion: 5, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null }
        : mfaPasskey('passkey_failed');
    case '/login/api/mfa/recovery-code':
      if (csrf !== MFA_RECOVERY_CODE_CSRF) return login();
      return normalizedRecoveryCode(body.code) === normalizedRecoveryCode(MFA_RECOVERY_CODE)
        ? { step: 'redirect', stepVersion: 6, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null }
        : mfaRecoveryCode('recovery_code_invalid');
    case '/login/api/recovery-login/start':
      return recoveryLogin();
    case '/login/api/recovery-login':
      if (csrf !== RECOVERY_LOGIN_CSRF) return login();
      return normalizedRecoveryCode(body.code) === normalizedRecoveryCode(RECOVERY_LOGIN_CODE) ? passkeyRequired() : recoveryLogin(null, 'recovery_code_invalid');
    case '/login/api/recovery-login/back':
      return login();
    case '/login/api/recovery-login/reset':
      if (csrf !== RECOVERY_LOGIN_CSRF) return login();
      return forgotPassword(email === '' ? null : email);
    case '/login/api/email-recovery/start':
      return body.token === EMAIL_RECOVERY_OFFER_LINK ? emailRecoveryPage('email_recovery_waiting') : emailRecoveryLinkExpired;
    case '/login/api/email-recovery/cancel':
      return body.token === EMAIL_RECOVERY_CANCEL_LINK ? emailRecoveryPage('email_recovery_cancelled') : emailRecoveryLinkExpired;
    case '/login/api/email-recovery/passkey/options':
      return body.token === EMAIL_RECOVERY_ENROL_LINK ? emailRecoveryEnrol({ ...passkeyOptions, challenge: EMAIL_RECOVERY_CHALLENGE }) : emailRecoveryLinkExpired;
    case '/login/api/email-recovery/passkey':
      return body.token === EMAIL_RECOVERY_ENROL_LINK && createdHere(body.credential, origin, EMAIL_RECOVERY_CHALLENGE)
        ? { codes: [...RECOVERY_CODES] }
        : emailRecoveryLinkExpired;
    case '/login/api/logout':
      return loggedOut(
        body.idTokenHint === ID_TOKEN_HINT && body.postLogoutRedirectUri === APP_LOGOUT_URL
          ? `${APP_LOGOUT_URL}${typeof body.state === 'string' ? `?state=${encodeURIComponent(body.state)}` : ''}`
          : null,
      );
    default:
      break;
  }
  if (email === 'nope') return login(email, 'email_invalid');
  if (email === 'redirect@example.com') {
    return { step: 'redirect', stepVersion: 3, expiresInSeconds: LIFE, data: { tenant: 'Northwind', location: '/login/?fixture=generic_error' }, csrfToken: null };
  }
  if (email === 'unavailable@example.com') {
    return { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'temporarily_unavailable' } };
  }
  // Story 4.9: every other address gets the same Password step, as Host.Hosted answers with the database Connection on.
  return password(email);
}

/** The stubbed API's paths: Story 4.2's two, Story 4.7's sign-up and verification requests, Story 4.9's two, Story 4.11's five, Story 4.13's one, Story 5.3's one, Story 6.1's three, Story 6.2's two, Story 6.3's two, Story 6.5a's three, Story 6.5b's two, Story 6.6's two, Story 6.7a's one, Story 6.7b's five, Story 6.8a's one, Story 6.8b's three and Story 6.9b's five. */
const API_PATHS = new Set([
  '/login/api/identifier',
  '/login/api/transaction/extend',
  '/login/api/signup/open',
  '/login/api/signup/back',
  '/login/api/signup',
  '/login/api/verification/resend',
  '/login/api/verification/continue',
  '/login/api/verification/new-link',
  '/login/api/password',
  '/login/api/password/back',
  '/login/api/reset/open',
  '/login/api/reset',
  '/login/api/reset/back',
  '/login/api/reset/complete',
  '/login/api/reset/new-link',
  '/login/api/logout',
  '/login/api/setup/complete',
  '/login/api/passkey/options',
  '/login/api/passkey',
  '/login/api/passkey/skip',
  '/login/api/recovery-codes',
  '/login/api/recovery-codes/confirm',
  '/login/api/passkey-signin/options',
  '/login/api/passkey-signin',
  '/login/api/enrolment/email-code',
  '/login/api/enrolment/email-code/resend',
  '/login/api/enrolment/choose',
  '/login/api/enrolment/totp',
  '/login/api/enrolment/totp/confirm',
  '/login/api/enrolment/security-key/options',
  '/login/api/enrolment/security-key',
  '/login/api/mfa/totp',
  '/login/api/mfa/choose',
  '/login/api/mfa/security-key/options',
  '/login/api/mfa/security-key',
  '/login/api/mfa/passkey/options',
  '/login/api/mfa/passkey',
  '/login/api/mfa/recovery-code',
  '/login/api/recovery-login/start',
  '/login/api/recovery-login',
  '/login/api/recovery-login/back',
  '/login/api/recovery-login/reset',
  '/login/api/email-recovery/start',
  '/login/api/email-recovery/cancel',
  '/login/api/email-recovery/passkey/options',
  '/login/api/email-recovery/passkey',
]);

/** Story 6.9b: each email recovery request's link-bound CSRF token. */
const EMAIL_RECOVERY_CSRF_BY_PATH = {
  '/login/api/email-recovery/start': EMAIL_RECOVERY_OFFER_CSRF,
  '/login/api/email-recovery/cancel': EMAIL_RECOVERY_CANCEL_CSRF,
  '/login/api/email-recovery/passkey/options': EMAIL_RECOVERY_ENROL_CSRF,
  '/login/api/email-recovery/passkey': EMAIL_RECOVERY_ENROL_CSRF,
};

/** The fixtures a real step page answers 200 for: every step but Generic error and the unreadable ones. */
const OK_FIXTURES = new Set([
  'login', 'login_kept', 'login_signup', 'signup', 'signup_excellent', 'signup_terms', 'signup_terms_late', 'verify_email',
  'email_verified_app', 'email_verified_close', 'link_expired', 'link_sent', 'password', 'password_long',
  'forgot_password', 'reset_link_sent', 'reset_password', 'reset_link_expired', 'password_changed_login', 'password_changed_close',
  'logout', 'logout_redirect', 'logged_out', 'logged_out_redirect', 'set_password', 'setup_link_expired', 'blocked', 'passkey',
  'passkey_refusing', 'recovery_codes', 'recovery_codes_reveal_failing', 'recovery_codes_reveal_malformed', 'login_passkey_refusing',
  'enrolment_code', 'enrolment_choice', 'passkey_required', 'enrolment_totp', 'enrolment_totp_reveal_failing',
  'enrolment_totp_reveal_malformed', 'enrolment_security_key', 'enrolment_security_key_registered', 'enrolment_security_key_refusing',
  'mfa_totp', 'mfa_totp_other', 'mfa_security_key', 'mfa_security_key_only', 'mfa_security_key_exhausted', 'mfa_passkey', 'mfa_choice',
  'mfa_recovery_code', 'mfa_recovery_code_exhausted', 'recovery_login', 'recovery_login_invalid', 'recovery_login_email',
  'email_recovery_offer', 'email_recovery_cancel', 'email_recovery_enrol', 'email_recovery_link_expired',
]);

const types = { '.js': 'text/javascript', '.css': 'text/css', '.woff2': 'font/woff2', '.svg': 'image/svg+xml' };

const server = createServer((request, response) => {
  for (const [name, value] of Object.entries(securityHeaders)) response.setHeader(name, value);
  const url = new URL(request.url ?? '/', 'http://localhost');
  const send = (status, type, body, headers = {}) => {
    response.writeHead(status, { ...(type ? { 'Content-Type': type } : {}), ...headers });
    response.end(request.method === 'HEAD' ? undefined : body);
  };

  if (request.method === 'POST' && API_PATHS.has(url.pathname)) {
    let raw = '';
    request.setEncoding('utf8');
    request.on('data', (chunk) => (raw += chunk));
    request.on('end', () => {
      const json = (status, value) => send(status, 'application/json; charset=utf-8', JSON.stringify(value), { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
      const origin = `http://${request.headers.host}`;
      if (request.headers.origin !== origin) return json(403, { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'origin_mismatch' } });
      const presented = request.headers['x-gatekeep-csrf'];
      const allowed =
        url.pathname === '/login/api/verification/new-link'
          ? [LINK_CSRF]
          : url.pathname === '/login/api/reset/complete' || url.pathname === '/login/api/reset/new-link'
            ? [RESET_CSRF]
            : url.pathname === '/login/api/logout'
              ? [LOGOUT_CSRF]
              : url.pathname === '/login/api/setup/complete'
                ? [SETUP_CSRF]
                : Object.hasOwn(EMAIL_RECOVERY_CSRF_BY_PATH, url.pathname)
                  ? [EMAIL_RECOVERY_CSRF_BY_PATH[url.pathname]]
                  : [CSRF, SIGNUP_CSRF, VERIFY_CSRF, PASSWORD_CSRF, FORGOT_CSRF, RESET_SENT_CSRF, PASSKEY_CSRF, PASSKEY_REFUSE_CSRF, RECOVERY_CSRF, RECOVERY_FAIL_CSRF, RECOVERY_MALFORMED_CSRF, LOGIN_PASSKEY_REFUSE_CSRF, ENROLMENT_CODE_CSRF, ENROLMENT_CHOICE_CSRF, PASSKEY_REQUIRED_CSRF, ENROLMENT_TOTP_CSRF, ENROLMENT_TOTP_FAIL_CSRF, ENROLMENT_TOTP_MALFORMED_CSRF, ...SECURITY_KEY_CSRFS, MFA_TOTP_CSRF, ...MFA_CSRFS, RECOVERY_LOGIN_CSRF];
      if (!allowed.includes(presented)) return json(403, { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'csrf_mismatch' } });
      let body;
      try {
        body = JSON.parse(raw);
      } catch {
        body = {};
      }
      if ((url.pathname === '/login/api/signup' || url.pathname === '/login/api/password') && body?.password === 'rate-limited') {
        const limited = { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'temporarily_unavailable' } };
        return send(429, 'application/json; charset=utf-8', JSON.stringify(limited), { 'Cache-Control': 'no-store', Pragma: 'no-cache', 'Retry-After': '900' });
      }
      // Story 6.5a: a wrong code over the source's limit gets the existing limited answer, as Host.Hosted answers it.
      // Story 6.7a: and the authenticator app challenge's.
      if ((url.pathname === '/login/api/enrolment/email-code' || url.pathname === '/login/api/mfa/totp') && body?.code === LIMITED_CODE) {
        const limited = { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'temporarily_unavailable' } };
        return send(429, 'application/json; charset=utf-8', JSON.stringify(limited), { 'Cache-Control': 'no-store', Pragma: 'no-cache', 'Retry-After': '900' });
      }
      // Story 6.9b: "Start recovery" over the source's limit gets the limited answer, as Host.Hosted answers it.
      if (url.pathname === '/login/api/email-recovery/start' && body?.token === EMAIL_RECOVERY_LIMITED_LINK) {
        const limited = { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'temporarily_unavailable' } };
        return send(429, 'application/json; charset=utf-8', JSON.stringify(limited), { 'Cache-Control': 'no-store', Pragma: 'no-cache', 'Retry-After': '900' });
      }
      // Story 6.7b: a method the User doesn't hold, or the Tenant disallows, gets 400 method_unavailable, writing nothing.
      if (url.pathname === '/login/api/mfa/choose') {
        if (!MFA_CSRFS.includes(presented)) return json(200, login());
        if (body?.method === null || body?.method === undefined) return json(200, mfaChoice());
        if (body.method === 'passkey') return json(200, mfaPasskey());
        if (body.method === 'security_key') return json(200, mfaSecurityKey());
        if (body.method === 'totp') return json(200, mfaTotpOther());
        if (body.method === 'recovery_code') return json(200, mfaRecoveryCode());
        return json(400, { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'method_unavailable' } });
      }
      // Story 6.2: a key custody failure at the reveal, as Host.Hosted answers it.
      // Story 6.5b: and at the authenticator app's setup.
      if (url.pathname === '/login/api/enrolment/totp' && presented === ENROLMENT_TOTP_FAIL_CSRF) {
        return json(503, { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'temporarily_unavailable' } });
      }
      if (url.pathname === '/login/api/recovery-codes' && presented === RECOVERY_FAIL_CSRF) {
        return json(503, { ...genericError('Northwind'), data: { ...genericError('Northwind').data, code: 'temporarily_unavailable' } });
      }
      return json(200, answer(url.pathname, body ?? {}, presented, origin));
    });
    return;
  }
  if (request.method !== 'GET' && request.method !== 'HEAD') return send(404);
  if (url.pathname.startsWith('/login/assets/')) {
    // Only a file directly in dist/assets: no directory, nothing outside it.
    const assets = path.join(dist, 'assets');
    const name = url.pathname.slice('/login/assets/'.length);
    const file = path.resolve(assets, name);
    const isFile = path.dirname(file) === assets && statSync(file, { throwIfNoEntry: false })?.isFile() === true;
    if (!isFile) return send(404);
    return send(200, types[path.extname(name)] ?? 'application/octet-stream', readFileSync(file));
  }
  if (url.pathname.startsWith('/login/theme/')) {
    return url.pathname === themeHref ? send(200, 'text/css; charset=utf-8', theme) : send(404);
  }
  if (url.pathname === '/favicon.ico') return send(404);

  const fixture = url.searchParams.get('fixture') ?? 'generic_error';
  if (!Object.hasOwn(fixtures, fixture)) return send(404);
  const status = OK_FIXTURES.has(fixture) ? 200 : 400;
  return send(status, 'text/html; charset=utf-8', stepPage(fixture), { 'Cache-Control': 'no-store', Pragma: 'no-cache' });
});

server.listen(Number(port), '127.0.0.1', () => console.log(`Hosted Login step pages on http://127.0.0.1:${port}/login/`));
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => server.close(() => process.exit(0)));
