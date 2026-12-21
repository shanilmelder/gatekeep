// Hosted Login's only network requests (Stories 4.2, 4.7, 4.9, 4.11, 4.13 and 5.3): Continue, Keep going, sign-up's, the Password step's, reset's,
// Log out and Set password, from Story 6.1 the Passkey offer's, from Story 6.2 the Recovery Codes' reveal and Continue, and
// from Story 6.3 Passkey sign-in's options and assertion at Login, and from Story 6.5a the enrolment email check's code and
// "Send a new code" and the Factor choice, and from Story 6.5b an authenticator app's setup and its confirming code, and from
// Story 6.6 a security key's options and its registered credential, and from Story 6.9b email recovery's "Start recovery",
// "Cancel recovery" and its new Passkey's options and credential. Each is a
// same-origin POST with the step's CSRF token in X-Gatekeep-CSRF, and each answers with a step, which the client renders as it
// renders the page's own; only the Recovery Codes' reveal and (Story 6.5b) the authenticator app's setup may answer with a secret
// instead, which the client keeps in memory only (and, from Story 6.9b, the new Passkey's credential through an email recovery,
// answered with the fresh Recovery Codes). The browser sends the Origin and the HttpOnly
// transaction cookie; the client never reads either. The password goes only in Create account's, Log in's, Reset
// password's and Set password's bodies, and a link only in Send a new link's, Reset password's and Set password's, and (Story
// 6.9b) email recovery's.

import { invalidStep, parseStep, type MfaMethod, type Step } from './step';
import type { PasskeyAssertion, PasskeyCredential } from './webauthn';

/** Login's identifier step. */
export const IDENTIFIER_PATH = '/login/api/identifier';

/** "Keep going": slides the sign-in transaction's life. */
export const EXTEND_PATH = '/login/api/transaction/extend';

/** Story 4.7: "Sign up" at Login. */
export const SIGNUP_OPEN_PATH = '/login/api/signup/open';

/** "Already have an account? Log in" at Signup. */
export const SIGNUP_BACK_PATH = '/login/api/signup/back';

/** "Create account". */
export const SIGNUP_PATH = '/login/api/signup';

/** "Resend email". */
export const RESEND_PATH = '/login/api/verification/resend';

/** "I've verified, continue". */
export const VERIFIED_CONTINUE_PATH = '/login/api/verification/continue';

/** Story 4.9: "Log in" at the Password step. */
export const PASSWORD_PATH = '/login/api/password';

/** The identifier chip's "Edit", back to Login. */
export const PASSWORD_BACK_PATH = '/login/api/password/back';

/** "Send a new link", from an expired link's page, with the link-bound CSRF token. */
export const NEW_LINK_PATH = '/login/api/verification/new-link';

/** Story 4.11: the Password step's "Forgot password?". */
export const RESET_OPEN_PATH = '/login/api/reset/open';

/** "Send reset link" at Forgot password. */
export const RESET_PATH = '/login/api/reset';

/** "Back to login" at Forgot password or its confirmation. */
export const RESET_BACK_PATH = '/login/api/reset/back';

/** "Reset password" on a reset link's page, with the reset-link-bound CSRF token. */
export const RESET_COMPLETE_PATH = '/login/api/reset/complete';

/** "Send a new link" from an expired reset link's page, with the reset-link-bound CSRF token. */
export const RESET_NEW_LINK_PATH = '/login/api/reset/new-link';

/** Story 4.13: "Log out" at the logout confirmation, with the Session-bound logout CSRF token. */
export const LOGOUT_PATH = '/login/api/logout';

/** Story 5.3: "Set password" on an Admin-created User's setup link page, with the link-bound CSRF token. */
export const SETUP_COMPLETE_PATH = '/login/api/setup/complete';

/** Story 6.1: the Passkey offer's options request, its create request and its "Not now". */
export const PASSKEY_OPTIONS_PATH = '/login/api/passkey/options';
export const PASSKEY_PATH = '/login/api/passkey';
export const PASSKEY_SKIP_PATH = '/login/api/passkey/skip';

/** Story 6.3: Passkey sign-in's request options at Login, and its assertion. */
export const PASSKEY_SIGNIN_OPTIONS_PATH = '/login/api/passkey-signin/options';
export const PASSKEY_SIGNIN_PATH = '/login/api/passkey-signin';

/** Story 6.2: the Recovery Codes' reveal, and "Save your recovery codes"' Continue. */
export const RECOVERY_CODES_PATH = '/login/api/recovery-codes';
export const RECOVERY_CODES_CONFIRM_PATH = '/login/api/recovery-codes/confirm';

/** Story 6.5a: the enrolment email check's Continue and "Send a new code", and the Factor choice. */
export const ENROLMENT_CODE_PATH = '/login/api/enrolment/email-code';
export const ENROLMENT_CODE_RESEND_PATH = '/login/api/enrolment/email-code/resend';
export const ENROLMENT_CHOOSE_PATH = '/login/api/enrolment/choose';

/** Story 6.5b: "Scan with your app"'s setup request, and its "Verify & continue". */
export const ENROLMENT_TOTP_PATH = '/login/api/enrolment/totp';
export const ENROLMENT_TOTP_CONFIRM_PATH = '/login/api/enrolment/totp/confirm';

/** Story 6.6: "Use security key"'s options request, and the credential the key created. */
export const ENROLMENT_SECURITY_KEY_OPTIONS_PATH = '/login/api/enrolment/security-key/options';
export const ENROLMENT_SECURITY_KEY_PATH = '/login/api/enrolment/security-key';

/** Story 6.7a: "Verify" at "Enter your code", the authenticator app challenge after the password. */
export const MFA_TOTP_PATH = '/login/api/mfa/totp';

/** Story 6.7b: "Try another method" and a row at "Choose another method"; the security key and Passkey challenges. */
export const MFA_CHOOSE_PATH = '/login/api/mfa/choose';
export const MFA_SECURITY_KEY_OPTIONS_PATH = '/login/api/mfa/security-key/options';
export const MFA_SECURITY_KEY_PATH = '/login/api/mfa/security-key';
export const MFA_PASSKEY_OPTIONS_PATH = '/login/api/mfa/passkey/options';
export const MFA_PASSKEY_PATH = '/login/api/mfa/passkey';

/** Story 6.8a: "Verify" at "Use a recovery code", a Recovery Code in place of the second factor. */
export const MFA_RECOVERY_CODE_PATH = '/login/api/mfa/recovery-code';

/** Story 6.8b: Login's "Use a recovery code", its "Continue" (an email and a code) and its Back. */
export const RECOVERY_LOGIN_START_PATH = '/login/api/recovery-login/start';
export const RECOVERY_LOGIN_PATH = '/login/api/recovery-login';
export const RECOVERY_LOGIN_BACK_PATH = '/login/api/recovery-login/back';

/** Story 6.9b: "No codes? Recover by email" at Login's "Use a recovery code": Forgot password with the email typed. */
export const RECOVERY_LOGIN_RESET_PATH = '/login/api/recovery-login/reset';

/**
 * Story 6.9b: email recovery's "Start recovery" and "Cancel recovery", and its new Passkey's options and credential, each with
 * the page's own link and its link-bound CSRF token.
 */
export const EMAIL_RECOVERY_START_PATH = '/login/api/email-recovery/start';
export const EMAIL_RECOVERY_CANCEL_PATH = '/login/api/email-recovery/cancel';
export const EMAIL_RECOVERY_PASSKEY_OPTIONS_PATH = '/login/api/email-recovery/passkey/options';
export const EMAIL_RECOVERY_PASSKEY_PATH = '/login/api/email-recovery/passkey';

/** Story 6.5b: a setup key's shape (RFC 4648 Base32, uppercase, unpadded) and a QR path's (only moves, lines and closes). */
const SETUP_KEY = /^[A-Z2-7]{16,128}$/;
const QR_PATH = /^[Mhvz0-9 -]+$/;

/** The number of Recovery Codes in a set, and the shape each is shown in (Story 6.2). */
export const RECOVERY_CODE_COUNT = 8;
const RECOVERY_CODE = /^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/;

/** The header the CSRF token goes in. */
export const CSRF_HEADER = 'X-Gatekeep-CSRF';

/** The code Generic error shows when a request got no step back at all. */
export const REQUEST_FAILED = 'request_failed';

type ApiPath =
  | typeof IDENTIFIER_PATH
  | typeof EXTEND_PATH
  | typeof SIGNUP_OPEN_PATH
  | typeof SIGNUP_BACK_PATH
  | typeof SIGNUP_PATH
  | typeof RESEND_PATH
  | typeof VERIFIED_CONTINUE_PATH
  | typeof NEW_LINK_PATH
  | typeof PASSWORD_PATH
  | typeof PASSWORD_BACK_PATH
  | typeof RESET_OPEN_PATH
  | typeof RESET_PATH
  | typeof RESET_BACK_PATH
  | typeof RESET_COMPLETE_PATH
  | typeof RESET_NEW_LINK_PATH
  | typeof LOGOUT_PATH
  | typeof SETUP_COMPLETE_PATH
  | typeof PASSKEY_OPTIONS_PATH
  | typeof PASSKEY_PATH
  | typeof PASSKEY_SKIP_PATH
  | typeof PASSKEY_SIGNIN_OPTIONS_PATH
  | typeof PASSKEY_SIGNIN_PATH
  | typeof RECOVERY_CODES_PATH
  | typeof RECOVERY_CODES_CONFIRM_PATH
  | typeof ENROLMENT_CODE_PATH
  | typeof ENROLMENT_CODE_RESEND_PATH
  | typeof ENROLMENT_CHOOSE_PATH
  | typeof ENROLMENT_TOTP_PATH
  | typeof ENROLMENT_TOTP_CONFIRM_PATH
  | typeof ENROLMENT_SECURITY_KEY_OPTIONS_PATH
  | typeof ENROLMENT_SECURITY_KEY_PATH
  | typeof MFA_TOTP_PATH
  | typeof MFA_CHOOSE_PATH
  | typeof MFA_SECURITY_KEY_OPTIONS_PATH
  | typeof MFA_SECURITY_KEY_PATH
  | typeof MFA_PASSKEY_OPTIONS_PATH
  | typeof MFA_PASSKEY_PATH
  | typeof MFA_RECOVERY_CODE_PATH
  | typeof RECOVERY_LOGIN_START_PATH
  | typeof RECOVERY_LOGIN_PATH
  | typeof RECOVERY_LOGIN_RESET_PATH
  | typeof RECOVERY_LOGIN_BACK_PATH
  | typeof EMAIL_RECOVERY_START_PATH
  | typeof EMAIL_RECOVERY_CANCEL_PATH
  | typeof EMAIL_RECOVERY_PASSKEY_OPTIONS_PATH
  | typeof EMAIL_RECOVERY_PASSKEY_PATH;

/** The one request: its parsed JSON body, or undefined when there was no answer or it wasn't JSON. */
async function request(path: ApiPath, body: object, csrfToken: string): Promise<unknown> {
  try {
    const response = await fetch(path, {
      method: 'POST',
      credentials: 'same-origin',
      cache: 'no-store',
      headers: { 'Content-Type': 'application/json', [CSRF_HEADER]: csrfToken },
      body: JSON.stringify(body),
    });
    return (await response.json()) as unknown;
  } catch {
    return undefined;
  }
}

async function post(path: ApiPath, body: object, csrfToken: string, tenant: string): Promise<Step> {
  const parsed = await request(path, body, csrfToken);
  return parsed === undefined ? invalidStep(tenant, REQUEST_FAILED) : parseStep(parsed, tenant);
}

/** Continue: the email as typed, at the Login step's version. */
export function postIdentifier(stepVersion: number, email: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(IDENTIFIER_PATH, { stepVersion, email }, csrfToken, tenant);
}

/** Keep going. */
export function postExtend(csrfToken: string, tenant: string): Promise<Step> {
  return post(EXTEND_PATH, {}, csrfToken, tenant);
}

/** "Sign up": the email typed at Login, carried to Signup. */
export function postSignupOpen(stepVersion: number, email: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(SIGNUP_OPEN_PATH, { stepVersion, email }, csrfToken, tenant);
}

/** "Log in" from Signup. */
export function postSignupBack(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(SIGNUP_BACK_PATH, { stepVersion }, csrfToken, tenant);
}

/** Create account: the email and password as typed, and (Story 4.8) whether the terms checkbox is ticked. */
export function postSignup(
  stepVersion: number,
  email: string,
  password: string,
  acceptTerms: boolean,
  csrfToken: string,
  tenant: string,
): Promise<Step> {
  return post(SIGNUP_PATH, { stepVersion, email, password, acceptTerms }, csrfToken, tenant);
}

/** Log in: the password as typed, at the Password step's version (Story 4.9). */
export function postPassword(stepVersion: number, password: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(PASSWORD_PATH, { stepVersion, password }, csrfToken, tenant);
}

/** The identifier chip's "Edit": back to Login, the email kept. */
export function postPasswordBack(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(PASSWORD_BACK_PATH, { stepVersion }, csrfToken, tenant);
}

/** Resend email. */
export function postResend(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(RESEND_PATH, { stepVersion }, csrfToken, tenant);
}

/** I've verified, continue. */
export function postVerifiedContinue(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(VERIFIED_CONTINUE_PATH, { stepVersion }, csrfToken, tenant);
}

/** Send a new link: the expired link's own value, with its link-bound CSRF token; a reset link's goes to its own path. */
export function postNewLink(token: string, csrfToken: string, tenant: string, reset = false): Promise<Step> {
  return post(reset ? RESET_NEW_LINK_PATH : NEW_LINK_PATH, { token }, csrfToken, tenant);
}

/** Story 4.11: "Forgot password?" at the Password step. */
export function postResetOpen(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(RESET_OPEN_PATH, { stepVersion }, csrfToken, tenant);
}

/** "Send reset link": the email as typed. */
export function postReset(stepVersion: number, email: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(RESET_PATH, { stepVersion, email }, csrfToken, tenant);
}

/** "Back to login" from Forgot password or its confirmation. */
export function postResetBack(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(RESET_BACK_PATH, { stepVersion }, csrfToken, tenant);
}

/** "Reset password": the page's own link, the new password and its confirmation, with the reset-link-bound CSRF token. */
export function postResetComplete(token: string, password: string, confirm: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(RESET_COMPLETE_PATH, { token, password, confirm }, csrfToken, tenant);
}

/** Story 5.3: "Set password": the page's own setup link, the password and its confirmation, with the link-bound CSRF token. */
export function postSetupComplete(token: string, password: string, confirm: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(SETUP_COMPLETE_PATH, { token, password, confirm }, csrfToken, tenant);
}

/** Story 4.13: "Log out", posting back the end-session request's own parameters, so the server decides the redirect again. */
export function postLogout(
  parameters: { idTokenHint: string | null; postLogoutRedirectUri: string | null; state: string | null; clientId: string | null },
  csrfToken: string,
  tenant: string,
): Promise<Step> {
  const { idTokenHint, postLogoutRedirectUri, state, clientId } = parameters;
  return post(LOGOUT_PATH, { idTokenHint, postLogoutRedirectUri, state, clientId }, csrfToken, tenant);
}

/** Story 6.1: "Create passkey"'s options, at the Passkey step's version. The answer carries them, or says it didn't work. */
export function postPasskeyOptions(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(PASSKEY_OPTIONS_PATH, { stepVersion }, csrfToken, tenant);
}

/** Story 6.1: the credential the browser created, as JSON with its binary values as base64url, for the server to verify. */
export function postPasskey(stepVersion: number, credential: PasskeyCredential, csrfToken: string, tenant: string): Promise<Step> {
  return post(PASSKEY_PATH, { stepVersion, credential }, csrfToken, tenant);
}

/** Story 6.1: the Passkey offer's "Not now". */
export function postPasskeySkip(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(PASSKEY_SKIP_PATH, { stepVersion }, csrfToken, tenant);
}

/**
 * Story 6.3: Passkey sign-in's request options, at Login's version. The answer is Login carrying them, alike for every
 * caller, or the current step.
 */
export function postPasskeySignInOptions(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(PASSKEY_SIGNIN_OPTIONS_PATH, { stepVersion }, csrfToken, tenant);
}

/** Story 6.3: the assertion the browser returned, as JSON with its binary values as base64url, for the server to verify. */
export function postPasskeySignIn(stepVersion: number, credential: PasskeyAssertion, csrfToken: string, tenant: string): Promise<Step> {
  return post(PASSKEY_SIGNIN_PATH, { stepVersion, credential }, csrfToken, tenant);
}

/** Story 6.2: the Recovery Codes, in order, or the step the server answered with in their place. */
export type RecoveryCodesReveal = { codes: string[] } | { step: Step };

/**
 * Story 6.2: the pending Recovery Codes, at the step's version. The answer is the codes, exactly 8 in their shown shape, or a
 * step (the current one, or an error), which the client shows as any other.
 */
export async function postRecoveryCodesReveal(stepVersion: number, csrfToken: string, tenant: string): Promise<RecoveryCodesReveal> {
  return readReveal(await request(RECOVERY_CODES_PATH, { stepVersion }, csrfToken), tenant);
}

/** A reveal's answer: the codes, exactly 8 in their shown shape, or the step it is instead; anything else a failed request. */
function readReveal(parsed: unknown, tenant: string): RecoveryCodesReveal {
  if (parsed === undefined) return { step: invalidStep(tenant, REQUEST_FAILED) };
  const codes = typeof parsed === 'object' && parsed !== null && 'codes' in parsed ? (parsed as { codes: unknown }).codes : undefined;
  if (codes === undefined) return { step: parseStep(parsed, tenant) };
  return Array.isArray(codes) && codes.length === RECOVERY_CODE_COUNT && codes.every((code) => typeof code === 'string' && RECOVERY_CODE.test(code))
    ? { codes: [...(codes as string[])] }
    : { step: invalidStep(tenant, REQUEST_FAILED) };
}

/** Story 6.2: "Save your recovery codes"' Continue, with whether the saved box is ticked. */
export function postRecoveryCodesConfirm(stepVersion: number, saved: boolean, csrfToken: string, tenant: string): Promise<Step> {
  return post(RECOVERY_CODES_CONFIRM_PATH, { stepVersion, saved }, csrfToken, tenant);
}

/** Story 6.5a: the enrolment email check's Continue: the code as typed, its whitespace already stripped. */
export function postEnrolmentCode(stepVersion: number, code: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(ENROLMENT_CODE_PATH, { stepVersion, code }, csrfToken, tenant);
}

/** Story 6.5a: "Send a new code". The answer is the same step, resent, whatever the server did. */
export function postEnrolmentCodeResend(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(ENROLMENT_CODE_RESEND_PATH, { stepVersion }, csrfToken, tenant);
}

/** Story 6.5a: a Factor choice's row: the method to enrol, such as `passkey`. */
export function postEnrolmentChoose(stepVersion: number, method: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(ENROLMENT_CHOOSE_PATH, { stepVersion, method }, csrfToken, tenant);
}

/**
 * Story 6.5b: an authenticator app's setup, as the server revealed it: the setup key, the `otpauth` URI an app scans, and its
 * QR, a square `viewBox` side in modules and one SVG path of every dark module.
 */
export interface TotpSetup {
  setupKey: string;
  otpauthUri: string;
  qr: { size: number; path: string };
}

/** Story 6.5b: the setup, or the step the server answered with in its place. */
export type TotpSetupReveal = { setup: TotpSetup } | { step: Step };

/**
 * Story 6.5b: "Scan with your app"'s setup, at the step's version. The answer is the setup, each part in its expected shape, or
 * a step (the current one, or an error), which the client shows as any other.
 */
export async function postEnrolmentTotpReveal(stepVersion: number, csrfToken: string, tenant: string): Promise<TotpSetupReveal> {
  const parsed = await request(ENROLMENT_TOTP_PATH, { stepVersion }, csrfToken);
  if (parsed === undefined) return { step: invalidStep(tenant, REQUEST_FAILED) };
  if (typeof parsed !== 'object' || parsed === null || !('setupKey' in parsed)) return { step: parseStep(parsed, tenant) };
  const { setupKey, otpauthUri, qr } = parsed as { setupKey: unknown; otpauthUri: unknown; qr: unknown };
  const size = typeof qr === 'object' && qr !== null ? (qr as { size: unknown }).size : undefined;
  const path = typeof qr === 'object' && qr !== null ? (qr as { path: unknown }).path : undefined;
  if (
    typeof setupKey === 'string' &&
    SETUP_KEY.test(setupKey) &&
    typeof otpauthUri === 'string' &&
    otpauthUri.startsWith('otpauth://totp/') &&
    typeof size === 'number' &&
    Number.isInteger(size) &&
    size > 0 &&
    size <= 200 &&
    typeof path === 'string' &&
    QR_PATH.test(path)
  ) {
    return { setup: { setupKey, otpauthUri, qr: { size, path } } };
  }

  return { step: invalidStep(tenant, REQUEST_FAILED) };
}

/** Story 6.5b: "Verify & continue" at "Scan with your app": the code as typed, its whitespace already stripped. */
export function postEnrolmentTotpConfirm(stepVersion: number, code: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(ENROLMENT_TOTP_CONFIRM_PATH, { stepVersion, code }, csrfToken, tenant);
}

/** Story 6.7a: "Verify" at "Enter your code": the code as typed, its whitespace already stripped. */
export function postMfaTotp(stepVersion: number, code: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(MFA_TOTP_PATH, { stepVersion, code }, csrfToken, tenant);
}

/** Story 6.8a: "Verify" at "Use a recovery code": the code as typed; the server normalizes hyphens, spaces and case. */
export function postMfaRecoveryCode(stepVersion: number, code: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(MFA_RECOVERY_CODE_PATH, { stepVersion, code }, csrfToken, tenant);
}

/** Story 6.8b: "Use a recovery code" at Login: the email-and-code screen. */
export function postRecoveryLoginStart(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(RECOVERY_LOGIN_START_PATH, { stepVersion }, csrfToken, tenant);
}

/** Story 6.8b: "Continue" at Login's "Use a recovery code": the email and the code as typed; the server normalizes both. */
export function postRecoveryLogin(stepVersion: number, email: string, code: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(RECOVERY_LOGIN_PATH, { stepVersion, email, code }, csrfToken, tenant);
}

/** Story 6.8b: Back at Login's "Use a recovery code": Login again. */
export function postRecoveryLoginBack(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(RECOVERY_LOGIN_BACK_PATH, { stepVersion }, csrfToken, tenant);
}

/** Story 6.9b: "No codes? Recover by email" at Login's "Use a recovery code": Forgot password, carrying the email as typed. */
export function postRecoveryLoginReset(stepVersion: number, email: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(RECOVERY_LOGIN_RESET_PATH, { stepVersion, email }, csrfToken, tenant);
}

/** Story 6.9b: "Start recovery" on the offer link's page: the page's own link, with its link-bound CSRF token. */
export function postEmailRecoveryStart(token: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(EMAIL_RECOVERY_START_PATH, { token }, csrfToken, tenant);
}

/** Story 6.9b: "Cancel recovery" on the cancel link's page: the page's own link, with its link-bound CSRF token. */
export function postEmailRecoveryCancel(token: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(EMAIL_RECOVERY_CANCEL_PATH, { token }, csrfToken, tenant);
}

/** Story 6.9b: "Create passkey"'s options on the enrol link's page. The answer is the page carrying them, or Link expired. */
export function postEmailRecoveryPasskeyOptions(token: string, csrfToken: string, tenant: string): Promise<Step> {
  return post(EMAIL_RECOVERY_PASSKEY_OPTIONS_PATH, { token }, csrfToken, tenant);
}

/**
 * Story 6.9b: the credential the browser created on the enrol link's page, as the Passkey offer sends one. The answer is the
 * fresh Recovery Codes, exactly 8 in their shown shape, or a step (Link expired, an error), which the client shows as any other.
 */
export async function postEmailRecoveryPasskey(token: string, credential: PasskeyCredential, csrfToken: string, tenant: string): Promise<RecoveryCodesReveal> {
  return readReveal(await request(EMAIL_RECOVERY_PASSKEY_PATH, { token, credential }, csrfToken), tenant);
}

/**
 * Story 6.7b: "Try another method" (a null method, which opens "Choose another method") or a row there (that method's
 * challenge), at the step's version.
 */
export function postMfaChoose(stepVersion: number, method: MfaMethod | null, csrfToken: string, tenant: string): Promise<Step> {
  return post(MFA_CHOOSE_PATH, { stepVersion, method }, csrfToken, tenant);
}

/** Story 6.7b: the security key or Passkey challenge's options, at the step's version: the step carrying them, or another. */
export function postMfaWebAuthnOptions(kind: 'security_key' | 'passkey', stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(kind === 'security_key' ? MFA_SECURITY_KEY_OPTIONS_PATH : MFA_PASSKEY_OPTIONS_PATH, { stepVersion }, csrfToken, tenant);
}

/** Story 6.7b: the assertion the security key or Passkey returned at the MFA challenge, for the server to verify. */
export function postMfaWebAuthn(
  kind: 'security_key' | 'passkey',
  stepVersion: number,
  credential: PasskeyAssertion,
  csrfToken: string,
  tenant: string,
): Promise<Step> {
  return post(kind === 'security_key' ? MFA_SECURITY_KEY_PATH : MFA_PASSKEY_PATH, { stepVersion, credential }, csrfToken, tenant);
}

/** Story 6.6: "Use security key"'s options, at the step's version. The answer is the step carrying them, or another step. */
export function postEnrolmentSecurityKeyOptions(stepVersion: number, csrfToken: string, tenant: string): Promise<Step> {
  return post(ENROLMENT_SECURITY_KEY_OPTIONS_PATH, { stepVersion }, csrfToken, tenant);
}

/** Story 6.6: the credential the security key created, as the Passkey offer's create request sends one, for the server to verify. */
export function postEnrolmentSecurityKey(stepVersion: number, credential: PasskeyCredential, csrfToken: string, tenant: string): Promise<Step> {
  return post(ENROLMENT_SECURITY_KEY_PATH, { stepVersion, credential }, csrfToken, tenant);
}
