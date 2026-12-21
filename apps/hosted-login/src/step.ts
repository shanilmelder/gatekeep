// The steps the server sends (AD-21, Stories 4.1 and 4.2): Host.Hosted embeds the first in the page,
// in <script type="application/json" id="gk-step">, and Hosted Login's two API requests answer with the
// next. The client reads each the same way and renders the matching props-only screen: it holds no flow
// logic, only follows what the server says comes next.

/** The element the server's step JSON is in. */
export const STEP_ELEMENT_ID = 'gk-step';

/** The code Generic error shows when a step is missing, unreadable or unknown. */
export const INVALID_STEP = 'invalid_step';

/** The server's StepResponse, as sent: `data` is the step's props, checked by its screen's reader. */
export interface StepResponse {
  step: string;
  stepVersion: number;
  expiresInSeconds: number | null;
  data: Record<string, unknown>;
  csrfToken: string | null;
}

/** Generic error's props, which every unreadable step falls back to. */
export interface GenericErrorData {
  tenant: string;
  code: string;
  traceId: string;
}

/**
 * Login's props (Story 4.2): the email to fill in, if kept, an error's code, and whether "Sign up" shows (Story 4.7). From
 * Story 6.3, the error may be `passkey_failed`, shown in a Banner rather than on the email field, and Passkey sign-in's
 * request options come in the answer to their own request, else null.
 */
export interface LoginData {
  tenant: string;
  email: string | null;
  error: string | null;
  signupEnabled: boolean;
  passkeyOptions: PasskeyRequestOptions | null;
}

/**
 * Story 6.3: Passkey sign-in's request options, as the server sends them with the challenge as base64url. None is listed at
 * Login. Story 6.7b: an MFA challenge's list the held User's credentials of the one kind, with their transports.
 */
export interface PasskeyRequestOptions {
  challenge: string;
  rpId: string;
  timeout: number;
  userVerification: string;
  allowCredentials?: { type: string; id: string; transports: string[] }[];
}

/** The password policy the strength meter checks (Story 4.7). */
export interface SignupPolicy {
  minLength: number;
  strength: 'good' | 'excellent';
}

/**
 * Signup's props (Story 4.7): the email carried from Login, the policy, a field error's code and the failing rules; from
 * Story 4.8 the Tenant's terms URL, or null, which shows the terms row.
 */
export interface SignupData {
  tenant: string;
  email: string | null;
  policy: SignupPolicy;
  error: string | null;
  rules: string[];
  termsUrl: string | null;
}

/** The Password step's props (Story 4.9): the email recorded at Login and an error's code, or null. */
export interface PasswordData {
  tenant: string;
  email: string | null;
  error: string | null;
}

/**
 * Story 6.8b: Login's "Use a recovery code"'s props: the email to fill in, if kept, and an error's code, or null. Never a code,
 * nor anything about the account. Story 6.9b: whether the Tenant allows email recovery, which shows "No codes? Recover by
 * email"; a Tenant's setting, alike for every address.
 */
export interface RecoveryLoginData {
  tenant: string;
  email: string | null;
  error: string | null;
  emailRecovery: boolean;
}

/**
 * Story 6.9b: an email recovery page's or answer's props: the Tenant's name only. The offer, cancel and enrol link pages post
 * with their link-bound CSRF token; the link itself is never in the step, the client reads it from the page's own address.
 */
export interface EmailRecoveryData {
  tenant: string;
}

/**
 * Story 6.9b: the enrol link's page's props: the creation options when the step answers "Create passkey"'s options request,
 * or null when it only shows the card, and an error's code, or null: the client's own after a failed sheet.
 */
export interface EmailRecoveryEnrolData {
  tenant: string;
  options: PasskeyCreationOptions | null;
  error: string | null;
}

/** Email verification required's props (Story 4.7). */
export interface VerifyEmailData {
  tenant: string;
  email: string | null;
  resent: boolean;
  error: string | null;
}

/** Email verified's props (Story 4.7): back to the Application by `location`, or "You can close this page.". */
export interface EmailVerifiedData {
  tenant: string;
  continueTo: 'app' | 'close';
  location: string | null;
}

/**
 * Link expired's props (Story 4.7): the link's own value for "Send a new link", when it had a link's shape, and (Story
 * 4.11) which link it is, so "Send a new link" posts to the right place.
 */
export interface LinkExpiredData {
  tenant: string;
  token: string | null;
  purpose: 'verification' | 'reset';
}

/** The neutral link confirmation's props (Story 4.7): from Story 4.11, whether "Back to login" shows. */
export interface LinkSentData {
  tenant: string;
  back: boolean;
}

/** Forgot password's props (Story 4.11): the email to fill in and an error's code, or null. */
export interface ForgotPasswordData {
  tenant: string;
  email: string | null;
  error: string | null;
}

/**
 * Reset password's props (Story 4.11), and from Story 5.3 Set password's: the link User's email, the policy, an error's
 * code and the failing rules. It holds no link.
 */
export interface ResetPasswordData {
  tenant: string;
  email: string | null;
  policy: SignupPolicy;
  error: string | null;
  rules: string[];
}

/**
 * Password changed's props (Story 4.11): "Log in" back at Login, or "You can close this page."; from Story 5.3 whether
 * it ends a setup link's Set password, which shows "Password set" in its place.
 */
export interface PasswordChangedData {
  tenant: string;
  continueTo: 'login' | 'close';
  setup: boolean;
}

/**
 * The logout confirmation's props (Story 4.13): the end-session request's own parameters, each as sent or null, which
 * "Log out" posts back unchanged for the server to decide the redirect again.
 */
export interface LogoutData {
  tenant: string;
  idTokenHint: string | null;
  postLogoutRedirectUri: string | null;
  state: string | null;
  clientId: string | null;
}

/**
 * A completed logout's props (Story 4.13): the Application's logout URL the server decided, which the client leaves for
 * at once with a top-level GET, or null for "You're logged out.".
 */
export interface LoggedOutData {
  tenant: string;
  redirectTo: string | null;
}

/** Blocked account's props (Story 5.4): the Tenant's name only. It has no action. */
export interface BlockedData {
  tenant: string;
}

/** The browser's passkey creation options, as the server sends them with its binary values as base64url (Story 6.1). */
export interface PasskeyCreationOptions {
  rp: { id: string; name: string };
  user: { id: string; name: string; displayName: string };
  challenge: string;
  pubKeyCredParams: { type: string; alg: number }[];
  timeout: number;
  attestation: string;
  /** Story 6.6: a security key's selection also names `authenticatorAttachment` (`cross-platform`); a Passkey's doesn't. */
  authenticatorSelection: { residentKey: string; userVerification: string; authenticatorAttachment?: 'platform' | 'cross-platform' };
  excludeCredentials: { type: string; id: string; transports: string[] }[];
}

/**
 * The Passkey offer's props (Story 6.1): an error's code, or null, and the creation options when the step answers "Create
 * passkey"'s options request, or null when it only shows the card. From Story 6.5a, whether the Passkey is required as a
 * first Factor, which leaves out "Not now".
 */
export interface PasskeyData {
  tenant: string;
  error: string | null;
  options: PasskeyCreationOptions | null;
  required: boolean;
}

/**
 * The enrolment email check's props (Story 6.5a): the address the code went to, or null, an error's code, or null, the
 * attempts left after a wrong code, or null, and whether a new code was just sent.
 */
export interface EnrolmentCodeData {
  tenant: string;
  email: string | null;
  error: string | null;
  attemptsLeft: number | null;
  resent: boolean;
}

/**
 * A method a User can enrol as their first Factor here (Story 6.5a): the Passkey, (Story 6.6) a security key, and (Story 6.5b)
 * an authenticator app.
 */
export type EnrolmentMethod = 'passkey' | 'security_key' | 'totp';

/** The Factor choice's props (Story 6.5a): the methods to list, in the server's order. */
export interface EnrolmentChoiceData {
  tenant: string;
  methods: EnrolmentMethod[];
}

/** "Scan with your app"'s props (Story 6.5b): an error's code, or null. Never the seed: the client asks for it on its own. */
export interface EnrolmentTotpData {
  tenant: string;
  error: string | null;
}

/**
 * "Enter your code"'s props (Story 6.7a): the MFA challenge's error code, or null. Story 6.7b: whether the User holds another
 * method, which shows "Try another method".
 */
export interface MfaTotpData {
  tenant: string;
  error: string | null;
  otherMethods: boolean;
}

/**
 * Story 6.7b: "Use your security key"'s and "Use your passkey"'s props at the MFA challenge: an error's code, or null, whether
 * the User holds another method, and the request options when the step answers their request, or null when it only shows the
 * card.
 */
export interface MfaWebAuthnData {
  tenant: string;
  error: string | null;
  otherMethods: boolean;
  options: PasskeyRequestOptions | null;
}

/** A method the MFA challenge can ask for (Story 6.7b), and (Story 6.8a) a Recovery Code in place of them. */
export type MfaMethod = 'passkey' | 'security_key' | 'totp' | 'recovery_code';

/**
 * Story 6.8a: "Use a recovery code"'s props at the MFA challenge: an error's code, or null, and whether the User holds another
 * method, which shows "Try another method". Never a code, nor how many remain.
 */
export interface MfaRecoveryCodeData {
  tenant: string;
  error: string | null;
  otherMethods: boolean;
}

/** Story 6.7b: "Choose another method"'s props: the held User's methods, in the server's order. */
export interface MfaChoiceData {
  tenant: string;
  methods: MfaMethod[];
}

/**
 * "Use your security key"'s props (Story 6.6): an error's code, or null, and the creation options when the step answers "Use
 * security key"'s options request, or null when it only shows the card.
 */
export interface EnrolmentSecurityKeyData {
  tenant: string;
  error: string | null;
  options: PasskeyCreationOptions | null;
}

/**
 * "Save your recovery codes"'s props (Story 6.2): an error's code, or null. The step holds no code: the client asks for them
 * separately, and keeps them only in memory.
 */
export interface RecoveryCodesData {
  tenant: string;
  error: string | null;
}

/** A redirect's props (Story 4.2): the same-origin path the client opens with a top-level GET. */
export interface RedirectData {
  tenant: string;
  location: string;
}

/** What every step carries besides its props: its version, its remaining life and its CSRF token. */
export interface StepMeta {
  stepVersion: number;
  expiresInSeconds: number | null;
  csrfToken: string | null;
}

/** A readable step, by name, with its checked props. */
export type Step = StepMeta &
  (
    | { step: 'generic_error'; data: GenericErrorData }
    | { step: 'login'; data: LoginData }
    | { step: 'redirect'; data: RedirectData }
    | { step: 'signup'; data: SignupData }
    | { step: 'password'; data: PasswordData }
    | { step: 'verify_email'; data: VerifyEmailData }
    | { step: 'email_verified'; data: EmailVerifiedData }
    | { step: 'link_expired'; data: LinkExpiredData }
    | { step: 'link_sent'; data: LinkSentData }
    | { step: 'forgot_password'; data: ForgotPasswordData }
    | { step: 'reset_password'; data: ResetPasswordData }
    | { step: 'set_password'; data: ResetPasswordData }
    | { step: 'password_changed'; data: PasswordChangedData }
    | { step: 'logout'; data: LogoutData }
    | { step: 'logged_out'; data: LoggedOutData }
    | { step: 'blocked'; data: BlockedData }
    | { step: 'passkey'; data: PasskeyData }
    | { step: 'recovery_codes'; data: RecoveryCodesData }
    | { step: 'enrolment_code'; data: EnrolmentCodeData }
    | { step: 'enrolment_choice'; data: EnrolmentChoiceData }
    | { step: 'enrolment_totp'; data: EnrolmentTotpData }
    | { step: 'enrolment_security_key'; data: EnrolmentSecurityKeyData }
    | { step: 'mfa_totp'; data: MfaTotpData }
    | { step: 'mfa_security_key'; data: MfaWebAuthnData }
    | { step: 'mfa_passkey'; data: MfaWebAuthnData }
    | { step: 'mfa_choice'; data: MfaChoiceData }
    | { step: 'mfa_recovery_code'; data: MfaRecoveryCodeData }
    | { step: 'recovery_login'; data: RecoveryLoginData }
    | { step: 'email_recovery_offer'; data: EmailRecoveryData }
    | { step: 'email_recovery_waiting'; data: EmailRecoveryData }
    | { step: 'email_recovery_cancel'; data: EmailRecoveryData }
    | { step: 'email_recovery_cancelled'; data: EmailRecoveryData }
    | { step: 'email_recovery_enrol'; data: EmailRecoveryEnrolData }
  );

type StepName = Step['step'];

const isRecord = (value: unknown): value is Record<string, unknown> =>
  typeof value === 'object' && value !== null && !Array.isArray(value);

const text = (value: unknown): string | undefined => (typeof value === 'string' ? value : undefined);

/** A string or null; undefined when it is neither. */
const optionalText = (value: unknown): string | null | undefined => (value === null ? null : text(value));

/** The origin a location is resolved against to check it stays on the page's own: a name no real host has. */
const PROBE_ORIGIN = 'https://origin.invalid';

/**
 * A path on this origin: no ASCII control character or whitespace anywhere (a browser strips tabs and newlines,
 * so "/\t/evil.example" would become "//evil.example"), and it starts with one slash, never two or a backslash,
 * and still resolves to the page's own origin.
 */
export function isSameOriginPath(path: string): boolean {
  for (const character of path) {
    const code = character.charCodeAt(0);
    if (code <= 0x20 || code === 0x7f) return false;
  }
  if (!path.startsWith('/') || path.startsWith('//') || path.startsWith('/\\')) return false;
  try {
    return new URL(path, PROBE_ORIGIN).origin === PROBE_ORIGIN;
  } catch {
    return false;
  }
}

/**
 * A native Application's custom scheme, shaped as a reverse domain such as `com.example.app:` (Story 3.2 registers only
 * those): a letter, then scheme characters, with at least one dot.
 */
const NATIVE_SCHEME = /^[a-z][a-z0-9+.-]*\.[a-z0-9+.-]+:$/;

/**
 * A logout target the client may leave for (Story 4.13): an absolute `https:` or `http:` URL, or one with a native
 * Application's reverse-domain scheme, with no ASCII control character or whitespace and no userinfo. Every other
 * scheme is refused. The server decided it is a registered logout URL; this only keeps anything else from ever being
 * opened.
 */
export function isExternalTarget(value: string): boolean {
  for (const character of value) {
    const code = character.charCodeAt(0);
    if (code <= 0x20 || code === 0x7f) return false;
  }
  try {
    const url = new URL(value);
    const allowed = url.protocol === 'https:' || url.protocol === 'http:' || NATIVE_SCHEME.test(url.protocol);
    return allowed && url.username === '' && url.password === '';
  } catch {
    return false;
  }
}

/** An absolute https URL with no userinfo, as a Tenant's terms URL is saved (Story 4.8); anything else is never linked. */
export function isHttpsUrl(value: string): boolean {
  try {
    const url = new URL(value);
    return url.protocol === 'https:' && url.username === '' && url.password === '';
  } catch {
    return false;
  }
}

/**
 * The Login error codes the server sends, each shown as its catalogue text: the email field's, and (Story 6.3) a refused
 * Passkey sign-in's, which shows in a Banner.
 */
export const LOGIN_ERRORS: readonly string[] = Object.freeze(['email_invalid', 'passkey_failed']);

/** Signup's error codes (Story 4.7): the email field's, the password's, whose rules the step names, or (Story 4.8) the terms'. */
export const SIGNUP_ERRORS: readonly string[] = Object.freeze(['email_invalid', 'password_rule', 'terms_required']);

/** The password rule codes the server names (Story 4.7), each shown as its catalogue sentence. */
export const PASSWORD_RULES: readonly string[] = Object.freeze(['length', 'too_long', 'classes', 'repeats', 'dictionary', 'personal_data', 'history']);

/** The Password step's error codes (Story 4.9): one, the same for every account. */
export const PASSWORD_ERRORS: readonly string[] = Object.freeze(['incorrect']);

/** Story 6.8b: Login's "Use a recovery code"'s error code: any refusal, alike for every address and cause. */
export const RECOVERY_LOGIN_ERRORS: readonly string[] = Object.freeze(['recovery_code_invalid']);

/** Forgot password's error codes (Story 4.11). */
export const FORGOT_PASSWORD_ERRORS: readonly string[] = Object.freeze(['email_invalid']);

/** Reset password's error codes (Story 4.11): the confirmation's, or the new password's, whose rules the step names. */
export const RESET_PASSWORD_ERRORS: readonly string[] = Object.freeze(['password_mismatch', 'password_rule']);

/** The Passkey offer's error codes (Story 6.1): one, whatever refused the registration. */
export const PASSKEY_ERRORS: readonly string[] = Object.freeze(['passkey_failed']);

/** "Save your recovery codes"' error codes (Story 6.2): Continue without the saved box ticked. */
export const RECOVERY_CODES_ERRORS: readonly string[] = Object.freeze(['recovery_codes_unsaved']);

/** The enrolment email check's error codes (Story 6.5a): a wrong code, with the attempts left, an expired one, or too many. */
export const ENROLMENT_CODE_ERRORS: readonly string[] = Object.freeze(['code_incorrect', 'code_expired', 'code_attempts_exhausted']);

/** The Factor choice's methods this client has a row for (Story 6.5a); any other the server lists is left out. */
export const ENROLMENT_METHODS: readonly EnrolmentMethod[] = Object.freeze(['passkey', 'security_key', 'totp']);

/** "Scan with your app"'s error codes (Story 6.5b): a wrong code. */
export const ENROLMENT_TOTP_ERRORS: readonly string[] = Object.freeze(['code_incorrect']);

/** "Enter your code"'s error codes (Story 6.7a): a wrong, reused or malformed code, alike, or the challenge's last wrong code. */
export const MFA_TOTP_ERRORS: readonly string[] = Object.freeze(['code_incorrect', 'code_attempts_exhausted']);

/**
 * Story 6.7b: the security key challenge's error codes: a refused key (or an expired challenge), or the sign-in's last failure;
 * and the Passkey challenge's.
 */
export const MFA_SECURITY_KEY_ERRORS: readonly string[] = Object.freeze(['security_key_failed', 'code_attempts_exhausted']);
export const MFA_PASSKEY_ERRORS: readonly string[] = Object.freeze(['passkey_failed', 'code_attempts_exhausted']);

/** Story 6.7b: the MFA methods this client has a row for; any other the server lists is left out. Story 6.8a: a Recovery Code. */
export const MFA_METHODS: readonly MfaMethod[] = Object.freeze(['passkey', 'security_key', 'totp', 'recovery_code']);

/** Story 6.8a: "Use a recovery code"'s error codes: a wrong, used or malformed code, alike, or the sign-in's last failure. */
export const MFA_RECOVERY_CODE_ERRORS: readonly string[] = Object.freeze(['recovery_code_invalid', 'code_attempts_exhausted']);

/** "Use your security key"'s error codes (Story 6.6): a key already set up, or any other refusal. */
export const ENROLMENT_SECURITY_KEY_ERRORS: readonly string[] = Object.freeze(['security_key_registered', 'security_key_failed']);

/** Email verification required's error codes (Story 4.7). */
export const VERIFY_EMAIL_ERRORS: readonly string[] = Object.freeze(['not_verified_yet']);

/** A code, or null; undefined when it is neither or isn't one of `known`, so an unknown code never shows as another. */
const knownCode = (value: unknown, known: readonly string[]): string | null | undefined => {
  const code = optionalText(value);
  return code === null || (code !== undefined && known.includes(code)) ? code : undefined;
};

/** A step that needs its transaction's CSRF token and remaining life. */
const live = (meta: StepMeta): boolean => meta.csrfToken !== null && meta.expiresInSeconds !== null;

/** The password policy the strength meter checks (Stories 4.7 and 4.11), or undefined when it isn't one. */
const readPolicy = (value: unknown): SignupPolicy | undefined => {
  const policy = isRecord(value) ? value : {};
  const minLength = typeof policy.minLength === 'number' && Number.isInteger(policy.minLength) && policy.minLength > 0 ? policy.minLength : undefined;
  const strength = policy.strength === 'good' || policy.strength === 'excellent' ? policy.strength : undefined;
  return minLength === undefined || strength === undefined ? undefined : { minLength, strength };
};

/** The password rule codes a refusal names, or undefined when any isn't one. */
const readRules = (value: unknown): string[] | undefined =>
  Array.isArray(value) && value.every((rule) => typeof rule === 'string' && PASSWORD_RULES.includes(rule)) ? (value as string[]) : undefined;

/** Reset password's props (Story 4.11), and from Story 5.3 Set password's, or undefined when they don't fit the screen. */
const readResetPassword = (data: Record<string, unknown>, meta: StepMeta): ResetPasswordData | undefined => {
  const tenant = text(data.tenant);
  const email = data.email === undefined ? null : optionalText(data.email);
  const policy = readPolicy(data.policy);
  const error = knownCode(data.error, RESET_PASSWORD_ERRORS);
  const rules = readRules(data.rules);
  // Both post with their link-bound CSRF token.
  return tenant === undefined || email === undefined || policy === undefined || error === undefined || rules === undefined || meta.csrfToken === null
    ? undefined
    : { tenant, email, policy, error, rules };
};

const isBase64Url = (value: unknown): value is string => typeof value === 'string' && /^[A-Za-z0-9_-]+$/.test(value);

/** The creation options the browser takes (Story 6.1), or undefined when any part doesn't fit. */
const readPasskeyOptions = (value: unknown): PasskeyCreationOptions | undefined => {
  if (!isRecord(value) || !isRecord(value.rp) || !isRecord(value.user) || !isRecord(value.authenticatorSelection)) return undefined;
  const { rp, user, authenticatorSelection } = value;
  const rpId = text(rp.id);
  const rpName = text(rp.name);
  const userName = text(user.name);
  const displayName = text(user.displayName);
  const attestation = text(value.attestation);
  const residentKey = text(authenticatorSelection.residentKey);
  const userVerification = text(authenticatorSelection.userVerification);
  // Story 6.6: absent or null for a Passkey; a security key's names its attachment, one of WebAuthn's two. Anything else is
  // unreadable.
  const rawAttachment = authenticatorSelection.authenticatorAttachment;
  const attachment =
    rawAttachment === undefined || rawAttachment === null
      ? null
      : rawAttachment === 'platform' || rawAttachment === 'cross-platform'
        ? rawAttachment
        : undefined;
  const timeout = typeof value.timeout === 'number' && Number.isInteger(value.timeout) && value.timeout > 0 ? value.timeout : undefined;
  const params = Array.isArray(value.pubKeyCredParams)
    ? value.pubKeyCredParams.every((p) => isRecord(p) && p.type === 'public-key' && typeof p.alg === 'number' && Number.isInteger(p.alg))
      ? (value.pubKeyCredParams as { type: string; alg: number }[]).map((p) => ({ type: p.type, alg: p.alg }))
      : undefined
    : undefined;
  const excluded = Array.isArray(value.excludeCredentials)
    ? value.excludeCredentials.every(
        (c) => isRecord(c) && c.type === 'public-key' && isBase64Url(c.id) && Array.isArray(c.transports) && c.transports.every((t) => typeof t === 'string'),
      )
      ? (value.excludeCredentials as { type: string; id: string; transports: string[] }[]).map((c) => ({ type: c.type, id: c.id, transports: [...c.transports] }))
      : undefined
    : undefined;
  if (
    rpId === undefined ||
    rpName === undefined ||
    !isBase64Url(user.id) ||
    userName === undefined ||
    displayName === undefined ||
    !isBase64Url(value.challenge) ||
    params === undefined ||
    params.length === 0 ||
    timeout === undefined ||
    attestation === undefined ||
    residentKey === undefined ||
    userVerification === undefined ||
    attachment === undefined ||
    excluded === undefined
  ) {
    return undefined;
  }
  return {
    rp: { id: rpId, name: rpName },
    user: { id: user.id, name: userName, displayName },
    challenge: value.challenge,
    pubKeyCredParams: params,
    timeout,
    attestation,
    authenticatorSelection: { residentKey, userVerification, ...(attachment === null ? {} : { authenticatorAttachment: attachment }) },
    excludeCredentials: excluded,
  };
};

/**
 * Story 6.3: Passkey sign-in's request options, or undefined when any part doesn't fit. A listed credential doesn't. Story 6.7b:
 * with `listed`, an MFA challenge's, which must list at least one credential, each well formed.
 */
const readPasskeyRequestOptions = (value: unknown, listed = false): PasskeyRequestOptions | undefined => {
  if (!isRecord(value)) return undefined;
  const rpId = text(value.rpId);
  const userVerification = text(value.userVerification);
  const timeout = typeof value.timeout === 'number' && Number.isInteger(value.timeout) && value.timeout > 0 ? value.timeout : undefined;
  if (rpId === undefined || userVerification === undefined || timeout === undefined || !isBase64Url(value.challenge)) return undefined;
  if (!listed) {
    const none = value.allowCredentials === undefined || (Array.isArray(value.allowCredentials) && value.allowCredentials.length === 0);
    return none ? { challenge: value.challenge, rpId, timeout, userVerification } : undefined;
  }
  const allowed = value.allowCredentials;
  if (
    !Array.isArray(allowed) ||
    allowed.length === 0 ||
    !allowed.every(
      (c) => isRecord(c) && c.type === 'public-key' && isBase64Url(c.id) && Array.isArray(c.transports) && c.transports.every((t) => typeof t === 'string'),
    )
  ) {
    return undefined;
  }
  const allowCredentials = (allowed as { type: string; id: string; transports: string[] }[]).map((c) => ({ type: c.type, id: c.id, transports: [...c.transports] }));
  return { challenge: value.challenge, rpId, timeout, userVerification, allowCredentials };
};

/** Story 6.7b: a security key or Passkey challenge's props, or undefined when they don't fit the screen. */
const readMfaWebAuthn = (data: Record<string, unknown>, meta: StepMeta, errors: readonly string[]): MfaWebAuthnData | undefined => {
  const tenant = text(data.tenant);
  const error = knownCode(data.error, errors);
  const otherMethods = data.otherMethods === true;
  // A missing or null options is the card alone; options that don't fit are an unreadable step.
  const options = data.options === undefined || data.options === null ? null : readPasskeyRequestOptions(data.options, true);
  return tenant === undefined || error === undefined || options === undefined || !live(meta) ? undefined : { tenant, error, otherMethods, options };
};

/** Story 6.9b: an email recovery page's props; a page with an action needs its link-bound CSRF token. */
const readEmailRecovery = (data: Record<string, unknown>, meta: StepMeta, posts: boolean): EmailRecoveryData | undefined => {
  const tenant = text(data.tenant);
  return tenant === undefined || (posts && meta.csrfToken === null) ? undefined : { tenant };
};

/** Each step's props reader: undefined when the data, or the step's meta, doesn't fit the screen. */
const readers: { [name in StepName]: (data: Record<string, unknown>, meta: StepMeta) => Extract<Step, { step: name }>['data'] | undefined } = {
  generic_error: (data) => {
    const tenant = text(data.tenant);
    const code = text(data.code);
    const traceId = text(data.traceId);
    return tenant === undefined || code === undefined || traceId === undefined ? undefined : { tenant, code, traceId };
  },
  login: (data, meta) => {
    const tenant = text(data.tenant);
    const email = optionalText(data.email);
    const error = optionalText(data.error);
    // An unknown field error code is an unreadable step, never shown as some other error.
    const known = error === null || (error !== undefined && LOGIN_ERRORS.includes(error));
    const signupEnabled = data.signupEnabled === true;
    // Story 6.3: missing or null is Login alone; options that don't fit are an unreadable step.
    const passkeyOptions = data.passkeyOptions === undefined || data.passkeyOptions === null ? null : readPasskeyRequestOptions(data.passkeyOptions);
    return tenant === undefined || email === undefined || error === undefined || !known || passkeyOptions === undefined || meta.csrfToken === null || meta.expiresInSeconds === null
      ? undefined
      : { tenant, email, error, signupEnabled, passkeyOptions };
  },
  redirect: (data) => {
    const tenant = text(data.tenant);
    const location = text(data.location);
    return tenant === undefined || location === undefined || !isSameOriginPath(location) ? undefined : { tenant, location };
  },
  signup: (data, meta) => {
    const tenant = text(data.tenant);
    const email = optionalText(data.email);
    const error = knownCode(data.error, SIGNUP_ERRORS);
    const policy = isRecord(data.policy) ? data.policy : {};
    const minLength = typeof policy.minLength === 'number' && Number.isInteger(policy.minLength) && policy.minLength > 0 ? policy.minLength : undefined;
    const strength = policy.strength === 'good' || policy.strength === 'excellent' ? policy.strength : undefined;
    const rules = Array.isArray(data.rules) && data.rules.every((rule) => typeof rule === 'string' && PASSWORD_RULES.includes(rule)) ? (data.rules as string[]) : undefined;
    // Story 4.8: only an https URL is linked; a missing field is no terms.
    const terms = data.termsUrl === undefined ? null : optionalText(data.termsUrl);
    const termsUrl = terms === null || (terms !== undefined && isHttpsUrl(terms)) ? terms : undefined;
    return tenant === undefined || email === undefined || error === undefined || minLength === undefined || strength === undefined || rules === undefined || termsUrl === undefined || !live(meta)
      ? undefined
      : { tenant, email, policy: { minLength, strength }, error, rules, termsUrl };
  },
  password: (data, meta) => {
    const tenant = text(data.tenant);
    const email = optionalText(data.email);
    const error = knownCode(data.error, PASSWORD_ERRORS);
    return tenant === undefined || email === undefined || error === undefined || !live(meta) ? undefined : { tenant, email, error };
  },
  // Story 6.8b: Login's "Use a recovery code", on the live transaction. It holds no code; any it carried would be ignored.
  recovery_login: (data, meta) => {
    const tenant = text(data.tenant);
    const email = optionalText(data.email);
    const error = knownCode(data.error, RECOVERY_LOGIN_ERRORS);
    // Story 6.9b: only the server's true shows "No codes? Recover by email".
    const emailRecovery = data.emailRecovery === true;
    return tenant === undefined || email === undefined || error === undefined || !live(meta) ? undefined : { tenant, email, error, emailRecovery };
  },
  // Story 6.9b: the offer and cancel link pages, each posting with its link-bound CSRF token; and their answers, with no action.
  email_recovery_offer: (data, meta) => readEmailRecovery(data, meta, true),
  email_recovery_waiting: (data, meta) => readEmailRecovery(data, meta, false),
  email_recovery_cancel: (data, meta) => readEmailRecovery(data, meta, true),
  email_recovery_cancelled: (data, meta) => readEmailRecovery(data, meta, false),
  // Story 6.9b: the enrol link's page, with its options when it answers their request, posting with its link-bound CSRF token.
  email_recovery_enrol: (data, meta) => {
    const tenant = text(data.tenant);
    const error = data.error === undefined ? null : knownCode(data.error, PASSKEY_ERRORS);
    // A missing or null options is the card alone; options that don't fit are an unreadable step.
    const options = data.options === undefined || data.options === null ? null : readPasskeyOptions(data.options);
    return tenant === undefined || error === undefined || options === undefined || meta.csrfToken === null ? undefined : { tenant, options, error };
  },
  verify_email: (data, meta) => {
    const tenant = text(data.tenant);
    const email = optionalText(data.email);
    const error = knownCode(data.error, VERIFY_EMAIL_ERRORS);
    const resent = data.resent === true;
    return tenant === undefined || email === undefined || error === undefined || !live(meta) ? undefined : { tenant, email, resent, error };
  },
  email_verified: (data) => {
    const tenant = text(data.tenant);
    const location = optionalText(data.location);
    if (tenant === undefined || location === undefined) return undefined;
    if (data.continueTo === 'app') return location !== null && isSameOriginPath(location) ? { tenant, continueTo: 'app', location } : undefined;
    return data.continueTo === 'close' ? { tenant, continueTo: 'close', location: null } : undefined;
  },
  link_expired: (data, meta) => {
    const tenant = text(data.tenant);
    const token = optionalText(data.token);
    // Story 4.11: a missing purpose is a verification link's page; anything else unknown is unreadable.
    const purpose = data.purpose === undefined || data.purpose === 'verification' ? 'verification' : data.purpose === 'reset' ? 'reset' : undefined;
    // A link to send again needs its link-bound CSRF token.
    return tenant === undefined || token === undefined || purpose === undefined || (token !== null && meta.csrfToken === null)
      ? undefined
      : { tenant, token, purpose };
  },
  link_sent: (data, meta) => {
    const tenant = text(data.tenant);
    // Story 4.11: "Back to login" posts on the sign-in transaction, so it needs its CSRF token and life.
    const back = data.back === true;
    return tenant === undefined || (back && !live(meta)) ? undefined : { tenant, back };
  },
  forgot_password: (data, meta) => {
    const tenant = text(data.tenant);
    const email = optionalText(data.email);
    const error = knownCode(data.error, FORGOT_PASSWORD_ERRORS);
    return tenant === undefined || email === undefined || error === undefined || !live(meta) ? undefined : { tenant, email, error };
  },
  reset_password: (data, meta) => readResetPassword(data, meta),
  // Story 5.3: a setup link's Set password has Reset password's props, and posts with its own link-bound CSRF token.
  set_password: (data, meta) => readResetPassword(data, meta),
  password_changed: (data) => {
    const tenant = text(data.tenant);
    const continueTo = data.continueTo === 'login' || data.continueTo === 'close' ? data.continueTo : undefined;
    // Story 5.3: only a setup's own answer says so; anything else is a reset's.
    const setup = data.setup === true;
    return tenant === undefined || continueTo === undefined ? undefined : { tenant, continueTo, setup };
  },
  logout: (data, meta) => {
    const tenant = text(data.tenant);
    const idTokenHint = optionalText(data.idTokenHint);
    const postLogoutRedirectUri = optionalText(data.postLogoutRedirectUri);
    const state = optionalText(data.state);
    const clientId = optionalText(data.clientId);
    // "Log out" posts with the Session-bound logout CSRF token.
    return tenant === undefined || idTokenHint === undefined || postLogoutRedirectUri === undefined || state === undefined || clientId === undefined || meta.csrfToken === null
      ? undefined
      : { tenant, idTokenHint, postLogoutRedirectUri, state, clientId };
  },
  // Story 5.4: no action, so no CSRF token or life is needed.
  blocked: (data) => {
    const tenant = text(data.tenant);
    return tenant === undefined ? undefined : { tenant };
  },
  passkey: (data, meta) => {
    const tenant = text(data.tenant);
    const error = knownCode(data.error, PASSKEY_ERRORS);
    // A missing or null options is the card alone; options that don't fit are an unreadable step.
    const options = data.options === undefined || data.options === null ? null : readPasskeyOptions(data.options);
    // Story 6.5a: only a required Passkey says so; anything else is the offer, with "Not now".
    const required = data.required === true;
    return tenant === undefined || error === undefined || options === undefined || !live(meta) ? undefined : { tenant, error, options, required };
  },
  // Story 6.5a: the enrolment email check, on the live transaction. A wrong code names the attempts left, a whole number
  // above zero; any other step's count is dropped.
  enrolment_code: (data, meta) => {
    const tenant = text(data.tenant);
    const email = data.email === undefined ? null : optionalText(data.email);
    const error = knownCode(data.error, ENROLMENT_CODE_ERRORS);
    const left = data.attemptsLeft;
    const attemptsLeft = typeof left === 'number' && Number.isInteger(left) && left > 0 ? left : null;
    const resent = data.resent === true;
    if (tenant === undefined || email === undefined || error === undefined || !live(meta)) return undefined;
    if (error === 'code_incorrect' && attemptsLeft === null) return undefined;
    return { tenant, email, error, attemptsLeft: error === 'code_incorrect' ? attemptsLeft : null, resent };
  },
  // Story 6.5a: the Factor choice, on the live transaction: the methods this client has a row for, in order, once each. A
  // list with none of them leaves nothing to choose, so it is unreadable.
  enrolment_choice: (data, meta) => {
    const tenant = text(data.tenant);
    if (tenant === undefined || !Array.isArray(data.methods) || !data.methods.every((method) => typeof method === 'string') || !live(meta)) return undefined;
    const listed = data.methods as string[];
    const known: readonly string[] = ENROLMENT_METHODS;
    const methods = listed.filter((method, index): method is EnrolmentMethod => known.includes(method) && listed.indexOf(method) === index);
    return methods.length === 0 ? undefined : { tenant, methods };
  },
  // Story 6.5b: "Scan with your app", on the live transaction. It holds no seed; any it carried would be ignored.
  enrolment_totp: (data, meta) => {
    const tenant = text(data.tenant);
    const error = knownCode(data.error, ENROLMENT_TOTP_ERRORS);
    return tenant === undefined || error === undefined || !live(meta) ? undefined : { tenant, error };
  },
  // Story 6.7a: the authenticator app challenge after the password, on the live transaction.
  mfa_totp: (data, meta) => {
    const tenant = text(data.tenant);
    const error = knownCode(data.error, MFA_TOTP_ERRORS);
    // Story 6.7b: only the server's true shows "Try another method".
    const otherMethods = data.otherMethods === true;
    return tenant === undefined || error === undefined || !live(meta) ? undefined : { tenant, error, otherMethods };
  },
  // Story 6.8a: "Use a recovery code", on the live transaction. It holds no code; any it carried would be ignored.
  mfa_recovery_code: (data, meta) => {
    const tenant = text(data.tenant);
    const error = knownCode(data.error, MFA_RECOVERY_CODE_ERRORS);
    // Only the server's true shows "Try another method".
    const otherMethods = data.otherMethods === true;
    return tenant === undefined || error === undefined || !live(meta) ? undefined : { tenant, error, otherMethods };
  },
  // Story 6.7b: the security key and Passkey challenges, on the live transaction, with their options when they answer them.
  mfa_security_key: (data, meta) => readMfaWebAuthn(data, meta, MFA_SECURITY_KEY_ERRORS),
  mfa_passkey: (data, meta) => readMfaWebAuthn(data, meta, MFA_PASSKEY_ERRORS),
  // Story 6.7b: "Choose another method", on the live transaction: the methods this client has a row for, in order, once each.
  // A list with none of them leaves nothing to choose, so it is unreadable.
  mfa_choice: (data, meta) => {
    const tenant = text(data.tenant);
    if (tenant === undefined || !Array.isArray(data.methods) || !data.methods.every((method) => typeof method === 'string') || !live(meta)) return undefined;
    const listed = data.methods as string[];
    const known: readonly string[] = MFA_METHODS;
    const methods = listed.filter((method, index): method is MfaMethod => known.includes(method) && listed.indexOf(method) === index);
    return methods.length === 0 ? undefined : { tenant, methods };
  },
  // Story 6.6: "Use your security key", on the live transaction, with its options when it answers their request.
  enrolment_security_key: (data, meta) => {
    const tenant = text(data.tenant);
    const error = knownCode(data.error, ENROLMENT_SECURITY_KEY_ERRORS);
    // A missing or null options is the card alone; options that don't fit are an unreadable step.
    const options = data.options === undefined || data.options === null ? null : readPasskeyOptions(data.options);
    return tenant === undefined || error === undefined || options === undefined || !live(meta) ? undefined : { tenant, error, options };
  },
  // Story 6.2: a step with no code in it, on the live transaction.
  recovery_codes: (data, meta) => {
    const tenant = text(data.tenant);
    const error = knownCode(data.error, RECOVERY_CODES_ERRORS);
    return tenant === undefined || error === undefined || !live(meta) ? undefined : { tenant, error };
  },
  logged_out: (data) => {
    const tenant = text(data.tenant);
    const redirectTo = optionalText(data.redirectTo);
    return tenant === undefined || redirectTo === undefined || (redirectTo !== null && !isExternalTarget(redirectTo)) ? undefined : { tenant, redirectTo };
  },
};

/** Generic error for a step that couldn't be read, keeping the Tenant's name when one was given. */
export function invalidStep(tenant: string, code: string = INVALID_STEP): Step {
  return { step: 'generic_error', stepVersion: 1, expiresInSeconds: null, csrfToken: null, data: { tenant, code, traceId: '' } };
}

/**
 * A step from its parsed JSON. An unknown step name, data that doesn't fit its screen or anything that isn't a
 * StepResponse is Generic error with the code `invalid_step` and no trace ID, keeping the Tenant's name when the
 * data names one, else `fallbackTenant`.
 */
export function parseStep(parsed: unknown, fallbackTenant = ''): Step {
  const response = isRecord(parsed) ? parsed : {};
  const data = isRecord(response.data) ? response.data : {};
  const meta: StepMeta = {
    stepVersion: typeof response.stepVersion === 'number' && Number.isInteger(response.stepVersion) ? response.stepVersion : 1,
    expiresInSeconds: typeof response.expiresInSeconds === 'number' && response.expiresInSeconds >= 0 ? response.expiresInSeconds : null,
    csrfToken: text(response.csrfToken) ?? null,
  };
  const name = text(response.step);
  if (name !== undefined && Object.hasOwn(readers, name)) {
    const props = readers[name as StepName](data, meta);
    if (props !== undefined) return { ...meta, step: name, data: props } as Step;
  }
  return invalidStep(text(data.tenant) ?? fallbackTenant);
}

/** The page's step, embedded by the server: Generic error with `invalid_step` when it is missing or unparsable. */
export function readStep(document: Document): Step {
  let parsed: unknown;
  try {
    parsed = JSON.parse(document.getElementById(STEP_ELEMENT_ID)?.textContent ?? '');
  } catch {
    parsed = undefined;
  }
  return parseStep(parsed);
}
