import { AlertDialog, useMessages } from '@gatekeep/ui/hosted';
import { useEffect, useRef, useState } from 'react';
import {
  postEmailRecoveryCancel,
  postEmailRecoveryPasskey,
  postEmailRecoveryPasskeyOptions,
  postEmailRecoveryStart,
  postEnrolmentChoose,
  postEnrolmentCode,
  postEnrolmentCodeResend,
  postEnrolmentSecurityKey,
  postEnrolmentSecurityKeyOptions,
  postEnrolmentTotpConfirm,
  postEnrolmentTotpReveal,
  postExtend,
  postIdentifier,
  postLogout,
  postMfaChoose,
  postMfaRecoveryCode,
  postMfaTotp,
  postMfaWebAuthn,
  postMfaWebAuthnOptions,
  postNewLink,
  postPasskey,
  postPasskeyOptions,
  postPasskeySignIn,
  postPasskeySignInOptions,
  postPasskeySkip,
  postPassword,
  postPasswordBack,
  postRecoveryCodesConfirm,
  postRecoveryCodesReveal,
  postRecoveryLogin,
  postRecoveryLoginBack,
  postRecoveryLoginStart,
  postResend,
  postReset,
  postResetBack,
  postResetComplete,
  postResetOpen,
  postSetupComplete,
  postSignup,
  postSignupBack,
  postSignupOpen,
  postVerifiedContinue,
  type TotpSetup,
} from './api';
import { useExpiry } from './expiry';
import { LOGIN_PATH, forgetQuery, go, goBack, leaveForApplication, queryToken } from './navigate';
import { downloadRecoveryCodes, onPageLifecycle } from './recoveryCodes';
import { invalidStep, type EnrolmentMethod, type MfaMethod, type Step } from './step';
import { StepScreen, isFailed } from './StepScreen';
import {
  conditionalMediationAvailable,
  createWithSheet,
  getWithSheet,
  isAlreadyRegistered,
  isCancelled,
  type PasskeyAssertion,
  type PasskeyCredential,
} from './webauthn';

/** The steps that stand on a live sign-in transaction, whose life is counted and can be extended. */
const LIVE_STEPS: ReadonlySet<Step['step']> = new Set([
  'login',
  'signup',
  'password',
  'verify_email',
  'forgot_password',
  'link_sent',
  'passkey',
  'recovery_codes',
  'enrolment_code',
  'enrolment_choice',
  'enrolment_totp',
  'enrolment_security_key',
  'mfa_totp',
  'mfa_security_key',
  'mfa_passkey',
  'mfa_choice',
  'mfa_recovery_code',
  'recovery_login',
]);

/**
 * Story 6.1: how long options fetched ahead stay usable: under the server's 5-minute challenge life, so a stale challenge is
 * never sent to the browser's sheet.
 */
const PASSKEY_OPTIONS_LIFE_MS = 4 * 60 * 1000;

/** Story 6.9b: the email recovery link pages, each opened with its link in ?token= and posting it back. */
const EMAIL_RECOVERY_LINK_STEPS: ReadonlySet<Step['step']> = new Set(['email_recovery_offer', 'email_recovery_cancel', 'email_recovery_enrol']);

/** Story 6.3: Login, the step Passkey sign-in starts from. */
type LoginStep = Extract<Step, { step: 'login' }>;

/** Story 6.3: whether this browser has WebAuthn at all; without it Login shows no "Sign in with a passkey". */
const PASSKEYS_SUPPORTED = typeof PublicKeyCredential !== 'undefined';

/** The email a step carries, as its field starts. */
function emailOf(step: Step): string {
  return step.step === 'login' ||
    step.step === 'signup' ||
    step.step === 'password' ||
    step.step === 'forgot_password' ||
    step.step === 'recovery_login'
    ? (step.data.email ?? '')
    : '';
}

/**
 * Hosted Login's page (Stories 4.1, 4.2, 4.7, 4.9, 4.11, 4.13, 5.3, 6.1, 6.2, 6.3 and 6.5a). It shows the step the server sent and follows the next one each
 * request answers with, holding no flow logic: Continue posts the email, the Password step's Log in posts the password and
 * its Edit goes back to Login, Sign up opens Signup carrying it, Create account
 * posts the email and password, the verification step's actions ask the server again, "Forgot password?" leads to
 * Forgot password and its neutral confirmation, a reset link's page posts its new password with the link it was opened
 * with (kept in memory once the address bar drops it), as a setup link's Set password does, a redirect step is opened with a
 * top-level GET, the logout confirmation posts "Log out" (and "Stay signed in" goes back with no request), a completed
 * logout with a target leaves for the Application by a top-level GET, and while a step has a life, its expiry warning shows two minutes before the end. "Keep going" extends
 * the life without a reload; at expiry the page goes to Login, which restarts with the email kept. The Passkey offer's
 * "Create passkey" asks for options, opens the browser's sheet and posts the credential it creates; a cancelled sheet
 * returns to the card with no error and nothing sent. Story 6.2: "Save your recovery codes" asks for the codes as it shows,
 * keeps them only in this component's state and drops them on pagehide; Continue with the saved box unticked shows the
 * message and sends nothing. Story 6.3: Login fetches Passkey sign-in's options as it shows and, where the browser offers
 * passkeys in autofill, starts a conditional request on the email field; "Sign in with a passkey" aborts it and opens the
 * browser's sheet with the same options. A cancelled sheet returns to the card with no error and sends nothing; a refused
 * sign-in shows its message in a Banner. Every finish, and every step change, ends the pending request and fetches anew.
 * Story 6.5a: the enrolment email check posts the code typed (never on its own: only Continue or Enter sends it) and asks
 * for a new code; the Factor choice posts the row chosen; a required Passkey offer has no "Not now". Story 6.5b: "Scan with
 * your app" asks for its setup (kept in memory only, dropped with the step or the page) and posts the code typed. Story 6.9b:
 * an email recovery link's page (offer, cancel or enrol) keeps its link in memory once the address bar drops it, and posts it
 * with "Start recovery", "Cancel recovery" or "Create passkey"; the enrol page's new Passkey is answered with the fresh
 * Recovery Codes, shown once and dropped on pagehide. Login's "Use a recovery code" offers "No codes? Recover by email" where
 * the Tenant allows it, which goes back to Login, posts the email typed and opens Forgot password with it.
 */
export function App({ initial }: { initial: Step }) {
  const messages = useMessages();
  const [step, setStep] = useState(initial);
  const [email, setEmail] = useState(emailOf(initial));
  const [password, setPassword] = useState('');
  // Story 4.11: Reset password's confirmation, and the reset link the page was opened with, kept in memory only; from
  // Story 5.3 Set password's, and its setup link, the same way.
  const [confirm, setConfirm] = useState('');
  const resetToken = useRef(initial.step === 'reset_password' || initial.step === 'set_password' ? queryToken() : null);
  // Story 6.9b: an email recovery link page's own link, kept in memory only while one of those pages is on screen.
  const recoveryToken = useRef(EMAIL_RECOVERY_LINK_STEPS.has(initial.step) ? queryToken() : null);
  // Story 6.9b: whether the enrol link's new Passkey was created, after which the page shows the fresh codes.
  const [emailRecovered, setEmailRecovered] = useState(false);
  const [termsAccepted, setTermsAccepted] = useState(false);
  // Story 4.13: "Stay signed in" with no history entry to go back to.
  const [stayed, setStayed] = useState(false);
  const [pending, setPending] = useState(false);
  const [resending, setResending] = useState(false);
  const [sends, setSends] = useState(0);
  const [failed, setFailed] = useState(isFailed(initial));
  const [warning, setWarning] = useState(false);
  const [shown, setShown] = useState(0);
  // Each new life restarts the countdown, even when it is the same number of seconds.
  const [life, setLife] = useState(0);
  const extending = useRef(false);
  // One step request at a time, whichever control started it (Resend and "I've verified" included), and the count of
  // steps shown, so an answer to a request made on a step since replaced is dropped rather than shown over the newer one.
  const inFlight = useRef(false);
  const shownCount = useRef(0);
  // Story 6.1: the Passkey offer's creation options, fetched as soon as the card shows, so "Create passkey" opens the
  // browser's sheet at once, within the click's user activation (Safari ends it at the first await of a request).
  const prefetched = useRef<{ shown: number; at: number; offer: Step } | null>(null);
  // Story 6.3: Login's Passkey sign-in options, fetched as it shows, for autofill and the button alike (one challenge), the
  // pending request's abort (autofill's or the sheet's), and whether a sign-in is under way.
  const signinOptions = useRef<{ shown: number; at: number; login: LoginStep } | null>(null);
  const passkeyAbort = useRef<AbortController | null>(null);
  // When the options a card shown again after an unsent sheet carries were fetched, so they are refreshed in time.
  const keptOptionsAt = useRef<number | null>(null);
  const [passkeyPending, setPasskeyPending] = useState(false);
  // Story 6.2: the Recovery Codes, in memory only, and whether the saved box is ticked.
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [codesSaved, setCodesSaved] = useState(false);
  // Story 6.5a: the enrolment email check's code, as typed, its whitespace stripped; from Story 6.5b also "Scan with your
  // app"'s.
  const [code, setCode] = useState('');
  // Story 6.5b: an authenticator app's setup, in memory only, and the step shown and page show it was last asked for.
  const [totpSetup, setTotpSetup] = useState<TotpSetup | null>(null);
  const totpAskedFor = useRef<string | null>(null);
  // Each page show restored from the back-forward cache, and whether the page is hidden now; and the step shown and page show
  // the codes were last asked for, so each is asked for once.
  const [pageShows, setPageShows] = useState(0);
  const pageHidden = useRef(false);
  const revealAskedFor = useRef<string | null>(null);

  const counted = LIVE_STEPS.has(step.step) ? step.expiresInSeconds : null;
  useExpiry(
    counted,
    life,
    () => setWarning(true),
    () => go(LOGIN_PATH),
  );

  useEffect(() => {
    if (step.step === 'redirect') go(step.data.location);
    // Story 4.13: a completed logout with a target goes back to the Application at once, the one external navigation.
    if (step.step === 'logged_out' && step.data.redirectTo !== null) leaveForApplication(step.data.redirectTo);
  }, [step]);

  // Story 6.1: options for the card on screen, fetched ahead, and again for each card shown after a cancel or a failure,
  // since every create consumes the challenge. An answer for a card since replaced is dropped. Story 6.6: "Use your security
  // key"'s options alike, so its sheet also opens within the click's activation; and (Story 6.7b) the MFA challenge's security
  // key and Passkey request options.
  useEffect(() => {
    prefetched.current = null;
    if (
      (step.step !== 'passkey' && step.step !== 'enrolment_security_key' && step.step !== 'mfa_security_key' && step.step !== 'mfa_passkey') ||
      step.csrfToken === null ||
      step.data.options !== null
    )
      return;
    const forShown = shownCount.current;
    const shownStep = step.step;
    const fetchOptions =
      shownStep === 'passkey'
        ? postPasskeyOptions
        : shownStep === 'enrolment_security_key'
          ? postEnrolmentSecurityKeyOptions
          : (stepVersion: number, csrfToken: string, tenant: string) =>
              postMfaWebAuthnOptions(shownStep === 'mfa_security_key' ? 'security_key' : 'passkey', stepVersion, csrfToken, tenant);
    let current = true;
    void fetchOptions(step.stepVersion, step.csrfToken, step.data.tenant).then((offer) => {
      if (
        current &&
        shownCount.current === forShown &&
        offer.step === shownStep &&
        (offer.step === 'passkey' || offer.step === 'enrolment_security_key' || offer.step === 'mfa_security_key' || offer.step === 'mfa_passkey') &&
        offer.data.options !== null &&
        offer.csrfToken !== null
      )
        prefetched.current = { shown: forShown, at: Date.now(), offer };
    });
    return () => {
      current = false;
    };
  }, [step]);

  // Story 6.9b: the enrol link page's creation options, fetched as the card shows, as the Passkey offer's are, so "Create
  // passkey" opens the browser's sheet within the click's activation; and again for each card shown after a cancel or a failure.
  // The options request stores a challenge and nothing else; the page's GET itself changed nothing.
  useEffect(() => {
    if (
      !PASSKEYS_SUPPORTED ||
      step.step !== 'email_recovery_enrol' ||
      step.csrfToken === null ||
      step.data.options !== null ||
      emailRecovered ||
      recoveryToken.current === null
    )
      return;
    const forShown = shownCount.current;
    let current = true;
    void postEmailRecoveryPasskeyOptions(recoveryToken.current, step.csrfToken, step.data.tenant).then((offer) => {
      if (current && shownCount.current === forShown && offer.step === 'email_recovery_enrol' && offer.data.options !== null && offer.csrfToken !== null)
        prefetched.current = { shown: forShown, at: Date.now(), offer };
    });
    return () => {
      current = false;
    };
  }, [step, emailRecovered]);

  // Story 6.3: Login's Passkey sign-in options, fetched as it shows and again after every finish, since a finish consumes the
  // challenge; a card shown again after a sheet that sent nothing carries the options it had, unconsumed. While Login stays
  // on screen they are refreshed before they go stale, so autofill and the button always hold a live challenge. Where the
  // browser offers passkeys in autofill, a conditional request starts with them on the email field; a passkey picked there
  // signs in as the button does. A step change aborts it, and an answer for a card since replaced is dropped.
  useEffect(() => {
    signinOptions.current = null;
    const kept = keptOptionsAt.current;
    keptOptionsAt.current = null;
    if (!PASSKEYS_SUPPORTED || step.step !== 'login' || step.csrfToken === null) return;
    const shownLogin = step;
    const forShown = shownCount.current;
    let current = true;
    let refresh: ReturnType<typeof setTimeout> | undefined;
    const live = () => current && shownCount.current === forShown;

    const arm = (login: LoginStep, at: number) => {
      const ready = { shown: forShown, at, login };
      signinOptions.current = ready;
      refresh = setTimeout(renew, Math.max(0, at + PASSKEY_OPTIONS_LIFE_MS - Date.now()));
      void listen(ready);
    };

    // A sign-in under way keeps its options; it ends in a new card, which brings its own.
    const renew = () => {
      if (!live() || inFlight.current) return;
      passkeyAbort.current?.abort();
      passkeyAbort.current = null;
      signinOptions.current = null;
      fetchOptions();
    };

    const fetchOptions = () => {
      void postPasskeySignInOptions(shownLogin.stepVersion, shownLogin.csrfToken!, shownLogin.data.tenant).then((login) => {
        if (!live() || login.step !== 'login' || login.data.passkeyOptions === null || login.csrfToken === null) return;
        arm(login, Date.now());
      });
    };

    const listen = async (ready: { shown: number; at: number; login: LoginStep }) => {
      if (!(await conditionalMediationAvailable()) || !live() || signinOptions.current !== ready || inFlight.current) return;
      const controller = new AbortController();
      passkeyAbort.current = controller;
      let credential: PasskeyAssertion | null;
      try {
        credential = await getWithSheet(ready.login.data.passkeyOptions!, controller.signal, true);
      } catch {
        // Aborted (by the button, a refresh, a step change or a new card) or dismissed: nothing to show and nothing sent.
        return;
      }
      if (credential === null || controller.signal.aborted || !live() || inFlight.current) return;
      if (passkeyAbort.current === controller) passkeyAbort.current = null;
      clearTimeout(refresh);
      signinOptions.current = null;
      inFlight.current = true;
      setPending(true);
      setPasskeyPending(true);
      void signInWith(ready.login, ready.at, forShown, Promise.resolve(credential));
    };

    if (step.data.passkeyOptions !== null && kept !== null) arm(step, kept);
    else fetchOptions();
    return () => {
      current = false;
      clearTimeout(refresh);
      passkeyAbort.current?.abort();
      passkeyAbort.current = null;
      signinOptions.current = null;
    };
    // signInWith is this render's; the answer is checked against the step count.
  }, [step]);

  // Story 6.2: the codes for "Save your recovery codes", asked for whenever the step is on screen without them: once per step
  // shown, and again when the page comes back from the back-forward cache. The step itself holds none; an answer that is a
  // step instead (the codes already confirmed, an error) is shown as any other, and an answer for a step since replaced is
  // dropped, the newer step asking for itself.
  useEffect(() => {
    if (step.step !== 'recovery_codes' || step.csrfToken === null || recoveryCodes !== null || pageHidden.current) return;
    const forShown = shownCount.current;
    const key = `${forShown}:${pageShows}`;
    if (revealAskedFor.current === key) return;
    revealAskedFor.current = key;
    void postRecoveryCodesReveal(step.stepVersion, step.csrfToken, step.data.tenant).then((revealed) => {
      if (shownCount.current !== forShown || pageHidden.current) {
        // Dropped: let the step on screen ask again.
        revealAskedFor.current = null;
        return;
      }
      if ('codes' in revealed) setRecoveryCodes(revealed.codes);
      // The same step again, with no codes to show, would only ask again: it can't be read.
      else if (revealed.step.step === 'recovery_codes' && revealed.step.stepVersion === step.stepVersion) show(invalidStep(step.data.tenant));
      else show(revealed.step);
    });
    // show is this render's; the answer is checked against the step count.
  }, [step, recoveryCodes, pageShows]);

  // Story 6.5b: "Scan with your app"'s setup, asked for as the Recovery Codes are: once per step shown, and again after the
  // back-forward cache. A wrong code answers the same step, which keeps the setup already on screen, so the QR and key don't
  // change; the server holds the same seed until the transaction ends.
  useEffect(() => {
    if (step.step !== 'enrolment_totp' || step.csrfToken === null || totpSetup !== null || pageHidden.current) return;
    const forShown = shownCount.current;
    const key = `${forShown}:${pageShows}`;
    if (totpAskedFor.current === key) return;
    totpAskedFor.current = key;
    void postEnrolmentTotpReveal(step.stepVersion, step.csrfToken, step.data.tenant).then((revealed) => {
      if (shownCount.current !== forShown || pageHidden.current) {
        totpAskedFor.current = null;
        return;
      }
      if ('setup' in revealed) setTotpSetup(revealed.setup);
      // The same step again, with no setup to show, would only ask again: it can't be read.
      else if (revealed.step.step === 'enrolment_totp' && revealed.step.stepVersion === step.stepVersion) show(invalidStep(step.data.tenant));
      else show(revealed.step);
    });
    // show is this render's; the answer is checked against the step count.
  }, [step, totpSetup, pageShows]);

  // Story 6.2: the codes never outlive the page: hidden for good or put in the back-forward cache, they are dropped, and a
  // page restored from that cache asks for them again.
  useEffect(
    () =>
      onPageLifecycle(
        () => {
          pageHidden.current = true;
          setRecoveryCodes(null);
          // Story 6.5b: nor does an authenticator app's setup.
          setTotpSetup(null);
        },
        () => {
          pageHidden.current = false;
          setPageShows((n) => n + 1);
        },
      ),
    [],
  );

  // A verification link's page: its token leaves the address bar once the page has it.
  useEffect(() => {
    if (
      initial.step === 'email_verified' ||
      initial.step === 'link_expired' ||
      initial.step === 'reset_password' ||
      initial.step === 'set_password' ||
      EMAIL_RECOVERY_LINK_STEPS.has(initial.step)
    )
      forgetQuery();
  }, [initial]);

  /** A step the server answered with: shown, its life counted afresh, and focus moved to it. */
  function show(next: Step) {
    shownCount.current += 1;
    // Story 6.3: a pending Passkey request, autofill's or the sheet's, never outlives the card it began on.
    passkeyAbort.current?.abort();
    passkeyAbort.current = null;
    setStep(next);
    setFailed(isFailed(next));
    setWarning(false);
    setLife((n) => n + 1);
    setShown((n) => n + 1);
    // The password is kept only for a refused Create account, Reset password (Story 4.11) or Set password (Story 5.3), so
    // it can be corrected; anything else drops it, every answer to the Password step's Log in included (Story 4.9).
    if (next.step !== 'signup' && next.step !== 'reset_password' && next.step !== 'set_password') setPassword('');
    if (next.step !== 'reset_password' && next.step !== 'set_password') setConfirm('');
    // Story 6.8b: Login's "Use a recovery code" keeps the email Login had typed, as Login keeps it coming back.
    if (
      next.step === 'login' ||
      next.step === 'signup' ||
      next.step === 'password' ||
      next.step === 'forgot_password' ||
      next.step === 'recovery_login'
    ) {
      const carried = next.data.email;
      setEmail((typed) => carried ?? typed);
    }
    // Story 6.5a: every answer to a code, right or wrong, empties the field, since each try is spent.
    setCode('');
    // Story 6.2: the codes stay only while their step does, and the saved box starts unticked.
    if (next.step !== 'recovery_codes') {
      setRecoveryCodes(null);
      setCodesSaved(false);
    }
    // Story 6.5b: the setup stays only while "Scan with your app" does, a wrong code's answer included.
    if (next.step !== 'enrolment_totp') setTotpSetup(null);
    // Story 6.9b: an email recovery link is kept only while its page is on screen; its answers have no action.
    if (!EMAIL_RECOVERY_LINK_STEPS.has(next.step)) recoveryToken.current = null;
    setEmailRecovered(false);
    // Story 4.8: the terms box starts unticked on a Signup reached from another step, or asking for other terms.
    if (next.step !== 'signup' || step.step !== 'signup' || step.data.termsUrl !== next.data.termsUrl) setTermsAccepted(false);
  }

  /** Story 4.8: the terms box ticked or not; ticking it clears a terms_required error, which no longer holds. */
  function onTermsChange(accepted: boolean) {
    setTermsAccepted(accepted);
    if (accepted && step.step === 'signup' && step.data.error === 'terms_required') {
      setStep({ ...step, data: { ...step.data, error: null } });
      setFailed(false);
    }
  }

  /** Sends one request for the step on screen, at most one at a time, and shows its answer. */
  async function send(request: () => Promise<Step>, busy: (on: boolean) => void = setPending): Promise<Step | null> {
    if (inFlight.current) return null;
    inFlight.current = true;
    const sentOn = shownCount.current;
    busy(true);
    const next = await request();
    busy(false);
    inFlight.current = false;
    if (shownCount.current !== sentOn) return null;
    show(next);
    return next;
  }

  function onContinue() {
    if (step.step !== 'login' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postIdentifier(stepVersion, email, csrfToken, step.data.tenant));
  }

  function onSignUp() {
    if (step.step !== 'login' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postSignupOpen(stepVersion, email, csrfToken, step.data.tenant));
  }

  /** Story 6.8b: Login's "Use a recovery code": the email-and-code screen, the email typed kept. */
  function onRecoveryLoginStart() {
    if (step.step !== 'login' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postRecoveryLoginStart(stepVersion, csrfToken, step.data.tenant));
  }

  /**
   * Story 6.8b: "Continue" at Login's "Use a recovery code". An empty code field, or a request already under way, sends nothing;
   * the server checks and normalizes the rest. The shared `code` field is emptied by `show` on every answer.
   */
  function onRecoveryLoginContinue() {
    if (step.step !== 'recovery_login' || step.csrfToken === null || inFlight.current || code.trim() === '') return;
    const { stepVersion, csrfToken } = step;
    const typed = code;
    void send(() => postRecoveryLogin(stepVersion, email, typed, csrfToken, step.data.tenant));
  }

  /** Story 6.8b: "Back to login" at Login's "Use a recovery code". */
  function onRecoveryLoginBack() {
    if (step.step !== 'recovery_login' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postRecoveryLoginBack(stepVersion, csrfToken, step.data.tenant));
  }

  /**
   * Story 6.9b: "No codes? Recover by email" at Login's "Use a recovery code": Forgot password with the email typed. No route
   * leads there from this step, so it follows the requests the page would make: Back to Login, then, with an email typed, Login's
   * Continue with it (the Password step) and "Forgot password?" (Forgot password, carrying the email). With no email typed it
   * stops at Login. One action: no other request starts until it ends, and any other answer on the way is shown as it is.
   */
  async function onRecoverByEmail() {
    if (step.step !== 'recovery_login' || step.csrfToken === null || !step.data.emailRecovery || inFlight.current) return;
    inFlight.current = true;
    const sentOn = shownCount.current;
    const typed = email;
    setPending(true);
    const finish = (next: Step) => {
      setPending(false);
      inFlight.current = false;
      if (shownCount.current === sentOn) show(next);
    };

    const login = await postRecoveryLoginBack(step.stepVersion, step.csrfToken, step.data.tenant);
    if (login.step !== 'login' || login.csrfToken === null || typed.trim() === '' || shownCount.current !== sentOn) {
      finish(login);
      return;
    }
    const passwordStep = await postIdentifier(login.stepVersion, typed, login.csrfToken, login.data.tenant);
    if (passwordStep.step !== 'password' || passwordStep.csrfToken === null || shownCount.current !== sentOn) {
      finish(passwordStep);
      return;
    }
    finish(await postResetOpen(passwordStep.stepVersion, passwordStep.csrfToken, passwordStep.data.tenant));
  }

  /** Story 6.9b: "Start recovery" on the offer link's page, posting the page's own link. */
  function onEmailRecoveryStart() {
    if (step.step !== 'email_recovery_offer' || step.csrfToken === null || recoveryToken.current === null) return;
    const { csrfToken } = step;
    const token = recoveryToken.current;
    void send(() => postEmailRecoveryStart(token, csrfToken, step.data.tenant));
  }

  /** Story 6.9b: "Cancel recovery" on the cancel link's page, posting the page's own link. */
  function onEmailRecoveryCancel() {
    if (step.step !== 'email_recovery_cancel' || step.csrfToken === null || recoveryToken.current === null) return;
    const { csrfToken } = step;
    const token = recoveryToken.current;
    void send(() => postEmailRecoveryCancel(token, csrfToken, step.data.tenant));
  }

  /**
   * Story 6.9b: "Create passkey" on the enrol link's page, as the Passkey offer's works: the browser's sheet opens at once with
   * the options fetched ahead, or after an options request, and the sheet and the create request are one action. A cancelled
   * sheet returns to the card with no error and sends nothing; any other failure shows the error, also sending nothing, and
   * the User can try again. The created Passkey is answered with the fresh Recovery Codes, kept in memory only and shown once.
   */
  async function onEmailRecoveryCreate() {
    if (step.step !== 'email_recovery_enrol' || step.csrfToken === null || recoveryToken.current === null || emailRecovered || inFlight.current) return;
    const token = recoveryToken.current;
    inFlight.current = true;
    const sentOn = shownCount.current;
    setPending(true);
    const finish = (next: Step) => {
      setPending(false);
      inFlight.current = false;
      if (shownCount.current === sentOn) show(next);
    };

    // No await before the sheet when options are ready: it must open within the click's user activation.
    const ready = prefetched.current;
    prefetched.current = null;
    const offered =
      ready !== null && ready.shown === sentOn && Date.now() - ready.at < PASSKEY_OPTIONS_LIFE_MS
        ? ready.offer
        : await postEmailRecoveryPasskeyOptions(token, step.csrfToken, step.data.tenant);
    if (offered.step !== 'email_recovery_enrol' || offered.data.options === null || offered.csrfToken === null) {
      finish(offered);
      return;
    }

    const card = (error: string | null): Step => ({ ...offered, data: { ...offered.data, options: null, error } });
    let credential: PasskeyCredential | null;
    try {
      credential = await createWithSheet(offered.data.options);
    } catch (error) {
      finish(card(isCancelled(error) ? null : 'passkey_failed'));
      return;
    }

    if (credential === null) {
      finish(card('passkey_failed'));
      return;
    }

    const created = await postEmailRecoveryPasskey(token, credential, offered.csrfToken, offered.data.tenant);
    if ('step' in created) {
      finish(created.step);
      return;
    }
    setPending(false);
    inFlight.current = false;
    if (shownCount.current !== sentOn) return;
    // The link is spent: the page keeps no copy. The codes are shown once, and never while the page is hidden.
    recoveryToken.current = null;
    setRecoveryCodes(pageHidden.current ? null : created.codes);
    setEmailRecovered(true);
    setFailed(false);
    setShown((n) => n + 1);
  }

  function onLogIn() {
    if (step.step !== 'signup' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postSignupBack(stepVersion, csrfToken, step.data.tenant));
  }

  function onCreate() {
    if (step.step !== 'signup' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    // Story 4.8: the terms unticked are refused here first, with the server's own error, and focus moves to the box. The
    // step keeps its life: nothing was asked of the server, which checks again whatever is sent.
    if (step.data.termsUrl !== null && !termsAccepted) {
      if (inFlight.current) return;
      setStep({ ...step, data: { ...step.data, error: 'terms_required', rules: [] } });
      setFailed(true);
      setShown((n) => n + 1);
      return;
    }
    void send(() => postSignup(stepVersion, email, password, termsAccepted, csrfToken, step.data.tenant));
  }

  function onPasswordLogIn() {
    if (step.step !== 'password' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postPassword(stepVersion, password, csrfToken, step.data.tenant));
  }

  function onEditIdentifier() {
    if (step.step !== 'password' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postPasswordBack(stepVersion, csrfToken, step.data.tenant));
  }

  /** Story 4.11: the Password step's "Forgot password?". */
  function onForgotPassword() {
    if (step.step !== 'password' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postResetOpen(stepVersion, csrfToken, step.data.tenant));
  }

  function onSendReset() {
    if (step.step !== 'forgot_password' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postReset(stepVersion, email, csrfToken, step.data.tenant));
  }

  /** "Back to login" from Forgot password or the reset confirmation. */
  function onResetBack() {
    if ((step.step !== 'forgot_password' && step.step !== 'link_sent') || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postResetBack(stepVersion, csrfToken, step.data.tenant));
  }

  /** Reset password's submit, and from Story 5.3 Set password's, each posting to its own path. */
  function onResetSubmit() {
    if ((step.step !== 'reset_password' && step.step !== 'set_password') || step.csrfToken === null || resetToken.current === null) return;
    const { csrfToken } = step;
    const token = resetToken.current;
    // A confirmation that doesn't match is refused here first, with the server's own error; the server checks again.
    if (password !== confirm) {
      if (inFlight.current) return;
      setStep({ ...step, data: { ...step.data, error: 'password_mismatch', rules: [] } });
      setFailed(true);
      setShown((n) => n + 1);
      return;
    }
    const complete = step.step === 'set_password' ? postSetupComplete : postResetComplete;
    void send(() => complete(token, password, confirm, csrfToken, step.data.tenant));
  }

  function onVerified() {
    if (step.step !== 'verify_email' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postVerifiedContinue(stepVersion, csrfToken, step.data.tenant));
  }

  async function onResend() {
    if (step.step !== 'verify_email' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    const next = await send(() => postResend(stepVersion, csrfToken, step.data.tenant), setResending);
    if (next?.step === 'verify_email' && next.data.resent) setSends((n) => n + 1);
  }

  function onSendNewLink() {
    if (step.step !== 'link_expired' || step.csrfToken === null || step.data.token === null) return;
    const { csrfToken } = step;
    const token = step.data.token;
    const reset = step.data.purpose === 'reset';
    void send(() => postNewLink(token, csrfToken, step.data.tenant, reset));
  }

  /** Story 4.13: "Log out", posting back the end-session request's own parameters. */
  function onLogOut() {
    if (step.step !== 'logout' || step.csrfToken === null) return;
    const { csrfToken } = step;
    void send(() => postLogout(step.data, csrfToken, step.data.tenant));
  }

  /**
   * "Stay signed in": nothing is asked of the server. The browser goes back to where it came from, or, opened with no
   * page before it, the confirmation says the User is still signed in and the page can be closed.
   */
  function onStay() {
    if (step.step !== 'logout' || inFlight.current) return;
    if (!goBack()) {
      setStayed(true);
      setShown((n) => n + 1);
    }
  }

  /**
   * Story 6.1: "Create passkey". The browser's sheet opens at once with the options fetched ahead, or, with none ready
   * yet, after an options request; the sheet and the create request are one action: Create stays pending, and no other
   * request starts, until it ends. A sheet the User or the browser cancelled returns to the card with no error and sends
   * nothing; any other failure of the sheet shows the error, also sending nothing.
   */
  async function onPasskeyCreate() {
    if (step.step !== 'passkey' || step.csrfToken === null || inFlight.current) return;
    inFlight.current = true;
    const sentOn = shownCount.current;
    setPending(true);
    const finish = (next: Step) => {
      setPending(false);
      inFlight.current = false;
      if (shownCount.current === sentOn) show(next);
    };

    // No await before the sheet when options are ready: it must open within the click's user activation.
    const ready = prefetched.current;
    prefetched.current = null;
    const offered =
      ready !== null && ready.shown === sentOn && Date.now() - ready.at < PASSKEY_OPTIONS_LIFE_MS
        ? ready.offer
        : await postPasskeyOptions(step.stepVersion, step.csrfToken, step.data.tenant);
    if (offered.step !== 'passkey' || offered.data.options === null || offered.csrfToken === null) {
      finish(offered);
      return;
    }

    // Story 6.5a: a Passkey the card required stays required, so "Not now" never appears after a cancel.
    const required = offered.data.required || step.data.required;
    const card = (error: string | null): Step => ({ ...offered, data: { ...offered.data, options: null, error, required } });
    let credential: PasskeyCredential | null;
    try {
      credential = await createWithSheet(offered.data.options);
    } catch (error) {
      finish(card(isCancelled(error) ? null : 'passkey_failed'));
      return;
    }

    if (credential === null) {
      finish(card('passkey_failed'));
      return;
    }

    finish(await postPasskey(offered.stepVersion, credential, offered.csrfToken, offered.data.tenant));
  }

  /**
   * Story 6.6: "Use security key", as "Create passkey" works: the browser's sheet opens at once with the options fetched ahead,
   * or after an options request, and the sheet and the registration are one action. A cancelled sheet returns to the card with
   * no error and sends nothing; the browser's excluded-credential answer shows "This key is already set up.", and any other
   * failure "That key didn't work. Try again.", each sending nothing.
   */
  async function onSecurityKeyUse() {
    if (step.step !== 'enrolment_security_key' || step.csrfToken === null || inFlight.current) return;
    inFlight.current = true;
    const sentOn = shownCount.current;
    setPending(true);
    const finish = (next: Step) => {
      setPending(false);
      inFlight.current = false;
      if (shownCount.current === sentOn) show(next);
    };

    // No await before the sheet when options are ready: it must open within the click's user activation.
    const ready = prefetched.current;
    prefetched.current = null;
    const offered =
      ready !== null && ready.shown === sentOn && Date.now() - ready.at < PASSKEY_OPTIONS_LIFE_MS
        ? ready.offer
        : await postEnrolmentSecurityKeyOptions(step.stepVersion, step.csrfToken, step.data.tenant);
    if (offered.step !== 'enrolment_security_key' || offered.data.options === null || offered.csrfToken === null) {
      finish(offered);
      return;
    }

    const card = (error: string | null): Step => ({ ...offered, data: { ...offered.data, options: null, error } });
    let credential: PasskeyCredential | null;
    try {
      credential = await createWithSheet(offered.data.options);
    } catch (error) {
      finish(card(isCancelled(error) ? null : isAlreadyRegistered(error) ? 'security_key_registered' : 'security_key_failed'));
      return;
    }

    if (credential === null) {
      finish(card('security_key_failed'));
      return;
    }

    finish(await postEnrolmentSecurityKey(offered.stepVersion, credential, offered.csrfToken, offered.data.tenant));
  }

  /**
   * Story 6.7b: "Use security key" or "Use passkey" at the MFA challenge, as "Use security key" works at enrolment: the browser's
   * sheet opens at once with the request options fetched ahead, or after an options request, listing only the User's credentials
   * of that kind, and the sheet and the assertion are one action. A cancelled sheet returns to the card with no error and sends
   * nothing; any other failure of the sheet shows the step's failed error, also sending nothing.
   */
  async function onMfaWebAuthnUse() {
    if ((step.step !== 'mfa_security_key' && step.step !== 'mfa_passkey') || step.csrfToken === null || inFlight.current) return;
    const shownStep = step.step;
    const kind = shownStep === 'mfa_security_key' ? 'security_key' : 'passkey';
    const failedError = shownStep === 'mfa_security_key' ? 'security_key_failed' : 'passkey_failed';
    inFlight.current = true;
    const sentOn = shownCount.current;
    setPending(true);
    const finish = (next: Step) => {
      setPending(false);
      inFlight.current = false;
      if (shownCount.current === sentOn) show(next);
    };

    // No await before the sheet when options are ready: it must open within the click's user activation.
    const ready = prefetched.current;
    prefetched.current = null;
    const offered =
      ready !== null && ready.shown === sentOn && Date.now() - ready.at < PASSKEY_OPTIONS_LIFE_MS
        ? ready.offer
        : await postMfaWebAuthnOptions(kind, step.stepVersion, step.csrfToken, step.data.tenant);
    if (offered.step !== shownStep || (offered.step !== 'mfa_security_key' && offered.step !== 'mfa_passkey') || offered.data.options === null || offered.csrfToken === null) {
      finish(offered);
      return;
    }

    const card = (error: string | null): Step => ({ ...offered, data: { ...offered.data, options: null, error } });
    let credential: PasskeyAssertion | null;
    try {
      credential = await getWithSheet(offered.data.options, new AbortController().signal);
    } catch (error) {
      finish(card(isCancelled(error) ? null : failedError));
      return;
    }

    if (credential === null) {
      finish(card(failedError));
      return;
    }

    finish(await postMfaWebAuthn(kind, offered.stepVersion, credential, offered.csrfToken, offered.data.tenant));
  }

  /** Story 6.3: ends a Passkey sign-in begun on the card shown at `sentOn`, showing its answer unless a newer step replaced it. */
  function endPasskey(sentOn: number, next: Step) {
    setPending(false);
    setPasskeyPending(false);
    inFlight.current = false;
    if (shownCount.current === sentOn) show(next);
  }

  /**
   * Story 6.3: Login again after a sheet that sent nothing, with `error` or none. Nothing consumed its challenge, so it keeps
   * the options fetched at `at`, and no new request is made. The typed email stays.
   */
  function loginCard(login: LoginStep, at: number, error: string | null): Step {
    keptOptionsAt.current = at;
    return { ...login, data: { ...login.data, email: null, error } };
  }

  /**
   * Story 6.3: a Passkey sign-in's end: the assertion the browser gives is posted, and the answer shown. A sheet the User or
   * the browser cancelled returns to the card with no error and sends nothing; any other failure of the sheet shows the error,
   * also sending nothing.
   */
  async function signInWith(login: LoginStep, at: number, sentOn: number, assertion: Promise<PasskeyAssertion | null>) {
    let credential: PasskeyAssertion | null;
    try {
      credential = await assertion;
    } catch (error) {
      endPasskey(sentOn, loginCard(login, at, isCancelled(error) ? null : 'passkey_failed'));
      return;
    }
    if (credential === null || login.csrfToken === null) {
      endPasskey(sentOn, loginCard(login, at, 'passkey_failed'));
      return;
    }
    endPasskey(sentOn, await postPasskeySignIn(login.stepVersion, credential, login.csrfToken, login.data.tenant));
  }

  /**
   * Story 6.3: "Sign in with a passkey". The pending autofill request is aborted, and the browser's sheet opens at once with
   * the options fetched as Login showed, or, with none ready yet, after an options request. Sheet and sign-in are one action:
   * the button stays pending, and no other request starts, until it ends.
   */
  function onPasskeySignIn() {
    if (step.step !== 'login' || step.csrfToken === null || inFlight.current) return;
    inFlight.current = true;
    const sentOn = shownCount.current;
    setPending(true);
    setPasskeyPending(true);
    passkeyAbort.current?.abort();
    passkeyAbort.current = null;

    const open = (login: LoginStep, at: number) => {
      const controller = new AbortController();
      passkeyAbort.current = controller;
      // No await before navigator.credentials.get: it must run within the click's user activation (Safari).
      void signInWith(login, at, sentOn, getWithSheet(login.data.passkeyOptions!, controller.signal));
    };

    const ready = signinOptions.current;
    signinOptions.current = null;
    if (ready !== null && ready.shown === sentOn && Date.now() - ready.at < PASSKEY_OPTIONS_LIFE_MS) {
      open(ready.login, ready.at);
      return;
    }
    void postPasskeySignInOptions(step.stepVersion, step.csrfToken, step.data.tenant).then((login) => {
      if (login.step !== 'login' || login.data.passkeyOptions === null || login.csrfToken === null) endPasskey(sentOn, login);
      else if (shownCount.current !== sentOn) endPasskey(sentOn, login);
      else open(login, Date.now());
    });
  }

  /** Story 6.1: the Passkey offer's "Not now"; from Story 6.5a never for a required Passkey, which has none. */
  function onPasskeySkip() {
    if (step.step !== 'passkey' || step.csrfToken === null || step.data.required) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postPasskeySkip(stepVersion, csrfToken, step.data.tenant));
  }

  /** Story 6.2: the saved box ticked or not; ticking it clears the unticked message, which no longer holds. */
  function onCodesSavedChange(saved: boolean) {
    setCodesSaved(saved);
    if (saved && step.step === 'recovery_codes' && step.data.error !== null) {
      setStep({ ...step, data: { ...step.data, error: null } });
      setFailed(false);
    }
  }

  /** Story 6.2: "Download .txt"; from Story 6.9b also for the codes after an email recovery's new Passkey. */
  function onCodesDownload() {
    if ((step.step !== 'recovery_codes' && !(step.step === 'email_recovery_enrol' && emailRecovered)) || recoveryCodes === null) return;
    downloadRecoveryCodes(step.data.tenant, recoveryCodes);
  }

  /** Story 6.2: Continue. Unticked, the message shows and nothing is sent; the server checks again whatever is sent. */
  function onCodesContinue() {
    if (step.step !== 'recovery_codes' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    if (!codesSaved) {
      if (inFlight.current) return;
      setStep({ ...step, data: { ...step.data, error: 'recovery_codes_unsaved' } });
      setFailed(true);
      setShown((n) => n + 1);
      return;
    }
    void send(() => postRecoveryCodesConfirm(stepVersion, true, csrfToken, step.data.tenant));
  }

  /** Story 6.5a: the enrolment email check's Continue. An empty field sends nothing: each try spends a limited attempt. */
  function onCodeContinue() {
    if (step.step !== 'enrolment_code' || step.csrfToken === null || code === '') return;
    const { stepVersion, csrfToken } = step;
    const typed = code;
    void send(() => postEnrolmentCode(stepVersion, typed, csrfToken, step.data.tenant));
  }

  /** Story 6.5a: "Send a new code"; its countdown starts again only when the answer says a code was sent. */
  async function onCodeResend() {
    if (step.step !== 'enrolment_code' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    const next = await send(() => postEnrolmentCodeResend(stepVersion, csrfToken, step.data.tenant), setResending);
    if (next?.step === 'enrolment_code' && next.data.resent) setSends((n) => n + 1);
  }

  /** Story 6.5b: "Verify & continue" at "Scan with your app". An empty field, or no setup on screen, sends nothing. */
  function onTotpVerify() {
    if (step.step !== 'enrolment_totp' || step.csrfToken === null || code === '' || totpSetup === null) return;
    const { stepVersion, csrfToken } = step;
    const typed = code;
    void send(() => postEnrolmentTotpConfirm(stepVersion, typed, csrfToken, step.data.tenant));
  }

  /** Story 6.7a: "Verify" at "Enter your code", the authenticator app challenge. An empty field sends nothing. */
  function onMfaTotpVerify() {
    if (step.step !== 'mfa_totp' || step.csrfToken === null || code === '') return;
    const { stepVersion, csrfToken } = step;
    const typed = code;
    void send(() => postMfaTotp(stepVersion, typed, csrfToken, step.data.tenant));
  }

  /**
   * Story 6.8a: "Verify" at "Use a recovery code". An empty field, or a request already under way, sends nothing; the server
   * normalizes the rest. The shared `code` field is emptied by `show` on every answer, so it starts empty on entering the step,
   * after a refused code, and on leaving it.
   */
  function onMfaRecoveryCodeVerify() {
    if (step.step !== 'mfa_recovery_code' || step.csrfToken === null || inFlight.current || code.trim() === '') return;
    const { stepVersion, csrfToken } = step;
    const typed = code;
    void send(() => postMfaRecoveryCode(stepVersion, typed, csrfToken, step.data.tenant));
  }

  /** Story 6.7b: "Try another method" at an MFA challenge: "Choose another method". Story 6.8a: and at "Use a recovery code". */
  function onMfaTryAnother() {
    if (
      (step.step !== 'mfa_totp' && step.step !== 'mfa_security_key' && step.step !== 'mfa_passkey' && step.step !== 'mfa_recovery_code') ||
      step.csrfToken === null ||
      inFlight.current
    )
      return;
    const { stepVersion, csrfToken } = step;
    void send(() => postMfaChoose(stepVersion, null, csrfToken, step.data.tenant));
  }

  /** Story 6.7b: a row at "Choose another method": that method's challenge. */
  function onMfaChoose(method: MfaMethod) {
    if (step.step !== 'mfa_choice' || step.csrfToken === null || inFlight.current) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postMfaChoose(stepVersion, method, csrfToken, step.data.tenant));
  }

  /** Story 6.5a: a Factor choice's row. */
  function onChooseMethod(method: EnrolmentMethod) {
    if (step.step !== 'enrolment_choice' || step.csrfToken === null) return;
    const { stepVersion, csrfToken } = step;
    void send(() => postEnrolmentChoose(stepVersion, method, csrfToken, step.data.tenant));
  }

  async function onKeepGoing() {
    if (!LIVE_STEPS.has(step.step) || step.csrfToken === null || extending.current) return;
    extending.current = true;
    const extended = step;
    const next = await postExtend(step.csrfToken, step.data.tenant);
    extending.current = false;
    setWarning(false);
    if (next.step === extended.step && next.stepVersion === extended.stepVersion) {
      // The same step with a new life: refresh only its life and token, and only while the page still shows that
      // version, so an answer that arrives after another request showed a newer step never overwrites it.
      setStep((current) =>
        current.step === next.step && current.stepVersion === next.stepVersion
          ? { ...current, expiresInSeconds: next.expiresInSeconds, csrfToken: next.csrfToken }
          : current,
      );
      setLife((n) => n + 1);
      return;
    }
    show(next);
  }

  const controls = {
    email,
    onEmailChange: setEmail,
    password,
    onPasswordChange: setPassword,
    confirm,
    onConfirmChange: setConfirm,
    onForgotPassword,
    onSendReset,
    onResetBack,
    onResetSubmit,
    onContinue,
    onSignUp,
    onLogIn,
    onCreate,
    onPasswordLogIn,
    onEditIdentifier,
    termsAccepted,
    onTermsChange,
    onVerified,
    onResend: () => void onResend(),
    onSendNewLink,
    onLogOut,
    onStay,
    onPasskeyCreate: () => void onPasskeyCreate(),
    onPasskeySignIn: PASSKEYS_SUPPORTED ? onPasskeySignIn : undefined,
    passkeyPending,
    onPasskeySkip,
    recoveryCodes,
    codesSaved,
    onCodesSavedChange,
    onCodesDownload,
    onCodesContinue,
    code,
    onCodeChange: setCode,
    onCodeContinue,
    onCodeResend: () => void onCodeResend(),
    onChooseMethod,
    totpSetup,
    onTotpVerify,
    onMfaTotpVerify,
    onMfaRecoveryCodeVerify,
    onRecoveryLoginStart,
    onRecoveryLoginContinue,
    onRecoveryLoginBack,
    onRecoverByEmail: () => void onRecoverByEmail(),
    onEmailRecoveryStart,
    onEmailRecoveryCancel,
    onEmailRecoveryCreate: PASSKEYS_SUPPORTED ? () => void onEmailRecoveryCreate() : undefined,
    emailRecovered,
    onMfaTryAnother,
    onMfaChoose,
    onMfaWebAuthnUse: () => void onMfaWebAuthnUse(),
    onSecurityKeyUse: () => void onSecurityKeyUse(),
    stayed,
    pending,
    resending,
    sends,
  };

  return (
    <>
      <StepScreen step={step} controls={controls} failed={failed} shown={shown} />
      <AlertDialog
        open={warning}
        title={messages.expiryWarningTitle}
        actionLabel={messages.keepGoing}
        onAction={onKeepGoing}
        onClose={() => setWarning(false)}
        data-testid="expiry-warning"
      >
        {messages.expiryWarningBody}
      </AlertDialog>
    </>
  );
}
