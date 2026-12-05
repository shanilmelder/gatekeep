import { AlertDialog, useMessages } from '@gatekeep/ui/hosted';
import { useEffect, useRef, useState } from 'react';
import {
  postExtend,
  postIdentifier,
  postLogout,
  postNewLink,
  postPasskey,
  postPasskeyOptions,
  postPasskeySkip,
  postPassword,
  postPasswordBack,
  postRecoveryCodesConfirm,
  postRecoveryCodesReveal,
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
} from './api';
import { useExpiry } from './expiry';
import { LOGIN_PATH, forgetQuery, go, goBack, leaveForApplication, queryToken } from './navigate';
import { downloadRecoveryCodes, onPageLifecycle } from './recoveryCodes';
import { invalidStep, type Step } from './step';
import { StepScreen, isFailed } from './StepScreen';
import { createWithSheet, isCancelled, type PasskeyCredential } from './webauthn';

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
]);

/**
 * Story 6.1: how long options fetched ahead stay usable: under the server's 5-minute challenge life, so a stale challenge is
 * never sent to the browser's sheet.
 */
const PASSKEY_OPTIONS_LIFE_MS = 4 * 60 * 1000;

/** The email a step carries, as its field starts. */
function emailOf(step: Step): string {
  return step.step === 'login' || step.step === 'signup' || step.step === 'password' || step.step === 'forgot_password' ? (step.data.email ?? '') : '';
}

/**
 * Hosted Login's page (Stories 4.1, 4.2, 4.7, 4.9, 4.11, 4.13, 5.3 and 6.1). It shows the step the server sent and follows the next one each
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
 * message and sends nothing.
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
  // Story 6.2: the Recovery Codes, in memory only, and whether the saved box is ticked.
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [codesSaved, setCodesSaved] = useState(false);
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
  // since every create consumes the challenge. An answer for a card since replaced is dropped.
  useEffect(() => {
    prefetched.current = null;
    if (step.step !== 'passkey' || step.csrfToken === null || step.data.options !== null) return;
    const forShown = shownCount.current;
    let current = true;
    void postPasskeyOptions(step.stepVersion, step.csrfToken, step.data.tenant).then((offer) => {
      if (current && shownCount.current === forShown && offer.step === 'passkey' && offer.data.options !== null && offer.csrfToken !== null)
        prefetched.current = { shown: forShown, at: Date.now(), offer };
    });
    return () => {
      current = false;
    };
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

  // Story 6.2: the codes never outlive the page: hidden for good or put in the back-forward cache, they are dropped, and a
  // page restored from that cache asks for them again.
  useEffect(
    () =>
      onPageLifecycle(
        () => {
          pageHidden.current = true;
          setRecoveryCodes(null);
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
    if (initial.step === 'email_verified' || initial.step === 'link_expired' || initial.step === 'reset_password' || initial.step === 'set_password') forgetQuery();
  }, [initial]);

  /** A step the server answered with: shown, its life counted afresh, and focus moved to it. */
  function show(next: Step) {
    shownCount.current += 1;
    setStep(next);
    setFailed(isFailed(next));
    setWarning(false);
    setLife((n) => n + 1);
    setShown((n) => n + 1);
    // The password is kept only for a refused Create account, Reset password (Story 4.11) or Set password (Story 5.3), so
    // it can be corrected; anything else drops it, every answer to the Password step's Log in included (Story 4.9).
    if (next.step !== 'signup' && next.step !== 'reset_password' && next.step !== 'set_password') setPassword('');
    if (next.step !== 'reset_password' && next.step !== 'set_password') setConfirm('');
    if (next.step === 'login' || next.step === 'signup' || next.step === 'password' || next.step === 'forgot_password') {
      const carried = next.data.email;
      setEmail((typed) => carried ?? typed);
    }
    // Story 6.2: the codes stay only while their step does, and the saved box starts unticked.
    if (next.step !== 'recovery_codes') {
      setRecoveryCodes(null);
      setCodesSaved(false);
    }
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

    finish(await postPasskey(offered.stepVersion, credential, offered.csrfToken, offered.data.tenant));
  }

  /** Story 6.1: the Passkey offer's "Not now". */
  function onPasskeySkip() {
    if (step.step !== 'passkey' || step.csrfToken === null) return;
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

  /** Story 6.2: "Download .txt". */
  function onCodesDownload() {
    if (step.step !== 'recovery_codes' || recoveryCodes === null) return;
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
    onPasskeySkip,
    recoveryCodes,
    codesSaved,
    onCodesSavedChange,
    onCodesDownload,
    onCodesContinue,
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
