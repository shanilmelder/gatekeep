import { HostedPage, PASSWORD_MAX_LENGTH, formatMessage, useMessages, type Messages } from '@gatekeep/ui/hosted';
import {
  BlockedAccountScreen,
  EmailRecoveryCancelScreen,
  EmailRecoveryCancelledScreen,
  EmailRecoveryDoneScreen,
  EmailRecoveryEnrolScreen,
  EmailRecoveryOfferScreen,
  EmailRecoveryWaitingScreen,
  EmailVerifiedScreen,
  EnrolmentChoiceScreen,
  EnrolmentCodeScreen,
  EnrolmentSecurityKeyScreen,
  EnrolmentTotpScreen,
  ForgotPasswordScreen,
  GenericErrorScreen,
  LinkExpiredScreen,
  LinkSentScreen,
  LoggedOutScreen,
  LoginScreen,
  LogoutScreen,
  MfaChoiceScreen,
  MfaPasskeyScreen,
  MfaRecoveryCodeScreen,
  MfaSecurityKeyScreen,
  MfaTotpScreen,
  StillSignedInScreen,
  PasswordChangedScreen,
  PasskeyOfferScreen,
  PasswordScreen,
  RecoveryCodesScreen,
  RecoveryLoginScreen,
  ResetPasswordScreen,
  SignupScreen,
  VerifyEmailScreen,
} from '@gatekeep/hosted-screens';
import { useEffect, useLayoutEffect, type ReactNode } from 'react';
import { LOGIN_PATH } from './navigate';
import type { TotpSetup } from './api';
import type { EnrolmentMethod, MfaMethod, Step } from './step';

/** The Tenant theme scope: the server's theme stylesheet sets its tokens under [data-gk-theme]. */
export const THEME = 'tenant';

/** Login's and Signup's email field error text, by the code the server sends it as. */
const FIELD_ERRORS: Readonly<Record<string, keyof Messages>> = { email_invalid: 'emailInvalid' };

/** A refused password's rule sentences (Story 4.7), by the rule codes the server names. */
const RULE_ERRORS: Readonly<Record<string, keyof Messages>> = {
  length: 'passwordErrorLength',
  too_long: 'passwordErrorTooLong',
  classes: 'passwordErrorClasses',
  repeats: 'passwordErrorRepeats',
  dictionary: 'passwordErrorDictionary',
  personal_data: 'passwordErrorPersonalData',
  history: 'passwordErrorHistory',
};

/**
 * Each step's screen heading, for the page title. A redirect shows no screen, and keeps Login's. Story 6.9b: an enrol link's
 * page after its new Passkey shows the fresh codes while it holds them, else that the Passkey was created.
 */
function heading(step: Step, messages: Readonly<Messages>, stayed = false, recovered: readonly string[] | null | false = false): string {
  switch (step.step) {
    case 'generic_error':
      return messages.genericErrorTitle;
    case 'login':
    case 'redirect':
      return messages.loginTitle;
    case 'signup':
      return messages.signupTitle;
    case 'password':
      return messages.passwordTitle;
    case 'verify_email':
      return messages.verifyEmailTitle;
    case 'email_verified':
      return messages.emailVerifiedTitle;
    case 'link_expired':
      return messages.linkExpiredTitle;
    case 'link_sent':
      return messages.linkSentTitle;
    case 'forgot_password':
      return messages.forgotPasswordTitle;
    case 'reset_password':
      return messages.resetPasswordTitle;
    case 'set_password':
      return messages.setPasswordTitle;
    case 'password_changed':
      return step.data.setup ? messages.passwordSetTitle : messages.passwordChangedTitle;
    case 'logout':
      if (stayed) return messages.stillSignedInTitle;
      return formatMessage(messages.logoutTitle, { tenant: step.data.tenant });
    case 'logged_out':
      return messages.loggedOutTitle;
    case 'blocked':
      return messages.blockedTitle;
    case 'passkey':
      return messages.passkeyOfferTitle;
    case 'recovery_codes':
      return messages.recoveryCodesTitle;
    case 'enrolment_code':
      return messages.enrolmentCodeTitle;
    case 'enrolment_choice':
      return messages.enrolmentChoiceTitle;
    case 'enrolment_totp':
      return messages.enrolmentTotpTitle;
    case 'enrolment_security_key':
      return messages.enrolmentSecurityKeyTitle;
    case 'mfa_totp':
      return messages.mfaTotpTitle;
    case 'mfa_security_key':
      return messages.mfaSecurityKeyTitle;
    case 'mfa_passkey':
      return messages.mfaPasskeyTitle;
    case 'mfa_choice':
      return messages.mfaChoiceTitle;
    case 'mfa_recovery_code':
      return messages.mfaRecoveryCodeTitle;
    case 'recovery_login':
      return messages.recoveryLoginTitle;
    case 'email_recovery_offer':
      return messages.emailRecoveryOfferTitle;
    case 'email_recovery_waiting':
      return messages.emailRecoveryWaitingTitle;
    case 'email_recovery_cancel':
      return messages.emailRecoveryCancelTitle;
    case 'email_recovery_cancelled':
      return messages.emailRecoveryCancelledTitle;
    case 'email_recovery_enrol':
      if (recovered === false) return messages.emailRecoveryEnrolTitle;
      return recovered === null ? messages.emailRecoveryDone : messages.recoveryCodesTitle;
  }
}

/** Story 6.5a: the enrolment email check's error text, by the code the server sends and the attempts it names. */
function enrolmentCodeError(error: string | null, attemptsLeft: number | null, messages: Readonly<Messages>): string | undefined {
  switch (error) {
    case 'code_incorrect':
      return attemptsLeft === 1 ? messages.enrolmentCodeIncorrectOne : formatMessage(messages.enrolmentCodeIncorrect, { count: attemptsLeft ?? 0 });
    case 'code_expired':
      return messages.enrolmentCodeExpired;
    case 'code_attempts_exhausted':
      return messages.enrolmentCodeExhausted;
    default:
      return undefined;
  }
}

/** What the screens need from the page: the email and password it carries, and each step's actions. */
export interface StepControls {
  email: string;
  onEmailChange: (email: string) => void;
  password: string;
  onPasswordChange: (password: string) => void;
  /** Login's Continue. */
  onContinue: () => void;
  /** Login's "Sign up". */
  onSignUp: () => void;
  /** Story 6.8b: Login's "Use a recovery code", shown only where `onPasskeySignIn` is, since a recovery ends in a new Passkey. */
  onRecoveryLoginStart: () => void;
  /** Story 6.8b: "Use a recovery code"'s "Continue" at Login, the email being `email` and the code field `code`. */
  onRecoveryLoginContinue: () => void;
  /** Story 6.8b: "Back to login" at Login's "Use a recovery code". */
  onRecoveryLoginBack: () => void;
  /** Story 6.9b: "No codes? Recover by email" at Login's "Use a recovery code", shown only where the step allows it. */
  onRecoverByEmail: () => void;
  /** Story 6.9b: "Start recovery" on the offer link's page, and "Cancel recovery" on the cancel link's. */
  onEmailRecoveryStart: () => void;
  onEmailRecoveryCancel: () => void;
  /**
   * Story 6.9b: "Create passkey" on the enrol link's page, which opens the browser's sheet, or undefined where this browser has
   * no WebAuthn; and whether the new Passkey was created, after which the page shows the fresh codes (`recoveryCodes`, while
   * held) in place of the card.
   */
  onEmailRecoveryCreate: (() => void) | undefined;
  emailRecovered: boolean;
  /** Signup's "Log in". */
  onLogIn: () => void;
  /** Signup's Create account. */
  onCreate: () => void;
  /** Story 4.9: the Password step's Log in. */
  onPasswordLogIn: () => void;
  /** The Password step's identifier chip "Edit". */
  onEditIdentifier: () => void;
  /** Story 4.11: Reset password's confirmation, and its change. */
  confirm: string;
  onConfirmChange: (confirm: string) => void;
  /** The Password step's "Forgot password?". */
  onForgotPassword: () => void;
  /** Forgot password's "Send reset link". */
  onSendReset: () => void;
  /** "Back to login" from Forgot password or its confirmation. */
  onResetBack: () => void;
  /** Reset password's submit, and Set password's (Story 5.3). */
  onResetSubmit: () => void;
  /** Story 4.8: whether Signup's terms checkbox is ticked, and its change. */
  termsAccepted: boolean;
  onTermsChange: (accepted: boolean) => void;
  /** Email verification required's "I've verified — continue". */
  onVerified: () => void;
  /** Email verification required's "Resend email". */
  onResend: () => void;
  /** Link expired's "Send a new link". */
  onSendNewLink: () => void;
  /** Story 4.13: the logout confirmation's "Log out", and its "Stay signed in". */
  onLogOut: () => void;
  onStay: () => void;
  /**
   * Story 6.3: Login's "Sign in with a passkey", which opens the browser's sheet, or undefined where this browser has no
   * WebAuthn; and whether a Passkey sign-in, from the button or autofill, is under way.
   */
  onPasskeySignIn: (() => void) | undefined;
  passkeyPending: boolean;
  /** Story 6.1: the Passkey offer's "Create passkey", which opens the browser's sheet, and its "Not now". */
  onPasskeyCreate: () => void;
  onPasskeySkip: () => void;
  /**
   * Story 6.2: the Recovery Codes, in memory only, or null until fetched; whether the saved box is ticked, and its change;
   * "Download .txt"; and Continue.
   */
  recoveryCodes: readonly string[] | null;
  codesSaved: boolean;
  onCodesSavedChange: (saved: boolean) => void;
  onCodesDownload: () => void;
  onCodesContinue: () => void;
  /**
   * Story 6.5a: the enrolment email check's code, held without whitespace, and its change; its Continue and "Send a new
   * code"; and the Factor choice's row.
   */
  code: string;
  onCodeChange: (code: string) => void;
  onCodeContinue: () => void;
  onCodeResend: () => void;
  onChooseMethod: (method: EnrolmentMethod) => void;
  /** Story 6.5b: "Scan with your app"'s setup, or null until it arrives, and its "Verify & continue". */
  totpSetup: TotpSetup | null;
  onTotpVerify: () => void;
  /** Story 6.7a: "Enter your code"'s "Verify", the authenticator app challenge after the password. */
  onMfaTotpVerify: () => void;
  /** Story 6.8a: "Use a recovery code"'s "Verify", the code field being `code`. */
  onMfaRecoveryCodeVerify: () => void;
  /**
   * Story 6.7b: "Try another method" at an MFA challenge, a row at "Choose another method", and "Use security key" or "Use
   * passkey" at the security key and Passkey challenges, which opens the browser's sheet.
   */
  onMfaTryAnother: () => void;
  onMfaChoose: (method: MfaMethod) => void;
  onMfaWebAuthnUse: () => void;
  /** Story 6.6: "Use your security key"'s "Use security key", which opens the browser's sheet. */
  onSecurityKeyUse: () => void;
  /** "Stay signed in" with no page to go back to: the confirmation becomes "You're still signed in.". */
  stayed: boolean;
  pending: boolean;
  resending: boolean;
  /** How many times the email was sent again on this page. */
  sends: number;
}

/** The field error's text for a known code; the readers admit only known codes, so nothing else is shown. */
function fieldError(code: string | null, messages: Readonly<Messages>): string | undefined {
  return code !== null && Object.hasOwn(FIELD_ERRORS, code) ? messages[FIELD_ERRORS[code]!] : undefined;
}

/** A refused password's rule sentences (Stories 4.7 and 4.11), or undefined when the error isn't a rule refusal. */
function ruleErrors(error: string | null, rules: readonly string[], minLength: number, messages: Readonly<Messages>): string[] | undefined {
  return error === 'password_rule'
    ? rules.filter((rule) => Object.hasOwn(RULE_ERRORS, rule)).map((rule) =>
        formatMessage(messages[RULE_ERRORS[rule]!], { count: minLength, max: PASSWORD_MAX_LENGTH }),
      )
    : undefined;
}

function screen(step: Step, controls: StepControls, messages: Readonly<Messages>): ReactNode {
  switch (step.step) {
    case 'generic_error':
      return <GenericErrorScreen tenant={{ name: step.data.tenant }} code={step.data.code} traceId={step.data.traceId} />;
    case 'login':
      return (
        <LoginScreen
          tenant={{ name: step.data.tenant }}
          email={controls.email}
          onEmailChange={controls.onEmailChange}
          onContinue={controls.onContinue}
          error={fieldError(step.data.error, messages)}
          pending={controls.pending && !controls.passkeyPending}
          signupEnabled={step.data.signupEnabled}
          onSignUp={controls.onSignUp}
          onRecoveryCode={controls.onPasskeySignIn ? controls.onRecoveryLoginStart : undefined}
          onPasskey={controls.onPasskeySignIn}
          passkeyPending={controls.passkeyPending}
          passkeyError={step.data.error === 'passkey_failed' ? messages.passkeyOfferFailed : undefined}
        />
      );
    case 'signup': {
      const { policy, rules, error } = step.data;
      const passwordErrors = ruleErrors(error, rules, policy.minLength, messages);
      return (
        <SignupScreen
          tenant={{ name: step.data.tenant }}
          email={controls.email}
          onEmailChange={controls.onEmailChange}
          password={controls.password}
          onPasswordChange={controls.onPasswordChange}
          minLength={policy.minLength}
          strength={policy.strength}
          onCreate={controls.onCreate}
          onLogIn={controls.onLogIn}
          emailError={fieldError(error, messages)}
          passwordErrors={passwordErrors}
          termsUrl={step.data.termsUrl}
          termsAccepted={controls.termsAccepted}
          onTermsChange={controls.onTermsChange}
          termsError={error === 'terms_required' ? messages.signupTermsRequired : undefined}
          pending={controls.pending}
        />
      );
    }
    case 'password':
      return (
        <PasswordScreen
          tenant={{ name: step.data.tenant }}
          email={step.data.email ?? controls.email}
          password={controls.password}
          onPasswordChange={controls.onPasswordChange}
          onLogIn={controls.onPasswordLogIn}
          onEdit={controls.onEditIdentifier}
          onForgotPassword={controls.onForgotPassword}
          error={step.data.error === 'incorrect' ? messages.passwordIncorrect : undefined}
          pending={controls.pending}
        />
      );
    case 'verify_email':
      return (
        <VerifyEmailScreen
          tenant={{ name: step.data.tenant }}
          email={step.data.email}
          onContinue={controls.onVerified}
          onResend={controls.onResend}
          error={step.data.error === 'not_verified_yet' ? messages.verifyEmailNotYet : undefined}
          resent={step.data.resent}
          sends={controls.sends}
          pending={controls.pending}
          resending={controls.resending}
        />
      );
    case 'email_verified':
      return (
        <EmailVerifiedScreen
          tenant={{ name: step.data.tenant }}
          continueHref={step.data.continueTo === 'app' && step.data.location !== null ? step.data.location : undefined}
        />
      );
    case 'link_expired':
      return (
        <LinkExpiredScreen
          tenant={{ name: step.data.tenant }}
          onSendNewLink={step.data.token === null ? undefined : controls.onSendNewLink}
          pending={controls.pending}
        />
      );
    case 'link_sent':
      return (
        <LinkSentScreen
          tenant={{ name: step.data.tenant }}
          onBack={step.data.back ? controls.onResetBack : undefined}
          pending={controls.pending}
        />
      );
    case 'recovery_login':
      return (
        <RecoveryLoginScreen
          tenant={{ name: step.data.tenant }}
          email={controls.email}
          onEmailChange={controls.onEmailChange}
          code={controls.code}
          onCodeChange={controls.onCodeChange}
          onContinue={controls.onRecoveryLoginContinue}
          onBack={controls.onRecoveryLoginBack}
          onRecoverByEmail={step.data.emailRecovery ? controls.onRecoverByEmail : undefined}
          error={step.data.error === 'recovery_code_invalid' ? messages.mfaRecoveryCodeInvalid : undefined}
          pending={controls.pending}
        />
      );
    case 'email_recovery_offer':
      return <EmailRecoveryOfferScreen tenant={{ name: step.data.tenant }} onStart={controls.onEmailRecoveryStart} pending={controls.pending} />;
    case 'email_recovery_waiting':
      // No action: the enrol link comes by email once the delay has passed.
      return <EmailRecoveryWaitingScreen tenant={{ name: step.data.tenant }} />;
    case 'email_recovery_cancel':
      return <EmailRecoveryCancelScreen tenant={{ name: step.data.tenant }} onCancel={controls.onEmailRecoveryCancel} pending={controls.pending} />;
    case 'email_recovery_cancelled':
      return <EmailRecoveryCancelledScreen tenant={{ name: step.data.tenant }} />;
    case 'email_recovery_enrol':
      if (controls.emailRecovered) {
        return <EmailRecoveryDoneScreen tenant={{ name: step.data.tenant }} codes={controls.recoveryCodes} onDownload={controls.onCodesDownload} />;
      }
      return (
        <EmailRecoveryEnrolScreen
          tenant={{ name: step.data.tenant }}
          onCreate={controls.onEmailRecoveryCreate}
          error={step.data.error === 'passkey_failed' ? messages.passkeyOfferFailed : undefined}
          pending={controls.pending}
        />
      );
    case 'forgot_password':
      return (
        <ForgotPasswordScreen
          tenant={{ name: step.data.tenant }}
          email={controls.email}
          onEmailChange={controls.onEmailChange}
          onSend={controls.onSendReset}
          onBack={controls.onResetBack}
          error={fieldError(step.data.error, messages)}
          pending={controls.pending}
        />
      );
    case 'reset_password':
    case 'set_password': {
      // Story 5.3: a setup link's Set password is Reset password with its own copy and the User's email shown.
      const { policy, rules, error } = step.data;
      return (
        <ResetPasswordScreen
          variant={step.step === 'set_password' ? 'setup' : 'reset'}
          tenant={{ name: step.data.tenant }}
          email={step.data.email ?? undefined}
          password={controls.password}
          onPasswordChange={controls.onPasswordChange}
          confirm={controls.confirm}
          onConfirmChange={controls.onConfirmChange}
          minLength={policy.minLength}
          strength={policy.strength}
          onSubmit={controls.onResetSubmit}
          passwordErrors={ruleErrors(error, rules, policy.minLength, messages)}
          confirmError={error === 'password_mismatch' ? messages.resetPasswordMismatch : undefined}
          pending={controls.pending}
        />
      );
    }
    case 'password_changed':
      return (
        <PasswordChangedScreen
          variant={step.data.setup ? 'setup' : 'reset'}
          tenant={{ name: step.data.tenant }}
          logInHref={step.data.continueTo === 'login' ? LOGIN_PATH : undefined}
        />
      );
    case 'logout':
      if (controls.stayed) return <StillSignedInScreen tenant={{ name: step.data.tenant }} />;
      return <LogoutScreen tenant={{ name: step.data.tenant }} onLogOut={controls.onLogOut} onStay={controls.onStay} pending={controls.pending} />;
    case 'logged_out':
      // Story 4.13: with a redirect the page is leaving for the Application by a top-level GET: nothing to show meanwhile.
      return step.data.redirectTo === null ? <LoggedOutScreen tenant={{ name: step.data.tenant }} /> : null;
    case 'blocked':
      // Story 5.4: no action; only the Tenant's Admin can unblock the User.
      return <BlockedAccountScreen tenant={{ name: step.data.tenant }} />;
    case 'passkey':
      return (
        <PasskeyOfferScreen
          tenant={{ name: step.data.tenant }}
          onCreate={controls.onPasskeyCreate}
          onNotNow={controls.onPasskeySkip}
          required={step.data.required}
          error={step.data.error === 'passkey_failed' ? messages.passkeyOfferFailed : undefined}
          pending={controls.pending}
        />
      );
    case 'recovery_codes':
      return (
        <RecoveryCodesScreen
          tenant={{ name: step.data.tenant }}
          codes={controls.recoveryCodes}
          saved={controls.codesSaved}
          onSavedChange={controls.onCodesSavedChange}
          onDownload={controls.onCodesDownload}
          onContinue={controls.onCodesContinue}
          error={step.data.error === 'recovery_codes_unsaved' ? messages.recoveryCodesUnsaved : undefined}
          pending={controls.pending}
        />
      );
    case 'enrolment_code':
      return (
        <EnrolmentCodeScreen
          tenant={{ name: step.data.tenant }}
          email={step.data.email}
          code={controls.code}
          onCodeChange={controls.onCodeChange}
          onContinue={controls.onCodeContinue}
          onResend={controls.onCodeResend}
          error={enrolmentCodeError(step.data.error, step.data.attemptsLeft, messages)}
          resent={step.data.resent}
          sends={controls.sends}
          pending={controls.pending}
          resending={controls.resending}
        />
      );
    case 'enrolment_choice':
      return (
        <EnrolmentChoiceScreen
          tenant={{ name: step.data.tenant }}
          methods={step.data.methods}
          onChoose={controls.onChooseMethod}
          pending={controls.pending}
        />
      );
    case 'enrolment_totp':
      return (
        <EnrolmentTotpScreen
          tenant={{ name: step.data.tenant }}
          setup={controls.totpSetup}
          code={controls.code}
          onCodeChange={controls.onCodeChange}
          onVerify={controls.onTotpVerify}
          error={step.data.error === 'code_incorrect' ? messages.enrolmentTotpIncorrect : undefined}
          pending={controls.pending}
        />
      );
    case 'enrolment_security_key':
      return (
        <EnrolmentSecurityKeyScreen
          tenant={{ name: step.data.tenant }}
          onUse={controls.onSecurityKeyUse}
          error={
            step.data.error === 'security_key_registered'
              ? messages.enrolmentSecurityKeyRegistered
              : step.data.error === 'security_key_failed'
                ? messages.enrolmentSecurityKeyFailed
                : undefined
          }
          pending={controls.pending}
        />
      );
    case 'mfa_totp':
      return (
        <MfaTotpScreen
          tenant={{ name: step.data.tenant }}
          code={controls.code}
          onCodeChange={controls.onCodeChange}
          onVerify={controls.onMfaTotpVerify}
          error={
            step.data.error === 'code_incorrect'
              ? messages.enrolmentTotpIncorrect
              : step.data.error === 'code_attempts_exhausted'
                ? messages.enrolmentCodeExhausted
                : undefined
          }
          pending={controls.pending}
          onTryAnother={step.data.otherMethods ? controls.onMfaTryAnother : undefined}
        />
      );
    case 'mfa_security_key':
      return (
        <MfaSecurityKeyScreen
          tenant={{ name: step.data.tenant }}
          onUse={controls.onMfaWebAuthnUse}
          error={
            step.data.error === 'security_key_failed'
              ? messages.enrolmentSecurityKeyFailed
              : step.data.error === 'code_attempts_exhausted'
                ? messages.enrolmentCodeExhausted
                : undefined
          }
          pending={controls.pending}
          onTryAnother={step.data.otherMethods ? controls.onMfaTryAnother : undefined}
        />
      );
    case 'mfa_passkey':
      return (
        <MfaPasskeyScreen
          tenant={{ name: step.data.tenant }}
          onUse={controls.onMfaWebAuthnUse}
          error={
            step.data.error === 'passkey_failed'
              ? messages.passkeyOfferFailed
              : step.data.error === 'code_attempts_exhausted'
                ? messages.enrolmentCodeExhausted
                : undefined
          }
          pending={controls.pending}
          onTryAnother={step.data.otherMethods ? controls.onMfaTryAnother : undefined}
        />
      );
    case 'mfa_choice':
      return (
        <MfaChoiceScreen
          tenant={{ name: step.data.tenant }}
          methods={step.data.methods}
          onChoose={controls.onMfaChoose}
          pending={controls.pending}
        />
      );
    case 'mfa_recovery_code':
      return (
        <MfaRecoveryCodeScreen
          tenant={{ name: step.data.tenant }}
          code={controls.code}
          onCodeChange={controls.onCodeChange}
          onVerify={controls.onMfaRecoveryCodeVerify}
          error={
            step.data.error === 'recovery_code_invalid'
              ? messages.mfaRecoveryCodeInvalid
              : step.data.error === 'code_attempts_exhausted'
                ? messages.enrolmentCodeExhausted
                : undefined
          }
          pending={controls.pending}
          onTryAnother={step.data.otherMethods ? controls.onMfaTryAnother : undefined}
        />
      );
    case 'redirect':
      // The page is leaving by a top-level GET: nothing to show meanwhile.
      return null;
  }
}

/**
 * Where focus goes when a step is shown (EXPERIENCE.md, Focus and titles): the first invalid field, else
 * Login's or Signup's email field, which its screen marks with data-gk-initial-focus, else the card heading, which
 * takes focus without joining the tab order.
 */
function initialFocus(main: HTMLElement): HTMLElement | null {
  const invalid = main.querySelector<HTMLElement>('[aria-invalid="true"]');
  if (invalid) return invalid;
  const email = main.querySelector<HTMLElement>('input[data-gk-initial-focus]');
  if (email) return email;
  const title = main.querySelector<HTMLElement>('h1');
  title?.setAttribute('tabindex', '-1');
  return title;
}

/**
 * Whether the step shows a failed submit: a field error, "We haven't seen that yet", (Story 6.1) a passkey that didn't work,
 * (Story 6.2) Continue with the codes not confirmed saved, (Story 6.5a) a wrong, expired or exhausted email code,
 * (Story 6.5b) a wrong authenticator app code, (Story 6.6) a security key already set up or that didn't work, or (Story 6.7a) a
 * wrong challenge code, or (Story 6.7b) a security key or passkey that didn't work at the challenge, or (Story 6.8a) a Recovery
 * Code that isn't valid, at the challenge or (Story 6.8b) at Login, or (Story 6.9b) a passkey that didn't work on an email
 * recovery's enrol link page.
 */
export function isFailed(step: Step): boolean {
  return (
    (step.step === 'login' ||
      step.step === 'signup' ||
      step.step === 'password' ||
      step.step === 'verify_email' ||
      step.step === 'forgot_password' ||
      step.step === 'reset_password' ||
      step.step === 'set_password' ||
      step.step === 'passkey' ||
      step.step === 'recovery_codes' ||
      step.step === 'enrolment_code' ||
      step.step === 'enrolment_totp' ||
      step.step === 'enrolment_security_key' ||
      step.step === 'mfa_totp' ||
      step.step === 'mfa_security_key' ||
      step.step === 'mfa_passkey' ||
      step.step === 'mfa_recovery_code' ||
      step.step === 'recovery_login' ||
      step.step === 'email_recovery_enrol') &&
    step.data.error !== null
  );
}

/**
 * One step's page: its screen in the Hosted page frame, following the device's scheme, under the
 * Tenant's theme scope. The title is "{heading} – {Tenant}", or the heading alone with no Tenant, with
 * "Error:" before it after a failed submit. `shown` changes each time the server answers with a step, so
 * focus moves again then: to the invalid field after a failed submit, else as on first load.
 */
export function StepScreen({ step, controls, failed = false, shown = 0 }: { step: Step; controls: StepControls; failed?: boolean; shown?: number }) {
  const messages = useMessages();
  const title = heading(step, messages, controls.stayed, controls.emailRecovered && controls.recoveryCodes);
  const tenant = step.data.tenant.trim();

  useLayoutEffect(() => {
    const plain = tenant === '' ? title : formatMessage(messages.hostedPageTitle, { heading: title, tenant });
    document.title = failed ? formatMessage(messages.hostedErrorTitle, { title: plain }) : plain;
  }, [messages, title, tenant, failed]);

  useEffect(() => {
    const main = document.querySelector('main');
    if (main) initialFocus(main)?.focus({ preventScroll: true });
  }, [shown]);

  return (
    <HostedPage scheme="auto" theme={THEME}>
      {screen(step, controls, messages)}
    </HostedPage>
  );
}
