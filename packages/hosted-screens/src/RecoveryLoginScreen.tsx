import { Button, Field, HostedCard, Input, LinkButton, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';
import { useId } from 'react';

export interface RecoveryLoginScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** The email field's value. The caller owns it: it starts as the email Login had typed, if any. */
  email: string;
  onEmailChange: (email: string) => void;
  /** The code field's value as typed: the server normalizes hyphens, spaces and case. The caller owns it. */
  code: string;
  onCodeChange: (code: string) => void;
  /** "Continue": the caller submits the email and the code. The form's own submission never leaves the page. */
  onContinue: () => void;
  /** "Back to login": the caller goes back to Login. */
  onBack: () => void;
  /**
   * Story 6.9b: "No codes? Recover by email": the caller opens Forgot password with the email typed. Shown only when given, as
   * where the Tenant allows email recovery.
   */
  onRecoverByEmail?: () => void;
  /** The code field's error, "That code isn't valid.", from the catalogue, alike for every refusal. */
  error?: string;
  /** "Continue" or "Back to login" is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * Login's "Use a recovery code" (Story 6.8b, EXPERIENCE.md, Hosted Login: Recovery Code entry from Login): for an account
 * whose only sign-in is a lost Passkey. "Enter your email and one of the recovery codes you saved.", the "Email address" field
 * (`autocomplete="email"`, filled with the email Login had typed), the `code-input-recovery` field (labelled "Recovery code",
 * helper "Format: XXXX-XXXX", in the code type, with no autocomplete, autocorrect or spellcheck), the primary "Continue" and
 * "Back to login", after (Story 6.9b) "No codes? Recover by email" where given. Any refusal shows "That code isn't valid."
 * under the code field, whatever the address: the screen never says whether an account exists.
 */
export function RecoveryLoginScreen({
  tenant,
  email,
  onEmailChange,
  code,
  onCodeChange,
  onContinue,
  onBack,
  onRecoverByEmail,
  error,
  pending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: RecoveryLoginScreenProps) {
  const messages = useMessages();
  const formId = useId();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.recoveryLoginTitle}
      subtitle={messages.recoveryLoginBody}
      headingLevel={headingLevel}
      action={
        <Button type="submit" form={formId} variant="primary" pending={pending} data-testid="recovery-login-continue">
          {messages.continue}
        </Button>
      }
      link={
        <>
          {onRecoverByEmail ? (
            <>
              <LinkButton onClick={onRecoverByEmail} aria-disabled={pending || undefined} data-testid="recovery-login-by-email">
                {messages.recoveryLoginByEmail}
              </LinkButton>
              <br />
            </>
          ) : undefined}
          <LinkButton onClick={onBack} aria-disabled={pending || undefined} data-testid="recovery-login-back">
            {messages.backToLogin}
          </LinkButton>
        </>
      }
      className={className}
      data-testid={testId}
    >
      <form
        id={formId}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          onContinue();
        }}
      >
        <Field label={messages.loginEmailLabel}>
          <Input
            type="email"
            name="email"
            autoComplete="email"
            autoCapitalize="none"
            spellCheck={false}
            inputMode="email"
            required
            value={email}
            onChange={(event) => onEmailChange(event.currentTarget.value)}
            data-gk-initial-focus=""
            data-testid="recovery-login-email"
          />
        </Field>
        <Field label={messages.mfaRecoveryCodeLabel} helper={messages.mfaRecoveryCodeHelper} error={error}>
          <Input
            name="recovery-code"
            code
            required
            inputMode="text"
            autoComplete="off"
            autoCapitalize="characters"
            autoCorrect="off"
            spellCheck={false}
            value={code}
            onChange={(event) => onCodeChange(event.currentTarget.value)}
            data-testid="recovery-login-code"
          />
        </Field>
      </form>
    </HostedCard>
  );
}
