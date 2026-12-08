import { Button, Field, HostedCard, Input, LinkButton, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';
import { useId } from 'react';

export interface MfaRecoveryCodeScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** The code field's value as typed: the server normalizes hyphens, spaces and case. The caller owns it, and only "Verify" sends it. */
  code: string;
  onCodeChange: (code: string) => void;
  /** "Verify": the caller submits the code. The form's own submission never leaves the page. */
  onVerify: () => void;
  /** The code field's error, such as "That code isn't valid.", from the catalogue. */
  error?: string;
  /** "Verify" is under way. */
  pending?: boolean;
  /** "Try another method", shown only when given: the User holds another method. The caller opens "Choose another method". */
  onTryAnother?: () => void;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Use a recovery code" (Story 6.8a, EXPERIENCE.md, Hosted Login: Recovery Code entry from the MFA method picker): one of the
 * User's saved Recovery Codes in place of the second factor. "Enter one of the recovery codes you saved.", the
 * `code-input-recovery` field (labelled "Recovery code", helper "Format: XXXX-XXXX", in the code type, capitalized as typed,
 * with no autocomplete, autocorrect or spellcheck) and the primary "Verify". A wrong, used or malformed code shows "That code
 * isn't valid." under the field, alike. It never shows how many codes remain.
 */
export function MfaRecoveryCodeScreen({
  tenant,
  code,
  onCodeChange,
  onVerify,
  error,
  pending = false,
  onTryAnother,
  headingLevel,
  className,
  'data-testid': testId,
}: MfaRecoveryCodeScreenProps) {
  const messages = useMessages();
  const formId = useId();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.mfaRecoveryCodeTitle}
      subtitle={messages.mfaRecoveryCodeBody}
      headingLevel={headingLevel}
      action={
        <Button type="submit" form={formId} variant="primary" pending={pending} data-testid="mfa-recovery-code-verify">
          {messages.mfaRecoveryCodeVerify}
        </Button>
      }
      link={
        onTryAnother ? (
          <LinkButton aria-disabled={pending || undefined} onClick={onTryAnother} data-testid="mfa-try-another">
            {messages.mfaTryAnother}
          </LinkButton>
        ) : undefined
      }
      className={className}
      data-testid={testId}
    >
      <form
        id={formId}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          onVerify();
        }}
      >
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
            data-testid="mfa-recovery-code-input"
          />
        </Field>
      </form>
    </HostedCard>
  );
}
