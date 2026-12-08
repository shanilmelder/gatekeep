import { Button, CodeInput, HostedCard, LinkButton, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';
import { useId } from 'react';

export interface MfaTotpScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** The code field's value, with no whitespace. The caller owns it, and only "Verify" sends it. */
  code: string;
  onCodeChange: (code: string) => void;
  /** "Verify": the caller submits the code. The form's own submission never leaves the page. */
  onVerify: () => void;
  /** The code field's error, such as "That code is incorrect.", from the catalogue. */
  error?: string;
  /** "Verify" is under way. */
  pending?: boolean;
  /**
   * Story 6.7b: "Try another method", shown only when given: the User holds two or more methods. The caller opens "Choose another
   * method".
   */
  onTryAnother?: () => void;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Enter your code" (Story 6.7a, EXPERIENCE.md, Hosted Login: MFA challenge): the authenticator app challenge after the
 * password under an Always MFA policy. "Enter the 6-digit code from your authenticator app.", the `code-input` and the primary
 * "Verify". A wrong, reused or malformed code shows "That code is incorrect." under the field, alike. Story 6.7b: the text link
 * "Try another method" when the User holds another method.
 */
export function MfaTotpScreen({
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
}: MfaTotpScreenProps) {
  const messages = useMessages();
  const formId = useId();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.mfaTotpTitle}
      subtitle={messages.mfaTotpBody}
      headingLevel={headingLevel}
      action={
        <Button type="submit" form={formId} variant="primary" pending={pending} data-testid="mfa-totp-verify">
          {messages.mfaTotpVerify}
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
        <CodeInput value={code} onValueChange={onCodeChange} error={error} required data-testid="mfa-totp-input" />
      </form>
    </HostedCard>
  );
}
