import { Button, CodeInput, HostedCard, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';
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
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Enter your code" (Story 6.7a, EXPERIENCE.md, Hosted Login: MFA challenge): the authenticator app challenge after the
 * password under an Always MFA policy. "Enter the 6-digit code from your authenticator app.", the `code-input` and the primary
 * "Verify". A wrong, reused or malformed code shows "That code is incorrect." under the field, alike.
 */
export function MfaTotpScreen({
  tenant,
  code,
  onCodeChange,
  onVerify,
  error,
  pending = false,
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
