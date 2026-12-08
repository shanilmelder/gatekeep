import { Button, HostedCard, LinkButton, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface MfaPasskeyScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** "Use passkey": the caller asks for options and opens the browser's passkey sheet. */
  onUse: () => void;
  /** "That passkey didn't work. Try again or use another method." or "Too many attempts…", after a refused assertion. */
  error?: string;
  /** A request, or the browser's sheet, is under way. */
  pending?: boolean;
  /** "Try another method", shown only when given: the User holds two or more methods. */
  onTryAnother?: () => void;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Use your passkey" at the MFA challenge (Story 6.7b, EXPERIENCE.md, Hosted Login: MFA challenge): after the password under an
 * Always MFA policy, for a User whose strongest method, or chosen one, is a Passkey. "Use your passkey", "Confirm with your
 * fingerprint, face or screen lock.", the primary "Use passkey" and, when the User holds another method, the text link "Try
 * another method". A cancelled sheet stays with no error.
 */
export function MfaPasskeyScreen({
  tenant,
  onUse,
  error,
  pending = false,
  onTryAnother,
  headingLevel,
  className,
  'data-testid': testId,
}: MfaPasskeyScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.mfaPasskeyTitle}
      subtitle={messages.mfaPasskeyBody}
      headingLevel={headingLevel}
      action={
        <Button variant="primary" pending={pending} onClick={onUse} data-testid="mfa-passkey-use">
          {messages.mfaPasskeyUse}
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
      {error ? (
        // Injected after a refused assertion, so it is an alert.
        <p role="alert" data-testid="mfa-passkey-error">
          {error}
        </p>
      ) : undefined}
    </HostedCard>
  );
}
