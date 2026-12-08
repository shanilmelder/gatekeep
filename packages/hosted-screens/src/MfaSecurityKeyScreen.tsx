import { Button, HostedCard, LinkButton, SecurityKeyIcon, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface MfaSecurityKeyScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** "Use security key": the caller asks for options and opens the browser's security key sheet. */
  onUse: () => void;
  /** "That key didn't work. Try again." or "Too many attempts…", after a refused assertion. */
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
 * "Use your security key" at the MFA challenge (Story 6.7b, EXPERIENCE.md, Hosted Login: MFA challenge): after the password under
 * an Always MFA policy, for a User whose strongest method, or chosen one, is a security key. The key icon, "Use your security
 * key", "Insert your key and touch it when it flashes.", the primary "Use security key" and, when the User holds another method,
 * the text link "Try another method". A cancelled sheet stays with no error.
 */
export function MfaSecurityKeyScreen({
  tenant,
  onUse,
  error,
  pending = false,
  onTryAnother,
  headingLevel,
  className,
  'data-testid': testId,
}: MfaSecurityKeyScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      icon={<SecurityKeyIcon data-testid="security-key-icon" />}
      title={messages.mfaSecurityKeyTitle}
      subtitle={messages.mfaSecurityKeyBody}
      headingLevel={headingLevel}
      action={
        <Button variant="primary" pending={pending} onClick={onUse} data-testid="mfa-security-key-use">
          {messages.mfaSecurityKeyUse}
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
        <p role="alert" data-testid="mfa-security-key-error">
          {error}
        </p>
      ) : undefined}
    </HostedCard>
  );
}
