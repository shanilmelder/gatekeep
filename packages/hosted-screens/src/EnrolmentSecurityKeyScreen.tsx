import { Button, HostedCard, SecurityKeyIcon, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface EnrolmentSecurityKeyScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** "Use security key": the caller asks for options and opens the browser's security key sheet. */
  onUse: () => void;
  /** "This key is already set up." or "That key didn't work. Try again.", after a refused or failed registration. */
  error?: string;
  /** A request, or the browser's sheet, is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Use your security key" (Story 6.6, EXPERIENCE.md, Hosted Login: enrolment): after a security key is chosen at "Secure your
 * account", the key icon, "Use your security key", "Insert your key and touch it when it flashes." and the primary "Use security
 * key". It has no other way out: the User chose this method, and a new sign-in reaches the choice again.
 */
export function EnrolmentSecurityKeyScreen({
  tenant,
  onUse,
  error,
  pending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: EnrolmentSecurityKeyScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      icon={<SecurityKeyIcon data-testid="security-key-icon" />}
      title={messages.enrolmentSecurityKeyTitle}
      subtitle={messages.enrolmentSecurityKeyBody}
      headingLevel={headingLevel}
      action={
        <Button variant="primary" pending={pending} onClick={onUse} data-testid="security-key-use">
          {messages.enrolmentSecurityKeyUse}
        </Button>
      }
      className={className}
      data-testid={testId}
    >
      {error ? (
        // Injected after a failed registration, so it is an alert.
        <p role="alert" data-testid="security-key-error">
          {error}
        </p>
      ) : undefined}
    </HostedCard>
  );
}
