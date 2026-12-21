import { Button, HostedCard, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface EmailRecoveryEnrolScreenProps {
  /** The Tenant the account is in. */
  tenant: HostedTenant;
  /**
   * "Create passkey": the caller asks for options and opens the browser's passkey sheet. Without it, as in a browser with no
   * WebAuthn, the page says this browser can't create passkeys and offers nothing else.
   */
  onCreate?: () => void;
  /** "That passkey didn't work. Try again or use another method.", after a failed sheet or a refused registration. */
  error?: string;
  /** A request, or the browser's sheet, is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * The email recovery enrol link's page (Story 6.9b): "Set up a new passkey" and the primary "Create passkey". Opening the
 * page changes nothing; the new Passkey replaces every other credential of the account. In a browser with no WebAuthn it says
 * so in place of the button.
 */
export function EmailRecoveryEnrolScreen({ tenant, onCreate, error, pending = false, headingLevel, className, 'data-testid': testId }: EmailRecoveryEnrolScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.emailRecoveryEnrolTitle}
      subtitle={onCreate ? undefined : messages.emailRecoveryNoPasskeys}
      headingLevel={headingLevel}
      action={
        onCreate ? (
          <Button variant="primary" pending={pending} onClick={onCreate} data-testid="email-recovery-create">
            {messages.passkeyOfferCreate}
          </Button>
        ) : undefined
      }
      className={className}
      data-testid={testId}
    >
      {error && onCreate ? (
        // Injected after a failed registration, so it is an alert.
        <p role="alert" data-testid="email-recovery-error">
          {error}
        </p>
      ) : undefined}
    </HostedCard>
  );
}
