import { Button, HostedCard, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface EmailRecoveryOfferScreenProps {
  /** The Tenant the account is in. */
  tenant: HostedTenant;
  /** "Start recovery": the caller posts the page's own link. Opening the page starts nothing. */
  onStart: () => void;
  /** "Start recovery" is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * The email recovery offer (Story 6.9b): the page a Passkey-only User's Forgot password email links to. "Recover your account",
 * "We'll email you a link to set up a new passkey in 24 hours. If this wasn't you, ignore this email." and the primary "Start
 * recovery". Only the button starts the 24-hour delay, so a mail scanner opening the link starts nothing.
 */
export function EmailRecoveryOfferScreen({ tenant, onStart, pending = false, headingLevel, className, 'data-testid': testId }: EmailRecoveryOfferScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.emailRecoveryOfferTitle}
      subtitle={messages.emailRecoveryOfferBody}
      headingLevel={headingLevel}
      action={
        <Button variant="primary" pending={pending} onClick={onStart} data-testid="email-recovery-start">
          {messages.emailRecoveryStart}
        </Button>
      }
      className={className}
      data-testid={testId}
    />
  );
}
