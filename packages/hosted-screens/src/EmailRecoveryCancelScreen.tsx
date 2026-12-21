import { Button, HostedCard, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface EmailRecoveryCancelScreenProps {
  /** The Tenant the account is in. */
  tenant: HostedTenant;
  /** "Cancel recovery": the caller posts the page's own link. Opening the page cancels nothing. */
  onCancel: () => void;
  /** "Cancel recovery" is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * The email recovery cancel link's page (Story 6.9b): "Cancel recovery?" and the primary "Cancel recovery". Only the button
 * cancels, so a mail scanner opening the link changes nothing.
 */
export function EmailRecoveryCancelScreen({ tenant, onCancel, pending = false, headingLevel, className, 'data-testid': testId }: EmailRecoveryCancelScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.emailRecoveryCancelTitle}
      headingLevel={headingLevel}
      action={
        <Button variant="primary" pending={pending} onClick={onCancel} data-testid="email-recovery-cancel">
          {messages.emailRecoveryCancel}
        </Button>
      }
      className={className}
      data-testid={testId}
    />
  );
}
