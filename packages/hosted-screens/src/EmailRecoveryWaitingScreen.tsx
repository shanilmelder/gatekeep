import { HostedCard, StatusIcon, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface EmailRecoveryWaitingScreenProps {
  /** The Tenant the account is in. */
  tenant: HostedTenant;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * A started email recovery (Story 6.9b, EXPERIENCE.md): the success status icon and "Your recovery starts in 24 hours.". It
 * has no action: the enrol link comes by email once the delay has passed, and the email that says so carries a cancel link.
 */
export function EmailRecoveryWaitingScreen({ tenant, headingLevel, className, 'data-testid': testId }: EmailRecoveryWaitingScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      icon={<StatusIcon status="success" />}
      title={messages.emailRecoveryWaitingTitle}
      headingLevel={headingLevel}
      className={className}
      data-testid={testId}
    />
  );
}
