import { HostedCard, StatusIcon, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface EmailRecoveryCancelledScreenProps {
  /** The Tenant the account is in. */
  tenant: HostedTenant;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/** A cancelled email recovery (Story 6.9b): the success status icon and "Recovery cancelled. Your account hasn't changed.", with no action. */
export function EmailRecoveryCancelledScreen({ tenant, headingLevel, className, 'data-testid': testId }: EmailRecoveryCancelledScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      icon={<StatusIcon status="success" />}
      title={messages.emailRecoveryCancelledTitle}
      headingLevel={headingLevel}
      className={className}
      data-testid={testId}
    />
  );
}
