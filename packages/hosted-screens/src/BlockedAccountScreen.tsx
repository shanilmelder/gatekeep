import { HostedCard, StatusIcon, formatMessage, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface BlockedAccountScreenProps {
  /** The Tenant whose Admin blocked the User. */
  tenant: HostedTenant;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * Blocked account (Story 5.4, EXPERIENCE.md): the blocked status icon (its ⊘ glyph, in the bad tone), "Your account is
 * blocked" and who to contact, shown only after the correct password. It has no action: no retry, no unblock and no
 * support button, since only the Tenant's Admin can unblock the User.
 */
export function BlockedAccountScreen({ tenant, headingLevel, className, 'data-testid': testId }: BlockedAccountScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      icon={<StatusIcon status="blocked" />}
      title={messages.blockedTitle}
      subtitle={formatMessage(messages.blockedBody, { tenant: tenant.name })}
      headingLevel={headingLevel}
      className={className}
      data-testid={testId}
    />
  );
}
