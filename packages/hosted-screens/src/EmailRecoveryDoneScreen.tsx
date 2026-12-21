import { Button, CopyButton, HostedCard, RecoveryCodeList, StatusIcon, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface EmailRecoveryDoneScreenProps {
  /** The Tenant the account is in. */
  tenant: HostedTenant;
  /**
   * The fresh Recovery Codes, in order, shown once; null once the caller has dropped them (the page was hidden), when only the
   * Passkey's creation is said.
   */
  codes: readonly string[] | null;
  /** "Download .txt": the caller saves the codes as `{tenant}-recovery-codes.txt`. */
  onDownload: () => void;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * The end of an email recovery (Story 6.9b): the fresh Recovery Codes as "Save your recovery codes" shows them (the list,
 * "Copy" and "Download .txt"), then "Passkey created. Sign in with it now." and "You can close this page.". There is no
 * confirmation box, since the server already confirmed the set, and no "Sign in": no sign-in outlives the recovery's delay,
 * so the User signs in from the Application, as after a password reset in another browser. The codes come only from props.
 */
export function EmailRecoveryDoneScreen({ tenant, codes, onDownload, headingLevel, className, 'data-testid': testId }: EmailRecoveryDoneScreenProps) {
  const messages = useMessages();
  const close = <span data-testid="email-recovery-close">{messages.passwordChangedClose}</span>;
  if (codes === null) {
    return (
      <HostedCard
        tenant={tenant}
        icon={<StatusIcon status="success" />}
        title={messages.emailRecoveryDone}
        headingLevel={headingLevel}
        link={close}
        className={className}
        data-testid={testId}
      />
    );
  }
  return (
    <HostedCard
      tenant={tenant}
      title={messages.recoveryCodesTitle}
      subtitle={messages.recoveryCodesBody}
      headingLevel={headingLevel}
      link={close}
      className={className}
      data-testid={testId}
    >
      <RecoveryCodeList codes={codes} label={messages.recoveryCodesList} data-testid="recovery-codes-list" />
      <p>
        <CopyButton variant="secondary" value={() => codes.join('\n')} what={messages.recoveryCodesWhat} data-testid="recovery-codes-copy" />{' '}
        <Button variant="secondary" size="sm" onClick={onDownload} data-testid="recovery-codes-download">
          {messages.recoveryCodesDownload}
        </Button>
      </p>
      <p data-testid="email-recovery-done">{messages.emailRecoveryDone}</p>
    </HostedCard>
  );
}
