import { Banner, Button, Checkbox, CopyButton, HostedCard, RecoveryCodeList, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';
import { useId } from 'react';

export interface RecoveryCodesScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** The User's Recovery Codes, in order, or null while the caller is still fetching them. */
  codes: readonly string[] | null;
  /** Whether "I've saved these codes somewhere safe" is ticked, and its change. */
  saved: boolean;
  onSavedChange: (saved: boolean) => void;
  /** "Download .txt": the caller saves the codes as `{tenant}-recovery-codes.txt`. */
  onDownload: () => void;
  /** "Continue": the caller confirms the codes, or shows the unticked message without sending anything. */
  onContinue: () => void;
  /** "Confirm you've saved your codes.", after Continue while the checkbox is unticked. */
  error?: string;
  /** A request is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Save your recovery codes" (Story 6.2, EXPERIENCE.md `recovery-code-block`): after a User's first Passkey, the 8 codes as a
 * real list in two columns, "Copy" (one code per line) and "Download .txt", the checkbox "I've saved these codes somewhere
 * safe", unticked, and the primary "Continue". The codes come only from props; the screen keeps none of them. Until codes
 * are given, the checkbox and Continue are disabled and Copy and Download are hidden, so no set is confirmed unseen.
 */
export function RecoveryCodesScreen({
  tenant,
  codes,
  saved,
  onSavedChange,
  onDownload,
  onContinue,
  error,
  pending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: RecoveryCodesScreenProps) {
  const messages = useMessages();
  const errorId = useId();
  // No codes on screen (still loading, failed, or dropped on pagehide): nothing can be confirmed.
  const shown = codes !== null;
  return (
    <HostedCard
      tenant={tenant}
      title={messages.recoveryCodesTitle}
      subtitle={messages.recoveryCodesBody}
      headingLevel={headingLevel}
      action={
        <Button variant="primary" pending={pending} disabled={!shown} onClick={onContinue} data-testid="recovery-codes-continue">
          {messages.continue}
        </Button>
      }
      className={className}
      data-testid={testId}
    >
      {codes !== null ? (
        <>
          <RecoveryCodeList codes={codes} label={messages.recoveryCodesList} data-testid="recovery-codes-list" />
          <p>
            <CopyButton variant="secondary" value={() => codes.join('\n')} what={messages.recoveryCodesWhat} data-testid="recovery-codes-copy" />{' '}
            <Button variant="secondary" size="sm" onClick={onDownload} data-testid="recovery-codes-download">
              {messages.recoveryCodesDownload}
            </Button>
          </p>
        </>
      ) : undefined}
      <Checkbox
        label={messages.recoveryCodesSaved}
        checked={saved}
        disabled={!shown}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? errorId : undefined}
        onChange={(event) => onSavedChange(event.currentTarget.checked)}
        data-testid="recovery-codes-saved"
      />
      {error ? (
        <Banner tone="bad" id={errorId} data-testid="recovery-codes-unsaved">
          {error}
        </Banner>
      ) : undefined}
    </HostedCard>
  );
}
