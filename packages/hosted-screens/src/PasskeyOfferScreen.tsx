import { Button, HostedCard, LinkButton, TickList, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';

export interface PasskeyOfferScreenProps {
  /** The Tenant the sign-up is for. */
  tenant: HostedTenant;
  /** "Create passkey": the caller asks for options and opens the browser's passkey sheet. */
  onCreate: () => void;
  /** "Not now": the caller resolves the offer and goes on to the Application. */
  onNotNow: () => void;
  /**
   * Story 6.5a: the Tenant's MFA policy requires this Passkey as the User's first Factor, so "Not now" is not shown: the
   * server refuses a skip.
   */
  required?: boolean;
  /** "That passkey didn't work. Try again or use another method.", after a refused or failed registration. */
  error?: string;
  /** A request, or the browser's sheet, is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * The Passkey offer (Story 6.1, EXPERIENCE.md): after a sign-up's email is verified, "Create a passkey", "Sign in with your
 * fingerprint, face or screen lock. No password to remember or leak.", two ticks ("Works across your synced devices" and
 * "Can't be phished or reused"), the primary "Create passkey" and the text link "Not now". It shows no numbers and no
 * statistics. Story 6.5a: when the Passkey is required, as a first Factor under an Always MFA policy, "Not now" is left out.
 */
export function PasskeyOfferScreen({
  tenant,
  onCreate,
  onNotNow,
  required = false,
  error,
  pending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: PasskeyOfferScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.passkeyOfferTitle}
      subtitle={messages.passkeyOfferBody}
      headingLevel={headingLevel}
      action={
        <Button variant="primary" pending={pending} onClick={onCreate} data-testid="passkey-create">
          {messages.passkeyOfferCreate}
        </Button>
      }
      link={
        required ? undefined : (
          <LinkButton aria-disabled={pending || undefined} onClick={onNotNow} data-testid="passkey-not-now">
            {messages.passkeyOfferNotNow}
          </LinkButton>
        )
      }
      className={className}
      data-testid={testId}
    >
      <TickList items={[messages.passkeyOfferSynced, messages.passkeyOfferPhishing]} data-testid="passkey-ticks" />
      {error ? (
        // Injected after a failed registration, so it is an alert.
        <p role="alert" data-testid="passkey-error">
          {error}
        </p>
      ) : undefined}
    </HostedCard>
  );
}
