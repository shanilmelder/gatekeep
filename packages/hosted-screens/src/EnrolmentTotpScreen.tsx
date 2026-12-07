import { Banner, Button, CodeInput, HostedCard, QrCode, SetupKey, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';
import { useId } from 'react';

/** An authenticator app's setup, as the server revealed it: the setup key, its `otpauth` URI, and the QR the server encoded. */
export interface TotpSetupView {
  /** The setup key, unspaced (RFC 4648 Base32). */
  setupKey: string;
  /** The `otpauth://totp/…` URI an authenticator app opens. */
  otpauthUri: string;
  /** The QR's `viewBox` side in modules and its one SVG path of dark modules. */
  qr: { size: number; path: string };
}

export interface EnrolmentTotpScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** The setup, or null while the caller is still fetching it: until then nothing can be scanned or verified. */
  setup: TotpSetupView | null;
  /** The code field's value, with no whitespace. The caller owns it, and only "Verify & continue" sends it. */
  code: string;
  onCodeChange: (code: string) => void;
  /** "Verify & continue": the caller submits the code. The form's own submission never leaves the page. */
  onVerify: () => void;
  /** The code field's error, such as "That code is incorrect.", from the catalogue. */
  error?: string;
  /** "Verify & continue" is under way. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Scan with your app" (Story 6.5b, EXPERIENCE.md, Hosted Login: enrolment, TOTP setup): "Use any authenticator app, then
 * enter the code.", numbered steps, the QR (dark on `#fff` in every theme, `role="img"` with its text alternative), the
 * labelled "Setup key" in groups of 4 with Copy, which copies it unspaced, "Open in authenticator app" on a narrow viewport,
 * the `code-input` and the primary "Verify & continue". A wrong code shows under the field, with the same QR and key. The
 * setup comes only from props, and the screen keeps none of it.
 */
export function EnrolmentTotpScreen({
  tenant,
  setup,
  code,
  onCodeChange,
  onVerify,
  error,
  pending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: EnrolmentTotpScreenProps) {
  const messages = useMessages();
  const formId = useId();
  const shown = setup !== null;
  return (
    <HostedCard
      tenant={tenant}
      title={messages.enrolmentTotpTitle}
      subtitle={messages.enrolmentTotpBody}
      headingLevel={headingLevel}
      action={
        <Button type="submit" form={formId} variant="primary" pending={pending} disabled={!shown} data-testid="enrolment-totp-verify">
          {messages.enrolmentTotpVerify}
        </Button>
      }
      className={className}
      data-testid={testId}
    >
      <ol aria-label={messages.enrolmentTotpStepsLabel} data-testid="enrolment-totp-steps">
        <li>{messages.enrolmentTotpStepScan}</li>
        <li>{messages.enrolmentTotpStepKey}</li>
        <li>{messages.enrolmentTotpStepCode}</li>
      </ol>
      {setup !== null ? (
        <>
          <QrCode size={setup.qr.size} path={setup.qr.path} label={messages.enrolmentTotpQr} data-testid="enrolment-totp-qr" />
          <SetupKey
            value={setup.setupKey}
            label={messages.enrolmentTotpSetupKey}
            what={messages.enrolmentTotpSetupKeyWhat}
            openHref={setup.otpauthUri}
            openLabel={messages.enrolmentTotpOpenApp}
            data-testid="enrolment-totp-key"
          />
        </>
      ) : (
        <Banner tone="info" data-testid="enrolment-totp-loading">
          {messages.enrolmentTotpLoading}
        </Banner>
      )}
      <form
        id={formId}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          if (shown) onVerify();
        }}
      >
        <CodeInput value={code} onValueChange={onCodeChange} error={error} required disabled={!shown} data-testid="enrolment-totp-input" />
      </form>
    </HostedCard>
  );
}
