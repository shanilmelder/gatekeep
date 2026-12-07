import { Button, CodeInput, HostedCard, ResendAction, formatMessage, useMessages, type HostedTenant } from '@gatekeep/ui/hosted';
import { useId } from 'react';

export interface EnrolmentCodeScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** The address the code went to, or null when the step doesn't name one. */
  email: string | null;
  /** The code field's value, with no whitespace. The caller owns it, and only Continue sends it. */
  code: string;
  onCodeChange: (code: string) => void;
  /** Continue: the caller submits the code. The form's own submission never leaves the page. */
  onContinue: () => void;
  /** "Send a new code": the caller asks for another code. */
  onResend: () => void;
  /** The code field's error: a wrong, expired or exhausted code, from the catalogue. */
  error?: string;
  /** A new code was just sent: "New code sent" is announced once. */
  resent?: boolean;
  /** How many times a code was sent again on this page: each change starts the resend countdown again. */
  sends?: number;
  /** Continue is under way. */
  pending?: boolean;
  /** "Send a new code" is under way. */
  resending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * The enrolment email check (Story 6.5a, EXPERIENCE.md, Hosted Login: enrolment): before a first Factor is enrolled after a
 * password, "Confirm it's your email", "We sent a 6-digit code to {email}.", the `code-input` "Verification code", the
 * primary "Continue", and "Send a new code", `aria-disabled` for 30 seconds with its countdown outside any live region. The
 * field never submits by itself: Continue or Enter does. A wrong, expired or exhausted code shows under the field.
 */
export function EnrolmentCodeScreen({
  tenant,
  email,
  code,
  onCodeChange,
  onContinue,
  onResend,
  error,
  resent = false,
  sends,
  pending = false,
  resending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: EnrolmentCodeScreenProps) {
  const messages = useMessages();
  const formId = useId();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.enrolmentCodeTitle}
      subtitle={email ? formatMessage(messages.enrolmentCodeBody, { email }) : messages.enrolmentCodeBodyNoAddress}
      headingLevel={headingLevel}
      action={
        <Button type="submit" form={formId} variant="primary" pending={pending} data-testid="enrolment-code-continue">
          {messages.continue}
        </Button>
      }
      link={
        <ResendAction
          label={messages.enrolmentCodeResend}
          sentLabel={messages.enrolmentCodeSent}
          onResend={onResend}
          restartKey={sends}
          sent={resent}
          pending={resending}
          data-testid="enrolment-code-resend"
        />
      }
      className={className}
      data-testid={testId}
    >
      <form
        id={formId}
        noValidate
        onSubmit={(event) => {
          event.preventDefault();
          onContinue();
        }}
      >
        <CodeInput value={code} onValueChange={onCodeChange} error={error} required data-testid="enrolment-code-input" />
      </form>
    </HostedCard>
  );
}
