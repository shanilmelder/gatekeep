import { HostedCard, MethodRow, formatMessage, useMessages, type HostedTenant, type Messages } from '@gatekeep/ui/hosted';

/** A method a User can enrol as their first Factor here: the Passkey (Story 6.5a), an authenticator app (6.5b) and a security key (6.6). */
export type EnrolmentMethod = 'passkey' | 'security_key' | 'totp';

/** Each method's row copy, by the catalogue keys of its title and subtitle. */
const METHOD_COPY: Readonly<Record<EnrolmentMethod, { title: keyof Messages; subtitle: keyof Messages }>> = {
  passkey: { title: 'methodPasskeyTitle', subtitle: 'methodPasskeySubtitle' },
  security_key: { title: 'methodSecurityKeyTitle', subtitle: 'methodSecurityKeySubtitle' },
  totp: { title: 'methodTotpTitle', subtitle: 'methodTotpSubtitle' },
};

export interface EnrolmentChoiceScreenProps {
  /** The Tenant the sign-in is for. Its name is in the body. */
  tenant: HostedTenant;
  /** The methods to list, in order: one row each. */
  methods: readonly EnrolmentMethod[];
  /** A row chosen: the caller moves to that method's enrolment. */
  onChoose: (method: EnrolmentMethod) => void;
  /** A choice is under way: every row ignores clicks. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * The Factor choice (Story 6.5a, EXPERIENCE.md, Hosted Login: enrolment): under an Always MFA policy, "Secure your account",
 * "{Tenant} requires a second step at sign-in.", and one `method-row` per method the User can enrol here, the whole row a
 * button. The Passkey's reads "Passkey", "Recommended · phishing-resistant", (Story 6.6) a security key's "Security key", "Use a
 * USB or NFC key", and (Story 6.5b) an authenticator app's "Authenticator app", "6-digit codes", each when the Tenant allows it.
 * It shows even with one row.
 */
export function EnrolmentChoiceScreen({
  tenant,
  methods,
  onChoose,
  pending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: EnrolmentChoiceScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard
      tenant={tenant}
      title={messages.enrolmentChoiceTitle}
      subtitle={formatMessage(messages.enrolmentChoiceBody, { tenant: tenant.name })}
      headingLevel={headingLevel}
      className={className}
      data-testid={testId}
    >
      {methods.map((method) => (
        <MethodRow
          key={method}
          title={messages[METHOD_COPY[method].title]}
          subtitle={messages[METHOD_COPY[method].subtitle]}
          pending={pending}
          onClick={() => onChoose(method)}
          data-testid={`enrolment-method-${method}`}
        />
      ))}
    </HostedCard>
  );
}
