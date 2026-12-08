import { HostedCard, MethodRow, useMessages, type HostedTenant, type Messages } from '@gatekeep/ui/hosted';

/**
 * A method the MFA challenge can ask for (Story 6.7b): a Passkey, a security key or an authenticator app; and (Story 6.8a) a
 * Recovery Code in place of them.
 */
export type MfaMethod = 'passkey' | 'security_key' | 'totp' | 'recovery_code';

/** Each method's row copy, by the catalogue keys of its title and subtitle: the Factor choice's rows, and the Recovery Code's. */
const METHOD_COPY: Readonly<Record<MfaMethod, { title: keyof Messages; subtitle: keyof Messages }>> = {
  passkey: { title: 'methodPasskeyTitle', subtitle: 'methodPasskeySubtitle' },
  security_key: { title: 'methodSecurityKeyTitle', subtitle: 'methodSecurityKeySubtitle' },
  totp: { title: 'methodTotpTitle', subtitle: 'methodTotpSubtitle' },
  recovery_code: { title: 'methodRecoveryCodeTitle', subtitle: 'methodRecoveryCodeSubtitle' },
};

export interface MfaChoiceScreenProps {
  /** The Tenant the sign-in is for. */
  tenant: HostedTenant;
  /** The User's methods, in order: one row each. Never one the User doesn't hold or the Tenant disallows. */
  methods: readonly MfaMethod[];
  /** A row chosen: the caller moves to that method's challenge. */
  onChoose: (method: MfaMethod) => void;
  /** A choice is under way: every row ignores clicks. */
  pending?: boolean;
  /** The heading level: 2 inside another page, such as the theme preview. 1 otherwise. */
  headingLevel?: 1 | 2;
  className?: string;
  'data-testid'?: string;
}

/**
 * "Choose another method" (Story 6.7b, EXPERIENCE.md, Hosted Login: MFA method picker): opened by "Try another method" at the MFA
 * challenge, one `method-row` per method the User holds and the Tenant allows, the whole row a button, in the order Passkey,
 * Security key, Authenticator app, with the Factor choice's copy; then (Story 6.8a) "Recovery code" while the User holds an
 * unused one.
 */
export function MfaChoiceScreen({
  tenant,
  methods,
  onChoose,
  pending = false,
  headingLevel,
  className,
  'data-testid': testId,
}: MfaChoiceScreenProps) {
  const messages = useMessages();
  return (
    <HostedCard tenant={tenant} title={messages.mfaChoiceTitle} headingLevel={headingLevel} className={className} data-testid={testId}>
      {methods.map((method) => (
        <MethodRow
          key={method}
          title={messages[METHOD_COPY[method].title]}
          subtitle={messages[METHOD_COPY[method].subtitle]}
          pending={pending}
          onClick={() => onChoose(method)}
          data-testid={`mfa-method-${method}`}
        />
      ))}
    </HostedCard>
  );
}
