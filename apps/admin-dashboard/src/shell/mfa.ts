// The Multi-factor auth page (Story 6.4): its path and the policy's spellings. Plain TypeScript with no import, as the
// other page modules' paths are.

/** The Multi-factor auth page's path for a Tenant. */
export function mfaPath(tenantId: string): string {
  return `/tenants/${encodeURIComponent(tenantId)}/mfa`;
}

/** The two MFA policies: Never, the default, and Always. No Adaptive. */
export type MfaPolicy = 'never' | 'always';

/**
 * A Tenant's MFA settings as the page holds them. `emailRecovery` (Story 6.9a) is the stored switch: kept under Always,
 * where it counts for nothing.
 */
export interface MfaSettings {
  policy: MfaPolicy;
  totp: boolean;
  securityKey: boolean;
  emailRecovery: boolean;
}

/** The settings an answer carries, or null when it carries anything else. */
export function mfaSettingsOf(value: unknown): MfaSettings | null {
  if (typeof value !== 'object' || value === null) return null;
  const { policy, factors, emailRecovery } = value as Record<string, unknown>;
  if (policy !== 'never' && policy !== 'always') return null;
  if (typeof factors !== 'object' || factors === null) return null;
  const { totp, securityKey } = factors as Record<string, unknown>;
  if (typeof totp !== 'boolean' || typeof securityKey !== 'boolean') return null;
  if (typeof emailRecovery !== 'boolean') return null;
  return { policy, totp, securityKey, emailRecovery };
}

/** Whether email recovery counts (Story 6.9a): only under Never, and only when allowed. */
export function emailRecoveryEffective(settings: MfaSettings): boolean {
  return settings.policy === 'never' && settings.emailRecovery;
}

/**
 * Whether saving `next` over `stored` lowers the bar, as the server decides it: Always to Never, whatever the Factors do,
 * or email recovery coming to count when it didn't (Story 6.9a). Turning email recovery off never lowers.
 */
export function lowersPolicy(stored: MfaSettings, next: MfaSettings): boolean {
  return (stored.policy === 'always' && next.policy === 'never') || (!emailRecoveryEffective(stored) && emailRecoveryEffective(next));
}

/**
 * What saving `draft` over `stored` sends: under Always the email recovery switch is hidden, so its stored value is sent
 * whatever the hidden switch was left at (Story 6.9a).
 */
export function outgoingSettings(stored: MfaSettings, draft: MfaSettings): MfaSettings {
  return draft.policy === 'always' ? { ...draft, emailRecovery: stored.emailRecovery } : draft;
}

/** Whether two settings differ. */
export function mfaChanged(a: MfaSettings, b: MfaSettings): boolean {
  return a.policy !== b.policy || a.totp !== b.totp || a.securityKey !== b.securityKey || a.emailRecovery !== b.emailRecovery;
}
