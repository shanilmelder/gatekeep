// The Multi-factor auth page (Story 6.4): its path and the policy's spellings. Plain TypeScript with no import, as the
// other page modules' paths are.

/** The Multi-factor auth page's path for a Tenant. */
export function mfaPath(tenantId: string): string {
  return `/tenants/${encodeURIComponent(tenantId)}/mfa`;
}

/** The two MFA policies: Never, the default, and Always. No Adaptive. */
export type MfaPolicy = 'never' | 'always';

/** A Tenant's MFA settings as the page holds them. */
export interface MfaSettings {
  policy: MfaPolicy;
  totp: boolean;
  securityKey: boolean;
}

/** The settings an answer carries, or null when it carries anything else. */
export function mfaSettingsOf(value: unknown): MfaSettings | null {
  if (typeof value !== 'object' || value === null) return null;
  const { policy, factors } = value as Record<string, unknown>;
  if (policy !== 'never' && policy !== 'always') return null;
  if (typeof factors !== 'object' || factors === null) return null;
  const { totp, securityKey } = factors as Record<string, unknown>;
  if (typeof totp !== 'boolean' || typeof securityKey !== 'boolean') return null;
  return { policy, totp, securityKey };
}

/** Whether saving `next` over `stored` lowers the policy: Always to Never only, whatever the Factors do. */
export function lowersPolicy(stored: MfaSettings, next: MfaSettings): boolean {
  return stored.policy === 'always' && next.policy === 'never';
}

/** Whether two settings differ. */
export function mfaChanged(a: MfaSettings, b: MfaSettings): boolean {
  return a.policy !== b.policy || a.totp !== b.totp || a.securityKey !== b.securityKey;
}
