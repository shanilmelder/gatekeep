// The Passkeys page (Story 6.1): its path. Plain TypeScript with no import, as the other page modules' paths are.

/** The Passkeys page's path for a Tenant. */
export function passkeysPath(tenantId: string): string {
  return `/tenants/${encodeURIComponent(tenantId)}/passkeys`;
}
