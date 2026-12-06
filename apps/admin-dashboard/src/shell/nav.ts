// The sidebar's item registry. Each item names the capability its own page reads, so it is
// listed exactly when that page's load would succeed, and the server still refuses everything
// on its own (Story 1.24). Visibility is never a role check: only capability names decide
// (AD-20). A Deployment group item must require a `deployment.*` capability and every other
// group's item a `tenant.*` one, which these types enforce; so the Deployment group shows only to
// an Admin holding Deployment capabilities, the Deployment Owner.
//
// Each story adds its own item with its page: Story 1.27 the first Deployment item, Tenants,
// which only an Admin holding deployment.tenants.read sees, the Deployment Owner; Story 1.28 the
// first Tenant one, Settings → Tenant, which any Tenant Role in the path Tenant sees; Story 7.4
// Monitoring → Logs, for tenant.logs.read; Story 9.1 Security → Signing keys, which any Tenant Role
// sees too; Story 3.1 Applications → Applications, which any Tenant Role sees, and later Epic 3
// stories the other Applications ones: Story 3.6 Applications → APIs, which any Tenant Role sees too;
// Story 7.7 Deployment → Log, for deployment.log.read, which only the Deployment Owner holds; Story 4.4
// Branding → Email provider, which any Tenant Role sees, read-only but for a Tenant Owner; Story 4.6 Authentication →
// Database, which any Tenant Role sees, its password policy read-only but for a Tenant Owner; Story 5.1 User management →
// Users, for tenant.users.read, which any Tenant Role holds; Story 6.1 Authentication → Passkeys, which any Tenant Role sees,
// read-only but for Editors and Owners; Story 5.6 User management → Roles, which any Tenant Role sees,
// read-only but for Editors and Owners; Story 5.7 User management → RBAC, the read-only matrix, which any Tenant Role sees;
// Story 6.4 Security → Multi-factor auth, after Signing keys, which any Tenant Role sees, read-only but for a Tenant Owner.

import type { AdminNavGroupId, AdminNavItem, Messages } from '@gatekeep/ui/admin';
import { apisPath } from './apis';
import { applicationsPath } from './applications';
import { databasePath } from './database';
import { emailProviderPath } from './emailProvider';
import { mfaPath } from './mfa';
import { passkeysPath } from './passkeys';
import type { Capability } from './capabilities';
import { DEPLOYMENT_LOGS_PATH } from './logs';
import { rbacPath } from './rbac';
import { rolesPath } from './roles';
import { usersPath } from './users';

type DeploymentCapability = Extract<Capability, `deployment.${string}`>;
type TenantCapability = Extract<Capability, `tenant.${string}`>;

/** Labels are catalogue keys whose value is text. */
type MessageKey = { [K in keyof Messages]: Messages[K] extends string ? K : never }[keyof Messages];

export type NavEntry =
  | { group: 'deployment'; label: MessageKey; href: string; requires: DeploymentCapability }
  | {
      group: Exclude<AdminNavGroupId, 'deployment'>;
      label: MessageKey;
      /** Built from the current path Tenant: Tenant items show only on a Tenant path. */
      href: (tenantId: string) => string;
      requires: TenantCapability;
    };

export const NAV: readonly NavEntry[] = [
  { group: 'deployment', label: 'navTenants', href: '/deployment/tenants', requires: 'deployment.tenants.read' },
  { group: 'deployment', label: 'navDeploymentLog', href: DEPLOYMENT_LOGS_PATH, requires: 'deployment.log.read' },
  {
    group: 'applications',
    label: 'applicationsTitle',
    href: applicationsPath,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'applications',
    label: 'apisTitle',
    href: apisPath,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'authentication',
    label: 'navDatabase',
    href: databasePath,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'authentication',
    label: 'navPasskeys',
    href: passkeysPath,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'users',
    label: 'usersTitle',
    href: usersPath,
    requires: 'tenant.users.read',
  },
  {
    group: 'users',
    label: 'rolesTitle',
    href: rolesPath,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'users',
    label: 'navRbac',
    href: (tenantId) => rbacPath(tenantId),
    requires: 'tenant.configuration.read',
  },
  {
    group: 'monitoring',
    label: 'navLogs',
    href: (tenantId) => `/tenants/${encodeURIComponent(tenantId)}/logs`,
    requires: 'tenant.logs.read',
  },
  {
    group: 'branding',
    label: 'navEmailProvider',
    href: emailProviderPath,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'security',
    label: 'navSigningKeys',
    href: (tenantId) => `/tenants/${encodeURIComponent(tenantId)}/signing-keys`,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'security',
    label: 'navMfa',
    href: mfaPath,
    requires: 'tenant.configuration.read',
  },
  {
    group: 'settings',
    label: 'navTenant',
    href: (tenantId) => `/tenants/${encodeURIComponent(tenantId)}/settings`,
    requires: 'tenant.configuration.read',
  },
];

/** The registry's items the Admin may reach now: held capabilities only, Tenant items only with a path Tenant. */
export function visibleItems(
  registry: readonly NavEntry[],
  has: (capability: Capability) => boolean,
  tenantId: string | null,
  messages: Readonly<Messages>,
): AdminNavItem[] {
  const items: AdminNavItem[] = [];
  for (const entry of registry) {
    if (!has(entry.requires)) continue;
    if (entry.group === 'deployment') {
      items.push({ group: entry.group, label: messages[entry.label], href: entry.href });
    } else if (tenantId !== null) {
      items.push({ group: entry.group, label: messages[entry.label], href: entry.href(tenantId) });
    }
  }
  return items;
}

// The rule above, checked by tsc in the build: each entry must fail to type-check. Never called.
function navTypeRules(): NavEntry[] {
  return [
    // @ts-expect-error A Deployment item can't require a Tenant capability.
    { group: 'deployment', label: 'navDeployment', href: '/', requires: 'tenant.configuration.read' },
    // @ts-expect-error A Tenant group item can't require a Deployment capability.
    { group: 'applications', label: 'navApplications', href: (tenant: string) => `/tenants/${tenant}`, requires: 'deployment.tenants.read' },
  ];
}
