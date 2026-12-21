// Browser tests for the built surfaces, run in the tests container. Chromium is the one the
// tests image installed at build time, at the version the catalog pins, so nothing is
// downloaded here.
//
// Story 1.13: each app's built dist is served by `vite preview` on a local port, the way the
// Deployment serves it: from its own origin (surfaces.spec.ts).
// Story 1.14: the shared controls fixture's dist is served the same way (controls.spec.ts).
// Story 1.15: the data display is served from the same fixture build at ?page=data (data.spec.ts).
// Story 1.16: the overlays and feedback, from the same build at ?page=overlay (overlay.spec.ts).
// Story 1.17: the drawer and menu, from the same build at ?page=drawer (drawer.spec.ts).
// Story 1.18: the Hosted building blocks and screens, from the same build at ?page=hosted
// (hosted.spec.ts).
// Story 1.20: the built Admin Dashboard is also served by the built Host.Admin itself, because
// the CSP and the other AD-21 headers under test are the host's own (admin-csp.spec.ts).
// Story 1.21: the Bootstrap screen on that same host, with its API intercepted (bootstrap.spec.ts).
// Story 1.22: credential setup on that same host, with a virtual authenticator (credential-setup.spec.ts).
// Story 1.23: Admin sign-in and sign-out on that same host, with a virtual authenticator (signin.spec.ts).
// Story 1.25: the Admin shell's parts, from the fixture build at ?page=shell (shell.spec.ts), and
// the shell itself on that same host, with its API intercepted and a virtual authenticator for
// Session renewal (admin-shell.spec.ts).
// Story 1.26: Your credentials and the re-authentication gate (admin-credentials.spec.ts), and
// Admin Recovery Codes (admin-recovery.spec.ts), on that same host.
// Story 1.27: creating and listing Tenants, with Session renewal on a real form (admin-tenants.spec.ts), on that same host.
// Story 1.28: the Tenant switcher, the landing rules, Tenant settings' environment and the mismatch banner (admin-tenant-switcher.spec.ts), on that same host.
// Story 1.29: deleting a Tenant, retrying its deletion and the lost-Tenant banner (admin-tenant-delete.spec.ts), on that same host.
// Story 7.4: a Tenant's Logs, its field search, URL, Load more and sidebar item (admin-logs.spec.ts), on that same host.
// Story 9.1: the Signing keys page, its JWKS sample and its failures (admin-signing-keys.spec.ts), on that same host.
// Story 4.4: the Email provider page, its kind cards, save and removal (admin-email-provider.spec.ts), on that same host.
// Story 5.1: a Tenant's Users, its field search, URL, Load more, empty states and sidebar item (admin-users.spec.ts), on that same host.
// Story 5.2: one User's detail, its URL tabs, Sessions table, empty and refused states (admin-user-detail.spec.ts), on that same host.
// Story 5.6: the Roles list, Create role and a Role's page with its Permissions (admin-roles.spec.ts), on that same host.
// Story 5.7: the RBAC page's read-only matrix of an API's Permissions and Roles (admin-rbac.spec.ts), on that same host.
// Story 6.1: the Passkeys page and its offer switch (admin-passkeys.spec.ts), on that same host.
// Story 6.4: the Multi-factor auth page, its policy and Factors, and lowering's confirming modal (admin-mfa.spec.ts), on that same host.
// Story 4.1: the built Hosted Login bundle is served as Host.Hosted serves it, step JSON and theme
// injected under the AD-21 headers, by hosted-step-server.mjs (hosted-step.spec.ts), and the
// hosted-login surface tests run against that same server rather than `vite preview`.
// Story 4.7: sign-up, the strength meter and email verification's steps (hosted-signup.spec.ts), on that same server.
// Story 4.9: the Password step and its identifier chip (hosted-signin.spec.ts), on that same server.
// Story 4.11: password reset's steps (hosted-reset.spec.ts), on that same server.
// Story 4.13: logout's confirmation and completed logout (hosted-logout.spec.ts), on that same server.
// Story 5.3: an Admin-created User's setup link, Set password and its Password set (hosted-setup.spec.ts), on that same server.
// Story 5.4: Blocked account after a blocked User's correct password (hosted-blocked.spec.ts), on that same server.
// Story 6.1: the Passkey offer after a verified email, with a virtual authenticator (hosted-passkey.spec.ts), on that same server.
// Story 6.2: "Save your recovery codes" after a first Passkey (hosted-recovery-codes.spec.ts), on that same server.
// Story 6.3: Passkey sign-in at Login, with a virtual authenticator (hosted-passkey-signin.spec.ts), on that same server.
// Story 6.5a: the enrolment email check, the Factor choice and the required Passkey, with a virtual authenticator (hosted-enrolment.spec.ts), on that same server.
// Story 6.9b: email recovery's offer, cancel and enrol link pages, with a virtual authenticator (hosted-email-recovery.spec.ts), on that same server.

import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from '@playwright/test';

const here = path.dirname(fileURLToPath(import.meta.url));

// Hosted Login is served by hosted-step-server.mjs, at /login/, as Host.Hosted serves it; the Admin
// Dashboard by `vite preview`.
const surfaces = [
  { name: 'hosted-login', port: 4310, url: '/login/', command: 'node hosted-step-server.mjs 4310' },
  { name: 'admin-dashboard', port: 4311, url: '/', command: 'pnpm --dir ../../apps/admin-dashboard exec vite preview --host 127.0.0.1 --port 4311 --strictPort' },
];
const hostedStep = surfaces[0]!;
const fixture = { name: 'controls', port: 4312 };

const adminHost = { port: 4313, healthPort: 4314 };

const built = [
  ...surfaces.map(({ name }) => `../../apps/${name}/dist/index.html`),
  'fixture/dist/index.html',
];
for (const file of built) {
  if (!existsSync(path.join(here, file))) {
    throw new Error(`${path.relative(path.join(here, '../..'), path.join(here, file))} is missing: build first (pnpm -r build).`);
  }
}

export default defineConfig({
  testDir: '.',
  forbidOnly: true,
  retries: 0,
  reporter: [['list']],
  use: { browserName: 'chromium', headless: true },
  projects: [
    ...surfaces.map(({ name, port }) => ({
      name,
      // Every spec that isn't another project's own, so a new spec runs by default.
      testMatch: '*.spec.ts',
      testIgnore: ['hosted-step.spec.ts', 'admin-csp.spec.ts', 'bootstrap.spec.ts', 'credential-setup.spec.ts', 'signin.spec.ts', 'controls.spec.ts', 'data.spec.ts', 'overlay.spec.ts', 'drawer.spec.ts', 'hosted.spec.ts', 'shell.spec.ts', 'admin-shell.spec.ts', 'admin-credentials.spec.ts', 'admin-recovery.spec.ts', 'admin-tenants.spec.ts', 'admin-tenant-switcher.spec.ts', 'admin-tenant-delete.spec.ts', 'admin-logs.spec.ts', 'admin-signing-keys.spec.ts', 'admin-applications.spec.ts', 'admin-apis.spec.ts', 'admin-email-provider.spec.ts', 'admin-database.spec.ts', 'admin-connections.spec.ts', 'admin-users.spec.ts', 'admin-user-detail.spec.ts', 'admin-roles.spec.ts', 'admin-rbac.spec.ts', 'hosted-signup.spec.ts', 'hosted-signin.spec.ts', 'hosted-reset.spec.ts', 'hosted-logout.spec.ts', 'hosted-setup.spec.ts', 'hosted-blocked.spec.ts', 'hosted-passkey.spec.ts', 'admin-passkeys.spec.ts', 'admin-mfa.spec.ts', 'hosted-recovery-codes.spec.ts', 'hosted-passkey-signin.spec.ts', 'hosted-enrolment.spec.ts', 'hosted-email-recovery.spec.ts'],
      use: { baseURL: `http://127.0.0.1:${port}` },
    })),
    // Hosted Login's step pages (Story 4.1), on the built bundle as Host.Hosted serves it.
    { name: 'hosted-step', testMatch: 'hosted-step.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // Sign-up and email verification (Story 4.7), on the same harness.
    { name: 'hosted-signup', testMatch: 'hosted-signup.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // Password sign-in (Story 4.9), on the same harness.
    { name: 'hosted-signin', testMatch: 'hosted-signin.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // Password reset (Story 4.11), on the same harness.
    { name: 'hosted-reset', testMatch: 'hosted-reset.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // Logout (Story 4.13), on the same harness.
    { name: 'hosted-logout', testMatch: 'hosted-logout.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // An Admin-created User's setup link (Story 5.3), on the same harness.
    { name: 'hosted-setup', testMatch: 'hosted-setup.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // Blocked account (Story 5.4), on the same harness.
    { name: 'hosted-blocked', testMatch: 'hosted-blocked.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // Story 6.1: the Passkey offer, at localhost: an IP address is never a WebAuthn RP ID.
    { name: 'hosted-passkey', testMatch: 'hosted-passkey.spec.ts', use: { baseURL: `http://localhost:${hostedStep.port}` } },
    // Story 6.2: "Save your recovery codes", on the same harness.
    { name: 'hosted-recovery-codes', testMatch: 'hosted-recovery-codes.spec.ts', use: { baseURL: `http://127.0.0.1:${hostedStep.port}` } },
    // Story 6.3: Passkey sign-in at Login, at localhost for the same reason as the offer.
    { name: 'hosted-passkey-signin', testMatch: 'hosted-passkey-signin.spec.ts', use: { baseURL: `http://localhost:${hostedStep.port}` } },
    // Story 6.5a: the enrolment email check, the Factor choice and the required Passkey, at localhost for the same reason.
    { name: 'hosted-enrolment', testMatch: 'hosted-enrolment.spec.ts', use: { baseURL: `http://localhost:${hostedStep.port}` } },
    // Story 6.9b: email recovery's link pages and the enrol page's new Passkey, at localhost for the same reason.
    { name: 'hosted-email-recovery', testMatch: 'hosted-email-recovery.spec.ts', use: { baseURL: `http://localhost:${hostedStep.port}` } },
    { name: fixture.name, testMatch: 'controls.spec.ts', use: { baseURL: `http://127.0.0.1:${fixture.port}` } },
    // The data display (Story 1.15), on the same fixture build at ?page=data.
    { name: 'data', testMatch: 'data.spec.ts', use: { baseURL: `http://127.0.0.1:${fixture.port}` } },
    // The overlays and feedback (Story 1.16), on the same fixture build at ?page=overlay.
    { name: 'overlay', testMatch: 'overlay.spec.ts', use: { baseURL: `http://127.0.0.1:${fixture.port}` } },
    // The drawer and menu (Story 1.17), on the same fixture build at ?page=drawer.
    { name: 'drawer', testMatch: 'drawer.spec.ts', use: { baseURL: `http://127.0.0.1:${fixture.port}` } },
    // The Hosted building blocks and screens (Story 1.18), on the same fixture build at ?page=hosted.
    { name: 'hosted', testMatch: 'hosted.spec.ts', use: { baseURL: `http://127.0.0.1:${fixture.port}` } },
    // The Admin shell's parts (Story 1.25), on the same fixture build at ?page=shell.
    { name: 'shell', testMatch: 'shell.spec.ts', use: { baseURL: `http://127.0.0.1:${fixture.port}` } },
    {
      name: 'admin-host',
      testMatch: 'admin-csp.spec.ts',
      use: { baseURL: `http://127.0.0.1:${adminHost.port}` },
    },
    // The Bootstrap screen (Story 1.21), on the same built Host.Admin, its API answered by route interception.
    {
      name: 'bootstrap',
      testMatch: 'bootstrap.spec.ts',
      use: { baseURL: `http://127.0.0.1:${adminHost.port}` },
    },
    // Admin credential setup (Story 1.22), on the same host with its API intercepted, from
    // localhost: WebAuthn takes no IP address as an RP ID. A Chromium virtual authenticator
    // answers the browser's own passkey sheet.
    {
      name: 'credential-setup',
      testMatch: 'credential-setup.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // Admin sign-in and sign-out (Story 1.23), the same way: from localhost, with a virtual
    // authenticator holding a resident credential.
    {
      name: 'signin',
      testMatch: 'signin.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // The Admin shell (Story 1.25), the same way: from localhost, with a virtual authenticator
    // answering Session renewal's sheet.
    {
      name: 'admin-shell',
      testMatch: 'admin-shell.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // Your credentials and the re-authentication gate (Story 1.26), the same way: from localhost,
    // with a virtual authenticator answering both sheets.
    {
      name: 'admin-credentials',
      testMatch: 'admin-credentials.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // Admin Recovery Codes (Story 1.26): the entry on sign-in and the display at setup, from localhost.
    {
      name: 'admin-recovery',
      testMatch: 'admin-recovery.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // Creating and listing Tenants (Story 1.27), from localhost, with a virtual authenticator
    // answering the Session renewal a real form's POST meets.
    {
      name: 'admin-tenants',
      testMatch: 'admin-tenants.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // Switching Tenants and the environment label (Story 1.28), from localhost, with a virtual
    // authenticator answering the Prod removal's sheet.
    {
      name: 'admin-tenant-switcher',
      testMatch: 'admin-tenant-switcher.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // Deleting a Tenant and the lost-Tenant banner (Story 1.29), from localhost, with a virtual
    // authenticator answering the deletion's sheet.
    {
      name: 'admin-tenant-delete',
      testMatch: 'admin-tenant-delete.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's Logs (Story 7.4), from localhost, with the API intercepted.
    {
      name: 'admin-logs',
      testMatch: 'admin-logs.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // The Signing keys page (Story 9.1), from localhost, as the other Tenant pages are.
    {
      name: 'admin-signing-keys',
      testMatch: 'admin-signing-keys.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's Applications (Story 3.1), from localhost, with the API intercepted.
    {
      name: 'admin-applications',
      testMatch: 'admin-applications.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's APIs and their Permissions (Story 3.6), from localhost, with the API intercepted.
    {
      name: 'admin-apis',
      testMatch: 'admin-apis.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's email provider (Story 4.4), from localhost, with the API intercepted and a virtual authenticator.
    {
      name: 'admin-email-provider',
      testMatch: 'admin-email-provider.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's database Connection and its Sign-up settings (Story 4.6), from localhost, with the API intercepted.
    {
      name: 'admin-database',
      testMatch: 'admin-database.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // An Application's Connections and the database Connection's Applications (Story 4.12), from localhost, with the API intercepted.
    {
      name: 'admin-connections',
      testMatch: 'admin-connections.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's Users and their field search (Story 5.1), from localhost, with the API intercepted.
    {
      name: 'admin-users',
      testMatch: 'admin-users.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // One User's profile and live Sessions (Story 5.2), from localhost, with the API intercepted.
    {
      name: 'admin-user-detail',
      testMatch: 'admin-user-detail.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's Roles and their Permissions (Story 5.6), from localhost, with the API intercepted.
    {
      name: 'admin-roles',
      testMatch: 'admin-roles.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's RBAC matrix (Story 5.7), from localhost, with the API intercepted.
    {
      name: 'admin-rbac',
      testMatch: 'admin-rbac.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's Passkeys page and its offer switch (Story 6.1), from localhost, with the API intercepted.
    {
      name: 'admin-passkeys',
      testMatch: 'admin-passkeys.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
    // A Tenant's Multi-factor auth page and lowering's confirming modal (Story 6.4), from localhost, with the API intercepted.
    {
      name: 'admin-mfa',
      testMatch: 'admin-mfa.spec.ts',
      use: { baseURL: `http://localhost:${adminHost.port}` },
    },
  ],
  webServer: [
    ...surfaces.map(({ port, url, command }) => ({
      command,
      url: `http://127.0.0.1:${port}${url}`,
      reuseExistingServer: false,
      timeout: 60_000,
    })),
    {
      command: `pnpm exec vite preview --config fixture/vite.config.ts --host 127.0.0.1 --port ${fixture.port} --strictPort`,
      url: `http://127.0.0.1:${fixture.port}/`,
      reuseExistingServer: false,
      timeout: 60_000,
    },
    {
      command: `node admin-host.mjs ${adminHost.port} ${adminHost.healthPort}`,
      url: `http://127.0.0.1:${adminHost.port}/`,
      reuseExistingServer: false,
      timeout: 60_000,
    },
  ],
});
