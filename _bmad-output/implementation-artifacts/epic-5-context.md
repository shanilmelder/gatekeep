# Epic 5 Context: Users and RBAC

<!-- Generated from planning artifacts. Regenerate with compile-epic-context if planning docs change. -->

## Goal

Give Admins the tools to find and administer a Tenant's Users, and give Tenants role-based access control for their own APIs. Admins search Users by field, view a User's profile and Sessions, and create, block, unblock, revoke and delete Users. Tenant Editors group API Permissions into Roles, assign them to Users, and see effective Permissions in access tokens. Tenant Owners can export or erase a person's data to meet GDPR-style requests without breaking the tamper-evident Log. Every action is Tenant-isolated, logged with the acting Admin, and never exposes a credential-equivalent value.

## Stories

- Story 5.1: Search Users by field
- Story 5.2: View a User's profile and Sessions
- Story 5.3: Create a User and send verification
- Story 5.4: Block, unblock and revoke a User
- Story 5.5: Delete a User
- Story 5.6: Manage Roles
- Story 5.7: Assign Roles and put Permissions in tokens
- Story 5.8: Export a User's data
- Story 5.9: Erase a User's data

## Requirements & Constraints

- **No credential-equivalent value** appears in any Dashboard or Management API response, or in an export. That covers passwords, secrets, tokens, Session identifiers, hashes, reset and verification links, codes, Recovery Codes and TOTP seeds.
- **Tenant isolation:** the same email in two Tenants is two unrelated Users. Searching one Tenant returns only its own Users. Another Tenant's User ID shows "This no longer exists." and leaks nothing.
- **Capabilities, enforced server-side:**
  - Viewers can read Users and Roles.
  - Editors and Owners can manage Users and Roles.
  - Only Owners can export or erase User data. Editors are refused, and Viewers see no export or erase controls.
  - A generated test denies every role every action outside the capability table.
- **Search:** filter by one field (email, user ID, Connection or status) plus a value. Results are cursor-paged at 50, and the values stay in the URL. There is no query syntax.
- **Create User:** the User starts unverified, and an Editor can then send verification. A duplicate email in the Tenant shows an inline error. That is acceptable because this is an Admin-only path.
- **Block, delete and revoke** apply FR-48 through `RevokeAccess`. All Sessions and Token Families end, but access tokens stay valid until they expire.
  - A blocked User sees Blocked account only after valid credentials. Otherwise they get the generic failure. An unblocked User signs in normally.
  - An Admin block has no self-service unlock.
- **Deletion:** requires typed confirmation of the User's email. It removes the User's data, and the Log keeps its record by internal reference.
- **Logging:** create, block, unblock, delete, send verification, Session or refresh-token revocation, Role changes, export and erasure all write to the Log with the acting Admin.
- **RBAC:**
  - Role names are unique per Tenant.
  - A Role can hold only Permissions from this Tenant's APIs. The server refuses other Permissions, and always refuses Management API Permissions.
  - With RBAC on for an API, a User's effective Permissions appear in access tokens for it. A removed Role or Permission is absent from the next token or refresh.
- **Registry tests that grow with the schema:** every `tenant` table holding a User reference must have a delete path. Every `tenant` table holding personal data must be in the export and have an erase path. A table added later fails until it has them.

## Technical Decisions

- **Ownership:**
  - Identity owns `user` and the typed credential tables.
  - Directory owns `role`, `role_permission` and `user_role`, alongside `api` and `permission`.
  - Sessions owns `user_session`, `authorization` and `token`.
  - Audit owns `audit_event` and `audit_detail`.
  - User RBAC lives in Directory, separate from Admin Tenant Roles. There is no authorization engine.
  - Each new table's registry entry, RLS policies and grants go in the same migration. Foreign keys between `tenant` tables are composite and include `tenant_id`.
- **Hosts and grants:**
  - Admin routes run in `Host.Admin` under `/api/v1/tenants/{tenantId}/...`. The Dashboard and Management API share one route set.
  - `user.blocked_at` is writable only by `gk_admin` and `gk_worker`. A write from `gk_hosted` must fail at the database.
- **Mutations:** every change is one `CommandContext` command that writes state and its Audit event together. Authorization runs in the handler. Errors use RFC 9457 with `code` and `traceId`. Public IDs carry a type prefix, such as `usr_`.
- **Revocation:** `ISessions.RevokeAccess(context, scope, exceptSessionId)` is the only path. User blocked or deleted, and Admin revoke, are FR-48 triggers, so the generated trigger walk must show each one calls it.
- **Delete and erase run as Operations:**
  - Cross-module work is an Operation owned by Operations. It returns `202` with an `operation` resource, the Dashboard polls it, and one Operation is active per scope and type.
  - Steps are idempotent. Retry re-checks authoritative state and repeats only failed steps.
  - Cross-module deletion is never a database cascade.
- **Export:** export is not an Operation. `Host.Admin` builds it during the request through Management's existing edges and streams it with `no-store`. No copy is kept on the server.
- **Audit and erasure:**
  - The `audit_event` envelope holds only type codes and internal references, and it is immutable and hash-chained.
  - Personal data lives in `audit_detail`, outside the hash. Erasure deletes `audit_detail` rows (`gk_worker` has that delete) and personal data, leaves the envelope and chain unchanged, and writes an event by internal reference.
  - Event codes follow `{domain}.{object}.{action}`.
  - A Log search by User or email resolves to the internal reference first.
- **Tokens:** Permissions and Roles are read from current state at every token issue and refresh. Management API Permissions are granted only to machine-to-machine Applications, never through Roles.

## UX & Interaction Patterns

- **Users list:** field search uses a `select` plus a value. The empty Tenant shows "No users yet" with Create user. No matches shows "No results" with Clear filters. Row click opens the detail page.
- **Design Delta:**
  - Users: remove Import, Export, the bulk bar, the Organization filter, the lucene label and the query bar.
  - User detail: remove Linked accounts, metadata editors, Impersonate, "Change password", "Generate recovery code" and the Organizations tab.
  - Roles and RBAC: remove the organization-based sample roles.
- **User detail tabs** are URL-addressable:
  - Details shows missing values as "—".
  - Sessions & devices shows "No active sessions" when empty. Revoke removes the row and shows a `toast`.
  - Roles & permissions shows "No roles assigned" with Assign.
- **Actions menu:** items depend on status, so the menu shows Block or Unblock. Block and Delete open a `modal`. Delete uses typed confirmation, and Confirm stays disabled until the email matches exactly. The helper names what to type.
- **Export or erase:** shown to Tenant Owners only. Export downloads a file. Erasure states that the Log record is kept.
- **Roles:** "No roles yet" with Create role, and a duplicate name shows an inline error. If no API has Permissions, the RBAC empty state links to APIs.
- **Read-only access:**
  - Viewers see values read-only with no action buttons, plus the banner "You have view-only access to this Tenant."
  - Empty states show no button to roles that can't take the action.
  - Hiding controls is never the security control.
- **General rules:**
  - Destructive buttons always lead to a `modal`, which is one level deep, traps focus and returns focus to the trigger or the next row.
  - Completed actions show a 2.4-second `toast`.
  - Tables use real semantics and are paged at 50.
  - Every control is keyboard-operable with `focus-ring`.
  - Banned: drag and drop, infinite scroll, modals over modals, and controls for deferred features such as impersonation and bulk actions.

## Cross-Story Dependencies

- **Within the epic:**
  - 5.1 and 5.2 provide the list and detail pages that 5.3, 5.4, 5.5, 5.8 and 5.9 act from.
  - 5.6 creates `role` and `role_permission`, which 5.7 needs before it adds `user_role` and the token claims.
  - 5.5 and 5.9 both run as Operations and share the per-table registry approach with 5.8.
- **From earlier epics:**
  - Epic 1: the capability table, Tenant-scoped routes, Operations (`operation` and `operation_step`), the Audit appender and chain, the cross-Tenant suite with its route and artifact registries, and the canary scan.
  - Epic 2: `user`, `user_session`, `authorization`, `token` and `RevokeAccess` with the FR-48 trigger walk.
  - Epic 3: APIs, Permissions and the per-API RBAC setting.
  - Epic 4: verification email through the job pipeline, Hosted Login screens including the Blocked account step, and sign-in.
- **For later epics:**
  - Story 6.10 adds Factor and Passkey reset, and 6.11 adds the Passkey-only enrolment link.
  - Story 6.10 and Story 17.3 extend the no-secret response scan to Factors and the Management API.
  - Epic 7 adds Log search and User history (7.6).
  - Story 16.9's self-service account deletion feeds the same deletion Operation.
