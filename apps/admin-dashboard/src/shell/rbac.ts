// Role assignment and the RBAC page (Story 5.7): the RBAC page's path and API choice, the Assign modal's Roles, and the
// matrix's cells. Feedback only: the server decides every request.
//
// Plain TypeScript with no import, so Node runs its tests directly (test/rbac.test.mjs).

/** The URL parameter the RBAC page keeps its API in. */
export const RBAC_API_PARAM = 'api';

/** The Tenant's RBAC page, on one API when `apiId` is given. */
export function rbacPath(tenantId: string, apiId?: string): string {
  const base = `/tenants/${encodeURIComponent(tenantId)}/rbac`;
  return apiId === undefined ? base : `${base}?${RBAC_API_PARAM}=${encodeURIComponent(apiId)}`;
}

/** One API as the RBAC page reads it: the API detail's API and Permissions. */
export interface RbacApi {
  api: { id: string; name: string; builtIn: boolean };
  permissions: readonly unknown[];
}

/** One API the RBAC page's select offers. */
export interface RbacApiChoice {
  id: string;
  name: string;
}

const byNameThenId = (a: { id: string; name: string }, b: { id: string; name: string }) =>
  a.name.localeCompare(b.name) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0);

/** The RBAC page's APIs: never the built-in Management API, whose Permissions no Role holds, and only one with a Permission, by name. */
export function rbacApiChoices(apis: readonly RbacApi[]): RbacApiChoice[] {
  return apis
    .filter((detail) => !detail.api.builtIn && detail.permissions.length > 0)
    .map((detail) => ({ id: detail.api.id, name: detail.api.name }))
    .sort(byNameThenId);
}

/**
 * The API the page shows: the one the URL names, whatever it is, so the server answers an unknown one as the unknown API
 * it is; with none named, the first choice; with no choice, none.
 */
export function chosenApi(choices: readonly RbacApiChoice[], named: string | null): string | null {
  if (named !== null && named !== '') return named;
  return choices[0]?.id ?? null;
}

/** Whether a matrix Role holds the Permission `value`. */
export function holds(role: { values: readonly string[] }, value: string): boolean {
  return role.values.includes(value);
}

/** One Role as the Assign modal reads it from the Roles list. */
export interface AssignableRole {
  id: string;
  name: string;
}

/** The Assign modal's Roles: those the User doesn't hold yet, by name, compared case-insensitively, then ID. */
export function assignableRoles<R extends AssignableRole>(roles: readonly R[], held: readonly { id: string }[]): R[] {
  const holding = new Set(held.map((role) => role.id));
  return roles
    .filter((role) => !holding.has(role.id))
    .sort((a, b) => a.name.toLowerCase().localeCompare(b.name.toLowerCase()) || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/** The User's Roles once one is removed. */
export function rolesWithout<R extends { id: string }>(roles: readonly R[], roleId: string): R[] {
  return roles.filter((role) => role.id !== roleId);
}
