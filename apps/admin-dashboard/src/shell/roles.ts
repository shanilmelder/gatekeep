// Roles (Story 5.6): the pages' paths, the browser's checks before a create or a save, what a save sends, and the Add
// permission modal's choices. The server's rules are the same: the name trimmed, then 1 to 100 characters with no control
// or format character (Unicode Cc or Cf, such as a zero-width space or a right-to-left override); the description trimmed,
// then 0 to 200 with none. Characters are counted in code points, as Postgres char_length counts them, so an emoji is one.
// This is feedback only: the server runs every rule again and decides every request.
//
// Plain TypeScript with no import, so Node runs its tests directly (test/roles.test.mjs).

export const ROLE_NAME_MAX_LENGTH = 100;
export const ROLE_DESCRIPTION_MAX_LENGTH = 200;

/** A control or format character: never in a name or description. */
const HIDDEN = /[\p{Cc}\p{Cf}]/u;

/** The length in code points, as Postgres char_length counts it: an astral character, such as an emoji, is one. */
function codePoints(text: string): number {
  return [...text].length;
}

export type RoleNameCheck = { kind: 'ok'; name: string } | { kind: 'empty' } | { kind: 'invalid' };

/** The trimmed name, or why it can't be one. */
export function checkRoleName(value: string): RoleNameCheck {
  const name = value.trim();
  if (name === '') return { kind: 'empty' };
  if (codePoints(name) > ROLE_NAME_MAX_LENGTH || HIDDEN.test(name)) return { kind: 'invalid' };
  return { kind: 'ok', name };
}

/** Whether `value`, trimmed, may be a Role's description: 0 to 200 characters with no control or format character. */
export function isRoleDescription(value: string): boolean {
  const text = value.trim();
  return codePoints(text) <= ROLE_DESCRIPTION_MAX_LENGTH && !HIDDEN.test(text);
}

/**
 * What a save sends: only the fields that differ from the stored Role once trimmed, or null when nothing does. The name
 * is assumed checked already.
 */
export function roleChanges(
  stored: { name: string; description: string },
  draft: { name: string; description: string },
): { name?: string; description?: string } | null {
  const changes: { name?: string; description?: string } = {};
  const name = draft.name.trim();
  const description = draft.description.trim();
  if (name !== stored.name) changes.name = name;
  if (description !== stored.description) changes.description = description;
  return Object.keys(changes).length > 0 ? changes : null;
}

/** The Tenant's Roles list. */
export function rolesPath(tenantId: string): string {
  return `/tenants/${encodeURIComponent(tenantId)}/roles`;
}

/** One Role's detail page. */
export function rolePath(tenantId: string, roleId: string): string {
  return `${rolesPath(tenantId)}/${encodeURIComponent(roleId)}`;
}

const DETAIL_PATH = /^\/tenants\/[^/]+\/roles\/([^/]+)$/;

/**
 * The Role a detail path names, decoded once, or as written when its escapes don't decode, so the server answers it as
 * the unknown Role it is; null on any other path.
 */
export function roleOfPath(path: string): string | null {
  const match = DETAIL_PATH.exec(path);
  if (!match) return null;
  try {
    return decodeURIComponent(match[1]!);
  } catch {
    return match[1]!;
  }
}

/** One Permission a Role holds, as the Role detail returns it. */
export interface HeldPermission {
  api: { id: string; name: string };
  value: string;
}

/** The Role's Permissions once one is removed: the one of that API with that value. */
export function permissionsWithout<P extends HeldPermission>(permissions: readonly P[], apiId: string, value: string): P[] {
  return permissions.filter((permission) => permission.api.id !== apiId || permission.value !== value);
}

/** One API as the Add permission modal reads it: the API detail's API and Permissions. */
export interface ApiWithPermissions {
  api: { id: string; name: string; builtIn: boolean };
  permissions: readonly { value: string; description: string }[];
}

/** One API the Add permission modal offers, with the Permissions of it the Role doesn't hold yet. */
export interface PermissionChoice {
  apiId: string;
  name: string;
  permissions: { value: string; description: string }[];
}

/**
 * The Add permission modal's APIs: never the built-in Management API, whose Permissions a Role never holds, and only an
 * API with a Permission the Role doesn't hold yet, by name. Each lists those Permissions in their order.
 */
export function permissionChoices(apis: readonly ApiWithPermissions[], held: readonly HeldPermission[]): PermissionChoice[] {
  const holds = new Set(held.map((permission) => `${permission.api.id} ${permission.value}`));
  return apis
    .filter((detail) => !detail.api.builtIn)
    .map((detail) => ({
      apiId: detail.api.id,
      name: detail.api.name,
      permissions: detail.permissions
        .filter((permission) => !holds.has(`${detail.api.id} ${permission.value}`))
        .map((permission) => ({ value: permission.value, description: permission.description })),
    }))
    .filter((choice) => choice.permissions.length > 0)
    .sort((a, b) => a.name.localeCompare(b.name) || (a.apiId < b.apiId ? -1 : a.apiId > b.apiId ? 1 : 0));
}
