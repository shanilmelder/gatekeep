// The Users page's field search (Story 5.1, FR-30, UX-DR12): one field and one value, kept in the URL as `field` and
// `value`, and the API query they stand for. No query bar, lucene label, Organization filter or bulk actions: the
// Design Delta removes them. The server validates every value again and answers anything malformed with 400
// invalid_request.
//
// Story 5.2 adds the User detail's path, its Sessions' method labels and the last login's relative time.
//
// Story 5.3 adds the Create user email's refusal reasons and when a User's page offers Send verification.
//
// Story 5.4 adds the Blocked status, the Actions menu's items and where focus goes after a Session is revoked.
//
// This module is plain TypeScript with type-only imports, so Node runs its tests directly (test/users.test.mjs).

import type { UserResponse, UsersQuery } from '@gatekeep/api-client';

/** The fields Users are searched by, in the select's order. */
export const USER_FIELDS = ['email', 'user', 'connection', 'status'] as const;

export type UserField = (typeof USER_FIELDS)[number];

/** The field the search starts on when the URL names none. */
export const DEFAULT_FIELD: UserField = 'email';

/** A search: its field and its value, which is empty for no filter. */
export interface UserSearch {
  field: UserField;
  value: string;
}

/** The Users page of a Tenant. */
export function usersPath(tenantId: string): string {
  return `/tenants/${encodeURIComponent(tenantId)}/users`;
}

/** One User's detail page (Story 5.2). */
export function userPath(tenantId: string, userId: string): string {
  return `${usersPath(tenantId)}/${encodeURIComponent(userId)}`;
}

const DETAIL_PATH = /^\/tenants\/[^/]+\/users\/([^/]+)$/;

/**
 * The User a detail path names, decoded once, or as written when its escapes don't decode, so the server answers it as
 * the unknown User it is; null on any other path.
 */
export function userOfPath(path: string): string | null {
  const match = DETAIL_PATH.exec(path);
  if (!match) return null;
  try {
    return decodeURIComponent(match[1]!);
  } catch {
    return match[1]!;
  }
}

/** The label key of a Session's authentication method (RFC 8176), or null for one shown as stored. */
export function methodLabel(method: string): 'userSessionMethodPassword' | null {
  return method === 'pwd' ? 'userSessionMethodPassword' : null;
}

const UNITS: readonly [Intl.RelativeTimeFormatUnit, number][] = [
  ['year', 365 * 24 * 3600],
  ['month', 30 * 24 * 3600],
  ['week', 7 * 24 * 3600],
  ['day', 24 * 3600],
  ['hour', 3600],
  ['minute', 60],
  ['second', 1],
];

/**
 * How long ago `iso` was from `now`, in the largest whole unit, such as "2 minutes ago", in `locale` (the browser's when
 * left out). A time ahead of `now`, from a clock slightly ahead of the browser's, is now; twelve months or more are
 * years. A time that isn't one is shown as written.
 */
export function ago(iso: string, now: number = Date.now(), locale?: string): string {
  const then = new Date(iso).getTime();
  if (Number.isNaN(then)) return iso;
  const seconds = Math.min(0, Math.round((then - now) / 1000));
  const format = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' });
  for (const [unit, size] of UNITS) {
    const count = Math.trunc(seconds / size);
    // 360 to 364 days are 12 months by this count: a year, not "12 months ago".
    if (unit === 'month' && Math.abs(count) >= 12) return format.format(-1, 'year');
    if (Math.abs(seconds) >= size || unit === 'second') return format.format(count, unit);
  }
  return iso;
}

/** Whether `value` is one of the fields. */
export function isField(value: unknown): value is UserField {
  return typeof value === 'string' && (USER_FIELDS as readonly string[]).includes(value);
}

/**
 * The search the URL's `field` and `value` hold. A field that isn't one of them is the default one; a value is
 * trimmed. With no value there is no filter, whatever the field.
 */
export function searchOf(params: { field: string | null; value: string | null }): UserSearch {
  return { field: isField(params.field) ? params.field : DEFAULT_FIELD, value: (params.value ?? '').trim() };
}

/** Whether a search filters at all: a value is set. */
export function isFiltered(search: UserSearch): boolean {
  return search.value.trim() !== '';
}

/** The URL parameters for a search: its field and value, or neither when it has no value. */
export function paramsOf(search: UserSearch): { field: string | null; value: string | null } {
  const value = search.value.trim();
  return value === '' ? { field: null, value: null } : { field: search.field, value };
}

/** The URL parameters that clear the search: neither field nor value. */
export const CLEARED = { field: null, value: null } as const;

/** Whether a draft can be searched: Search with an empty value is an inline error and sends nothing. */
export function canSearch(draft: UserSearch): boolean {
  return draft.value.trim() !== '';
}

/**
 * The API query a search stands for: its field and value together, or neither for no filter. Every field's values but
 * an email's are a closed, lower-case set the server matches exactly, so those are lower-cased; an email is matched
 * ignoring case already, and is sent as typed.
 */
export function queryOf(search: UserSearch): UsersQuery {
  const { field, value } = searchOf(search);
  if (value === '') return {};
  return { field, value: field === 'email' ? value : value.toLowerCase() };
}

/**
 * A User's status as its badge tones it: Active on ok, Unverified on warn, Blocked on bad (Story 5.4). A new status fails
 * to compile until it has one.
 */
export function statusTone(status: UserResponse['status']): 'active' | 'pending' | 'blocked' {
  switch (status) {
    case 'active':
      return 'active';
    case 'unverified':
      return 'pending';
    case 'blocked':
      return 'blocked';
    default:
      return unknownStatus(status);
  }
}

/** The label key of a User's status. A new status fails to compile until it has one. */
export function statusLabel(status: UserResponse['status']): 'usersStatusActive' | 'usersStatusUnverified' | 'statusBlocked' {
  switch (status) {
    case 'active':
      return 'usersStatusActive';
    case 'unverified':
      return 'usersStatusUnverified';
    case 'blocked':
      return 'statusBlocked';
    default:
      return unknownStatus(status);
  }
}

/** Why the server refused a created User's email (Story 5.3): required, too_long or invalid. */
export type CreateUserReason = 'required' | 'too_long' | 'invalid';

/** The reason a 400 `user_invalid` gives for the email, read as one of the three; a missing or new one is invalid. */
export function createUserReason(reason: unknown): CreateUserReason {
  return reason === 'required' || reason === 'too_long' ? reason : 'invalid';
}

/**
 * Whether a User's page offers Send verification (Story 5.3): to an Admin holding tenant.users.manage, for a User still
 * unverified. The server decides again, and refuses a verified User or one with a password with 409.
 */
export function canSendVerification(status: UserResponse['status'], canManage: boolean): boolean {
  return canManage && status === 'unverified';
}

/** One item of a User's Actions menu (Stories 5.4, 5.5, 5.8 and 5.9), in the menu's order. */
export type UserAction = 'sendVerification' | 'block' | 'unblock' | 'export' | 'erase' | 'delete';

/**
 * The Actions menu's items for a User (Story 5.4). With tenant.users.manage: Send verification email while unverified, then
 * Block user, or Unblock user for a blocked User. With tenant.user_data.export (Story 5.8), Owners only: Export data,
 * whatever the status. With tenant.user_data.erase (Story 5.9), Owners only: Erase data, whatever the status. With
 * tenant.users.manage again (Story 5.5): Delete user last, whatever the status. The server decides each again.
 */
export function userActions(
  status: UserResponse['status'],
  canManage: boolean,
  canExport = false,
  canErase = false,
): UserAction[] {
  const actions: UserAction[] = [];
  if (canSendVerification(status, canManage)) actions.push('sendVerification');
  if (canManage) actions.push(status === 'blocked' ? 'unblock' : 'block');
  if (canExport) actions.push('export');
  if (canErase) actions.push('erase');
  if (canManage) actions.push('delete');
  return actions;
}

/**
 * The file name a User's export is saved under (Story 5.8): the one the server's Content-Disposition names, when it names a
 * plain `gatekeep-user-….json`, else one built from the User's ID, so a download never takes a name the page didn't expect.
 */
export function exportFileName(disposition: string | null, userId: string): string {
  const named = /filename="([A-Za-z0-9_.-]+)"/.exec(disposition ?? '')?.[1];
  if (named && /^gatekeep-user-usr_[a-z2-7]{26}-\d{8}T\d{6}Z\.json$/.test(named)) return named;
  return `gatekeep-user-${userId}.json`;
}

/**
 * Where focus goes after a Session row at `index` of `count` is revoked and gone (Story 5.4): the row that takes its
 * place, the new last row when it was the last, or null for the tab when none is left.
 */
export function focusAfterRevoke(index: number, count: number): number | null {
  const left = count - 1;
  if (left <= 0) return null;
  return Math.min(index, left - 1);
}

function unknownStatus(status: never): never {
  throw new Error(`A User status with no badge: ${String(status)}`);
}
