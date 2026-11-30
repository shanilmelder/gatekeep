// The Users page's field search (Story 5.1, FR-30, UX-DR12): one field and one value, kept in the URL as `field` and
// `value`, and the API query they stand for. No query bar, lucene label, Organization filter or bulk actions: the
// Design Delta removes them. The server validates every value again and answers anything malformed with 400
// invalid_request.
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

/** The API query a search stands for: its field and value together, or neither for no filter. */
export function queryOf(search: UserSearch): UsersQuery {
  const { field, value } = searchOf(search);
  return value === '' ? {} : { field, value };
}

/** A User's status as its badge tones it: Active on ok, Unverified on warn. */
export function statusTone(status: UserResponse['status']): 'active' | 'pending' {
  return status === 'active' ? 'active' : 'pending';
}
