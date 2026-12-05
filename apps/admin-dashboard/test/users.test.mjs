// Story 5.1: the Users field search's URL-to-query mapping, on users.ts. Story 5.2: the User detail's path, its
// Sessions' method labels and the last login's relative time. Story 5.3: the Create user email's refusal reasons and when
// Send verification shows. Story 5.4: Blocked, the Actions menu's items and focus after a revoke. Node runs the TypeScript source directly, its types stripped. The browser tests (admin-users.spec.ts) drive the same module through the built dashboard; the
// server's own checks are the Isolation tests'.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  CLEARED,
  DEFAULT_FIELD,
  USER_FIELDS,
  ago,
  canSearch,
  canSendVerification,
  createUserReason,
  focusAfterRevoke,
  isField,
  isFiltered,
  methodLabel,
  paramsOf,
  queryOf,
  searchOf,
  statusLabel,
  statusTone,
  userActions,
  exportFileName,
  userOfPath,
  userPath,
  usersPath,
} from '../src/shell/users.ts';

describe('Users field search', () => {
  it('offers the four fields in order, Email first', () => {
    assert.deepEqual([...USER_FIELDS], ['email', 'user', 'connection', 'status']);
    assert.equal(DEFAULT_FIELD, 'email');
  });

  it('knows only its own fields', () => {
    for (const field of USER_FIELDS) assert.equal(isField(field), true);
    for (const field of ['name', 'organization', 'type', '', '__proto__', null, 3]) assert.equal(isField(field), false);
  });

  it('reads the URL field and value, trimmed, defaulting an unknown or missing field', () => {
    assert.deepEqual(searchOf({ field: 'status', value: ' active ' }), { field: 'status', value: 'active' });
    assert.deepEqual(searchOf({ field: null, value: 'a@b.test' }), { field: 'email', value: 'a@b.test' });
    assert.deepEqual(searchOf({ field: 'organization', value: 'x' }), { field: 'email', value: 'x' });
    assert.deepEqual(searchOf({ field: 'user', value: null }), { field: 'user', value: '' });
  });

  it('writes a search to the URL as field and value together, or neither', () => {
    assert.deepEqual(paramsOf({ field: 'email', value: ' A@B.test ' }), { field: 'email', value: 'A@B.test' });
    assert.deepEqual(paramsOf({ field: 'status', value: '  ' }), { field: null, value: null });
    assert.deepEqual(CLEARED, { field: null, value: null });
  });

  it('round-trips a search through the URL', () => {
    for (const search of [
      { field: 'email', value: 'A@B.test' },
      { field: 'user', value: 'usr_aaaaaaaaaaaaaaaaaaaaaaaaaa' },
      { field: 'connection', value: 'database' },
      { field: 'status', value: 'unverified' },
    ]) {
      assert.deepEqual(searchOf(paramsOf(search)), search);
    }
  });

  it('sends field and value together, or nothing for no filter', () => {
    assert.deepEqual(queryOf({ field: 'email', value: 'A@B.test' }), { field: 'email', value: 'A@B.test' });
    assert.deepEqual(queryOf({ field: 'connection', value: ' database ' }), { field: 'connection', value: 'database' });
    assert.deepEqual(queryOf({ field: 'status', value: '' }), {});
    // The server decides what a value means: the page sends a status or ID it doesn't know as it is.
    assert.deepEqual(queryOf({ field: 'status', value: 'blocked' }), { field: 'status', value: 'blocked' });
    // The closed sets are lower case on the server; an email is matched ignoring case there, so it goes as typed.
    assert.deepEqual(queryOf({ field: 'status', value: 'Active' }), { field: 'status', value: 'active' });
    assert.deepEqual(queryOf({ field: 'connection', value: 'Database' }), { field: 'connection', value: 'database' });
    assert.deepEqual(queryOf({ field: 'user', value: 'USR_ABC' }), { field: 'user', value: 'usr_abc' });
  });

  it('refuses an empty value before any request, and tells a filter from none', () => {
    assert.equal(canSearch({ field: 'email', value: '' }), false);
    assert.equal(canSearch({ field: 'email', value: '   ' }), false);
    assert.equal(canSearch({ field: 'email', value: 'a' }), true);
    assert.equal(isFiltered(searchOf({ field: 'email', value: null })), false);
    assert.equal(isFiltered(searchOf({ field: 'email', value: 'a@b.test' })), true);
  });

  it('tones Active on ok, Unverified on warn and Blocked on bad', () => {
    assert.equal(statusTone('active'), 'active');
    assert.equal(statusTone('unverified'), 'pending');
    assert.equal(statusLabel('active'), 'usersStatusActive');
    assert.equal(statusLabel('unverified'), 'usersStatusUnverified');
    assert.equal(statusTone('blocked'), 'blocked');
    assert.equal(statusLabel('blocked'), 'statusBlocked');
  });

  it("builds a Tenant's Users path with the ID encoded", () => {
    assert.equal(usersPath('ten_a'), '/tenants/ten_a/users');
    assert.equal(usersPath('ten_a/b'), '/tenants/ten_a%2Fb/users');
  });
});

describe('User detail', () => {
  it("builds one User's path with both IDs encoded, and reads it back", () => {
    assert.equal(userPath('ten_a', 'usr_b'), '/tenants/ten_a/users/usr_b');
    assert.equal(userPath('ten_a/b', 'usr_c/d'), '/tenants/ten_a%2Fb/users/usr_c%2Fd');
    for (const id of ['usr_aaaaaaaaaaaaaaaaaaaaaaaaaa', 'usr_c/d', 'a b?c', '%']) {
      assert.equal(userOfPath(userPath('ten_a', id)), id);
    }
  });

  it('names only a detail path, and keeps an undecodable ID as written', () => {
    assert.equal(userOfPath('/tenants/ten_a/users'), null);
    assert.equal(userOfPath('/tenants/ten_a/users/'), null);
    assert.equal(userOfPath('/tenants/ten_a/users/a/b'), null);
    assert.equal(userOfPath('/tenants/ten_a/applications/app_b'), null);
    assert.equal(userOfPath('/tenants/ten_a/users/%E0%A4%A'), '%E0%A4%A');
  });

  it('labels a password sign-in Password and shows any other method as stored', () => {
    assert.equal(methodLabel('pwd'), 'userSessionMethodPassword');
    for (const method of ['otp', 'mfa', 'hwk', 'PWD', '']) assert.equal(methodLabel(method), null);
  });

  it('shows the last login in the largest whole unit ago', () => {
    const now = Date.parse('2026-12-03T12:00:00.000Z');
    assert.equal(ago('2026-12-03T11:58:00.000Z', now, 'en'), '2 minutes ago');
    assert.equal(ago('2026-12-03T09:00:00.000Z', now, 'en'), '3 hours ago');
    assert.equal(ago('2026-12-02T12:00:00.000Z', now, 'en'), 'yesterday');
    assert.equal(ago('2026-12-03T12:00:00.000Z', now, 'en'), 'now');
    assert.equal(ago('not a time', now, 'en'), 'not a time');
    // A server clock slightly ahead of the browser's is now, never "in 3 minutes".
    assert.equal(ago('2026-12-03T12:03:00.000Z', now, 'en'), 'now');
    // 360 to 364 days are a year, not "12 months ago".
    assert.equal(ago(new Date(now - 362 * 24 * 3600 * 1000).toISOString(), now, 'en'), 'last year');
    assert.equal(ago(new Date(now - 200 * 24 * 3600 * 1000).toISOString(), now, 'en'), '6 months ago');
  });
});

describe('Create user and Send verification', () => {
  it("reads the email's refusal reason, a missing or new one as invalid", () => {
    assert.equal(createUserReason('required'), 'required');
    assert.equal(createUserReason('too_long'), 'too_long');
    assert.equal(createUserReason('invalid'), 'invalid');
    assert.equal(createUserReason(undefined), 'invalid');
    assert.equal(createUserReason('reserved'), 'invalid');
  });

  it('offers Send verification only to a manager, and only for an unverified User', () => {
    assert.equal(canSendVerification('unverified', true), true);
    assert.equal(canSendVerification('active', true), false);
    assert.equal(canSendVerification('unverified', false), false);
    assert.equal(canSendVerification('active', false), false);
  });
});

describe('Block, unblock and revoke', () => {
  it('offers no action without tenant.users.manage', () => {
    for (const status of ['active', 'unverified', 'blocked']) assert.deepEqual(userActions(status, false), []);
  });

  it('offers Send verification while unverified, then Block, or Unblock for a blocked User, then Delete last', () => {
    assert.deepEqual(userActions('unverified', true), ['sendVerification', 'block', 'delete']);
    assert.deepEqual(userActions('active', true), ['block', 'delete']);
    assert.deepEqual(userActions('blocked', true), ['unblock', 'delete']);
  });

  it('offers Export data with tenant.user_data.export, before Delete, whatever the status', () => {
    assert.deepEqual(userActions('unverified', true, true), ['sendVerification', 'block', 'export', 'delete']);
    assert.deepEqual(userActions('active', true, true), ['block', 'export', 'delete']);
    assert.deepEqual(userActions('blocked', true, true), ['unblock', 'export', 'delete']);
    // The capability alone, as a machine-like grant would hold it: Export data only.
    for (const status of ['active', 'unverified', 'blocked']) assert.deepEqual(userActions(status, false, true), ['export']);
    for (const status of ['active', 'unverified', 'blocked']) assert.equal(userActions(status, true, false).includes('export'), false);
  });

  it('offers Erase data with tenant.user_data.erase, after Export and before Delete, whatever the status', () => {
    assert.deepEqual(userActions('unverified', true, true, true), ['sendVerification', 'block', 'export', 'erase', 'delete']);
    assert.deepEqual(userActions('active', true, true, true), ['block', 'export', 'erase', 'delete']);
    assert.deepEqual(userActions('blocked', true, true, true), ['unblock', 'export', 'erase', 'delete']);
    // The capability alone: Erase data only.
    for (const status of ['active', 'unverified', 'blocked']) assert.deepEqual(userActions(status, false, false, true), ['erase']);
    // An Editor holds neither Owner capability: no Erase.
    for (const status of ['active', 'unverified', 'blocked']) assert.equal(userActions(status, true, false, false).includes('erase'), false);
  });

  it('saves an export under the server\'s file name only when it is the expected shape', () => {
    const id = 'usr_aaaaaaaaaaaaaaaaaaaaaaaaaa';
    const good = `gatekeep-user-${id}-20261205T101112Z.json`;
    assert.equal(exportFileName(`attachment; filename="${good}"`, id), good);
    assert.equal(exportFileName('attachment; filename="../evil.exe"', id), `gatekeep-user-${id}.json`);
    assert.equal(exportFileName('attachment; filename="other.json"', id), `gatekeep-user-${id}.json`);
    assert.equal(exportFileName(null, id), `gatekeep-user-${id}.json`);
  });

  it('moves focus to the row taking the revoked one\'s place, the new last row, or the tab when none is left', () => {
    assert.equal(focusAfterRevoke(0, 3), 0);
    assert.equal(focusAfterRevoke(1, 3), 1);
    assert.equal(focusAfterRevoke(2, 3), 1);
    assert.equal(focusAfterRevoke(0, 1), null);
  });
});