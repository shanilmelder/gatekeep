// Story 5.1: the Users field search's URL-to-query mapping, on users.ts. Node runs the TypeScript source directly, its
// types stripped. The browser tests (admin-users.spec.ts) drive the same module through the built dashboard; the
// server's own checks are the Isolation tests'.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  CLEARED,
  DEFAULT_FIELD,
  USER_FIELDS,
  canSearch,
  isField,
  isFiltered,
  paramsOf,
  queryOf,
  searchOf,
  statusLabel,
  statusTone,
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

  it('tones Active on ok and Unverified on warn', () => {
    assert.equal(statusTone('active'), 'active');
    assert.equal(statusTone('unverified'), 'pending');
    assert.equal(statusLabel('active'), 'usersStatusActive');
    assert.equal(statusLabel('unverified'), 'usersStatusUnverified');
  });

  it("builds a Tenant's Users path with the ID encoded", () => {
    assert.equal(usersPath('ten_a'), '/tenants/ten_a/users');
    assert.equal(usersPath('ten_a/b'), '/tenants/ten_a%2Fb/users');
  });
});
