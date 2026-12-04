// Story 5.6: the browser's Role rules, what a save sends, the paths and the Add permission modal's choices, on roles.ts.
// Node runs the TypeScript source directly, its types stripped.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  ROLE_DESCRIPTION_MAX_LENGTH,
  ROLE_NAME_MAX_LENGTH,
  checkRoleName,
  isRoleDescription,
  permissionChoices,
  permissionsWithout,
  roleChanges,
  roleOfPath,
  rolePath,
  rolesPath,
} from '../src/shell/roles.ts';

describe('roles', () => {
  it('trims a name and refuses an empty, too long or control-character one', () => {
    assert.deepEqual(checkRoleName('  Support  '), { kind: 'ok', name: 'Support' });
    assert.deepEqual(checkRoleName('a'.repeat(ROLE_NAME_MAX_LENGTH)), { kind: 'ok', name: 'a'.repeat(ROLE_NAME_MAX_LENGTH) });
    assert.deepEqual(checkRoleName('   '), { kind: 'empty' });
    assert.deepEqual(checkRoleName('a'.repeat(ROLE_NAME_MAX_LENGTH + 1)), { kind: 'invalid' });
    assert.deepEqual(checkRoleName('a\u0007b'), { kind: 'invalid' });
  });

  it('refuses a format character, such as a zero-width space or a right-to-left override', () => {
    assert.deepEqual(checkRoleName('Sup​port'), { kind: 'invalid' });
    assert.deepEqual(checkRoleName('Support‮'), { kind: 'invalid' });
    assert.equal(isRoleDescription('Answers​tickets'), false);
    assert.equal(isRoleDescription('⁦Answers⁩'), false);
  });

  it('counts code points, as Postgres char_length does: an astral emoji is one', () => {
    const emoji = '\u{1F600}';
    assert.equal(emoji.length, 2);
    assert.deepEqual(checkRoleName(emoji.repeat(ROLE_NAME_MAX_LENGTH)), { kind: 'ok', name: emoji.repeat(ROLE_NAME_MAX_LENGTH) });
    assert.deepEqual(checkRoleName(emoji.repeat(ROLE_NAME_MAX_LENGTH + 1)), { kind: 'invalid' });
    assert.equal(isRoleDescription(emoji.repeat(ROLE_DESCRIPTION_MAX_LENGTH)), true);
    assert.equal(isRoleDescription(emoji.repeat(ROLE_DESCRIPTION_MAX_LENGTH + 1)), false);
  });

  it('allows an empty description and refuses a long or control-character one', () => {
    assert.equal(isRoleDescription(''), true);
    assert.equal(isRoleDescription('  Answers tickets  '), true);
    assert.equal(isRoleDescription('a'.repeat(ROLE_DESCRIPTION_MAX_LENGTH)), true);
    assert.equal(isRoleDescription('a'.repeat(ROLE_DESCRIPTION_MAX_LENGTH + 1)), false);
    assert.equal(isRoleDescription('a\u0000b'), false);
  });

  it('sends only the fields that changed once trimmed, or nothing', () => {
    const stored = { name: 'Support', description: 'Answers tickets' };
    assert.equal(roleChanges(stored, { name: ' Support ', description: 'Answers tickets ' }), null);
    assert.deepEqual(roleChanges(stored, { name: 'Support desk', description: 'Answers tickets' }), { name: 'Support desk' });
    assert.deepEqual(roleChanges(stored, { name: 'Support', description: '' }), { description: '' });
    assert.deepEqual(roleChanges(stored, { name: 'Billing', description: 'Pays' }), { name: 'Billing', description: 'Pays' });
  });

  it("builds and reads the pages' paths, encoding the IDs", () => {
    assert.equal(rolesPath('ten_a'), '/tenants/ten_a/roles');
    assert.equal(rolePath('ten_a', 'rol_b/c'), '/tenants/ten_a/roles/rol_b%2Fc');
    assert.equal(roleOfPath('/tenants/ten_a/roles/rol_b%2Fc'), 'rol_b/c');
    assert.equal(roleOfPath('/tenants/ten_a/roles/%E0%A4%A'), '%E0%A4%A');
    assert.equal(roleOfPath('/tenants/ten_a/roles'), null);
    assert.equal(roleOfPath('/tenants/ten_a/apis/api_b'), null);
  });

  it('drops only the removed Permission, matched by its API and value', () => {
    const permissions = [
      { api: { id: 'api_a', name: 'Orders' }, value: 'orders:read', description: '' },
      { api: { id: 'api_b', name: 'Billing' }, value: 'orders:read', description: '' },
      { api: { id: 'api_a', name: 'Orders' }, value: 'orders:write', description: '' },
    ];
    assert.deepEqual(permissionsWithout(permissions, 'api_a', 'orders:read'), [permissions[1], permissions[2]]);
    assert.deepEqual(permissionsWithout(permissions, 'api_c', 'orders:read'), permissions);
  });

  it('offers the APIs that have Permissions, never the built-in one, by name, less what the Role holds', () => {
    const apis = [
      {
        api: { id: 'api_m', name: 'Gatekeep Management API', builtIn: true },
        permissions: [{ value: 'users:read', description: 'Read users' }],
      },
      {
        api: { id: 'api_o', name: 'Orders', builtIn: false },
        permissions: [
          { value: 'orders:read', description: 'Read orders' },
          { value: 'orders:write', description: 'Write orders' },
        ],
      },
      { api: { id: 'api_e', name: 'Empty', builtIn: false }, permissions: [] },
      { api: { id: 'api_b', name: 'Billing', builtIn: false }, permissions: [{ value: 'invoices:read', description: '' }] },
    ];
    const held = [{ api: { id: 'api_o', name: 'Orders' }, value: 'orders:read' }];
    assert.deepEqual(permissionChoices(apis, held), [
      { apiId: 'api_b', name: 'Billing', permissions: [{ value: 'invoices:read', description: '' }] },
      { apiId: 'api_o', name: 'Orders', permissions: [{ value: 'orders:write', description: 'Write orders' }] },
    ]);
    assert.deepEqual(permissionChoices([apis[0], apis[2]], []), []);
  });

  it('drops an API once the Role holds every one of its Permissions', () => {
    const apis = [
      { api: { id: 'api_b', name: 'Billing', builtIn: false }, permissions: [{ value: 'invoices:read', description: '' }] },
      { api: { id: 'api_o', name: 'Orders', builtIn: false }, permissions: [{ value: 'orders:read', description: '' }] },
    ];
    const held = [{ api: { id: 'api_b', name: 'Billing' }, value: 'invoices:read' }];
    assert.deepEqual(permissionChoices(apis, held), [{ apiId: 'api_o', name: 'Orders', permissions: [{ value: 'orders:read', description: '' }] }]);
    assert.deepEqual(permissionChoices(apis, [...held, { api: { id: 'api_o', name: 'Orders' }, value: 'orders:read' }]), []);
  });
});
