// Story 5.7: the RBAC page's path and API choice, the Assign modal's Roles and the matrix's cells, on rbac.ts.
// Node runs the TypeScript source directly, its types stripped.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { assignableRoles, chosenApi, holds, rbacApiChoices, rbacPath, rolesWithout } from '../src/shell/rbac.ts';

describe('rbac', () => {
  it('builds the RBAC path with the Tenant and the API encoded', () => {
    assert.equal(rbacPath('ten_a'), '/tenants/ten_a/rbac');
    assert.equal(rbacPath('ten/a', 'api_b&c'), '/tenants/ten%2Fa/rbac?api=api_b%26c');
  });

  it('offers only APIs that are not built in and have a Permission, by name then ID', () => {
    const api = (id, name, builtIn, count) => ({ api: { id, name, builtIn }, permissions: Array.from({ length: count }, () => ({})) });
    const choices = rbacApiChoices([
      api('api_m', 'Gatekeep Management API', true, 3),
      api('api_z', 'Orders', false, 1),
      api('api_e', 'Empty', false, 0),
      api('api_b', 'Billing', false, 2),
      api('api_a', 'Orders', false, 1),
    ]);
    assert.deepEqual(choices, [
      { id: 'api_b', name: 'Billing' },
      { id: 'api_a', name: 'Orders' },
      { id: 'api_z', name: 'Orders' },
    ]);
  });

  it('shows the API the URL names, else the first choice, else none', () => {
    const choices = [{ id: 'api_b', name: 'Billing' }, { id: 'api_a', name: 'Orders' }];
    assert.equal(chosenApi(choices, 'api_a'), 'api_a');
    // One the choices don't hold is still the one asked for: the server answers it.
    assert.equal(chosenApi(choices, 'api_unknown'), 'api_unknown');
    assert.equal(chosenApi(choices, null), 'api_b');
    assert.equal(chosenApi(choices, ''), 'api_b');
    assert.equal(chosenApi([], null), null);
  });

  it('marks a cell by whether the Role holds the value', () => {
    assert.equal(holds({ values: ['orders:read'] }, 'orders:read'), true);
    assert.equal(holds({ values: ['orders:read'] }, 'orders:write'), false);
  });

  it('offers only the Roles the User does not hold, by name ignoring case', () => {
    const roles = [{ id: 'rol_s', name: 'support' }, { id: 'rol_b', name: 'Billing' }, { id: 'rol_a', name: 'Admins' }];
    assert.deepEqual(
      assignableRoles(roles, [{ id: 'rol_a' }]).map((r) => r.id),
      ['rol_b', 'rol_s'],
    );
    assert.deepEqual(assignableRoles(roles, roles), []);
  });

  it('drops a removed Role', () => {
    assert.deepEqual(rolesWithout([{ id: 'rol_a' }, { id: 'rol_b' }], 'rol_a'), [{ id: 'rol_b' }]);
  });
});
