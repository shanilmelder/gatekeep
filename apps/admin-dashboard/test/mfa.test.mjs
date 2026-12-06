// Story 6.4: the Multi-factor auth page's path, how it reads an answer, and what counts as lowering, on mfa.ts.
// Node runs the TypeScript source directly, its types stripped.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { lowersPolicy, mfaChanged, mfaPath, mfaSettingsOf } from '../src/shell/mfa.ts';

const settings = (policy, totp = true, securityKey = true) => ({ policy, totp, securityKey });

describe('mfa', () => {
  it('builds the page path with the Tenant encoded', () => {
    assert.equal(mfaPath('ten_a'), '/tenants/ten_a/mfa');
    assert.equal(mfaPath('ten/a'), '/tenants/ten%2Fa/mfa');
  });

  it('reads only a policy of never or always with two boolean Factors', () => {
    assert.deepEqual(mfaSettingsOf({ policy: 'always', factors: { totp: false, securityKey: true } }), settings('always', false, true));
    for (const value of [
      null,
      'never',
      {},
      { policy: 'adaptive', factors: { totp: true, securityKey: true } },
      { policy: 'never' },
      { policy: 'never', factors: null },
      { policy: 'never', factors: { totp: true } },
      { policy: 'never', factors: { totp: 'yes', securityKey: true } },
    ]) {
      assert.equal(mfaSettingsOf(value), null);
    }
  });

  it('counts only Always to Never as lowering, whatever the Factors do', () => {
    assert.equal(lowersPolicy(settings('always'), settings('never')), true);
    assert.equal(lowersPolicy(settings('always'), settings('never', false, false)), true);
    assert.equal(lowersPolicy(settings('never'), settings('always')), false);
    assert.equal(lowersPolicy(settings('always', true, true), settings('always', false, false)), false);
    assert.equal(lowersPolicy(settings('never', true, true), settings('never', false, true)), false);
  });

  it('notices a change of the policy or of either Factor', () => {
    assert.equal(mfaChanged(settings('never'), settings('never')), false);
    assert.equal(mfaChanged(settings('never'), settings('always')), true);
    assert.equal(mfaChanged(settings('never'), settings('never', false)), true);
    assert.equal(mfaChanged(settings('never'), settings('never', true, false)), true);
  });
});
