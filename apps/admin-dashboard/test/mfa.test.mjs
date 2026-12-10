// Story 6.4: the Multi-factor auth page's path, how it reads an answer, and what counts as lowering, on mfa.ts. Story
// 6.9a: the email recovery switch, which counts only under Never.
// Node runs the TypeScript source directly, its types stripped.

import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import { emailRecoveryEffective, lowersPolicy, mfaChanged, mfaPath, mfaSettingsOf, outgoingSettings } from '../src/shell/mfa.ts';

const settings = (policy, totp = true, securityKey = true, emailRecovery = false) => ({ policy, totp, securityKey, emailRecovery });

describe('mfa', () => {
  it('builds the page path with the Tenant encoded', () => {
    assert.equal(mfaPath('ten_a'), '/tenants/ten_a/mfa');
    assert.equal(mfaPath('ten/a'), '/tenants/ten%2Fa/mfa');
  });

  it('reads only a policy of never or always with two boolean Factors and a boolean emailRecovery', () => {
    assert.deepEqual(
      mfaSettingsOf({ policy: 'always', factors: { totp: false, securityKey: true }, emailRecovery: true }),
      settings('always', false, true, true),
    );
    for (const value of [
      null,
      'never',
      {},
      { policy: 'adaptive', factors: { totp: true, securityKey: true }, emailRecovery: false },
      { policy: 'never', emailRecovery: false },
      { policy: 'never', factors: null, emailRecovery: false },
      { policy: 'never', factors: { totp: true }, emailRecovery: false },
      { policy: 'never', factors: { totp: 'yes', securityKey: true }, emailRecovery: false },
      { policy: 'never', factors: { totp: true, securityKey: true } },
      { policy: 'never', factors: { totp: true, securityKey: true }, emailRecovery: 'yes' },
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

  it('counts email recovery only under Never', () => {
    assert.equal(emailRecoveryEffective(settings('never', true, true, true)), true);
    assert.equal(emailRecoveryEffective(settings('always', true, true, true)), false);
    assert.equal(emailRecoveryEffective(settings('never')), false);
  });

  it('counts email recovery coming to count as lowering, and turning it off as not', () => {
    // Allowed under Never.
    assert.equal(lowersPolicy(settings('never'), settings('never', true, true, true)), true);
    // Always to Never with it stored on.
    assert.equal(lowersPolicy(settings('always', true, true, true), settings('never', true, true, true)), true);
    // Stored on under Always: it counts for nothing.
    assert.equal(lowersPolicy(settings('always'), settings('always', true, true, true)), false);
    // Turned off, under Never or by raising to Always.
    assert.equal(lowersPolicy(settings('never', true, true, true), settings('never')), false);
    assert.equal(lowersPolicy(settings('never', true, true, true), settings('always', true, true, true)), false);
    // Already on, a Factor change.
    assert.equal(lowersPolicy(settings('never', true, true, true), settings('never', false, true, true)), false);
  });

  it('sends the stored email recovery value under Always, whatever the hidden switch was left at', () => {
    assert.deepEqual(outgoingSettings(settings('never'), settings('always', true, true, true)), settings('always'));
    assert.deepEqual(outgoingSettings(settings('never', true, true, true), settings('always')), settings('always', true, true, true));
    assert.deepEqual(outgoingSettings(settings('never'), settings('never', true, true, true)), settings('never', true, true, true));
    // A hidden-switch difference alone is no change.
    assert.equal(mfaChanged(outgoingSettings(settings('always'), settings('always', true, true, true)), settings('always')), false);
  });

  it('notices a change of the policy, of either Factor or of email recovery', () => {
    assert.equal(mfaChanged(settings('never'), settings('never')), false);
    assert.equal(mfaChanged(settings('never'), settings('always')), true);
    assert.equal(mfaChanged(settings('never'), settings('never', false)), true);
    assert.equal(mfaChanged(settings('never'), settings('never', true, false)), true);
    assert.equal(mfaChanged(settings('never'), settings('never', true, true, true)), true);
  });
});
