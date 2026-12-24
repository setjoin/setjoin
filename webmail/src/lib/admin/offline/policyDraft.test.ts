import { describe, expect, it } from 'vitest';
import { type PolicyDraft, validatePolicyDraft } from './policyDraft';

const draft = (overrides: Partial<PolicyDraft> = {}): PolicyDraft => ({
  name: 'Synthetic policy',
  scope: 'user',
  scopeId: '42',
  days: '30',
  priority: '10',
  ...overrides,
});
const accepted = (changes: Partial<{ name: string; scope_id: number | null; max_offline_days: number; priority: number }> = {}) => ({
  ok: true as const,
  name: 'Synthetic policy',
  scope_id: 42,
  max_offline_days: 30,
  priority: 10,
  ...changes,
});
const rejected = (field: 'name' | 'scopeId' | 'days' | 'priority') => ({ ok: false as const, field });

describe('validatePolicyDraft', () => {
  it('accepts canonical user and group drafts as typed payloads', () => {
    expect(validatePolicyDraft(draft())).toEqual(accepted());
    expect(validatePolicyDraft(draft({ scope: 'group', scopeId: '7' }))).toEqual(accepted({ scope_id: 7 }));
  });

  it('accepts inclusive days and priority boundaries', () => {
    expect(validatePolicyDraft(draft({ days: '0', priority: '0' }))).toEqual(accepted({ max_offline_days: 0, priority: 0 }));
    expect(validatePolicyDraft(draft({ days: '365', priority: '9999' }))).toEqual(accepted({ max_offline_days: 365, priority: 9999 }));
  });

  it('accepts the largest safe scope id and rejects the next unsafe value', () => {
    expect(validatePolicyDraft(draft({ scopeId: '9007199254740991' }))).toEqual(accepted({ scope_id: 9007199254740991 }));
    expect(validatePolicyDraft(draft({ scopeId: '9007199254740992' }))).toEqual(rejected('scopeId'));
  });

  it('nulls the target id in global scope and ignores stale scope id text', () => {
    for (const scopeId of ['17', '0', 'not-an-id', '']) {
      expect(validatePolicyDraft(draft({ scope: 'global', scopeId }))).toEqual(accepted({ scope_id: null }));
    }
  });

  it('rejects blank and whitespace-only names', () => {
    for (const name of ['', '   ', '\t\n']) {
      expect(validatePolicyDraft(draft({ name }))).toEqual(rejected('name'));
    }
  });

  it('requires canonical positive safe integer ids for user and group scopes', () => {
    const malformed = ['', '0', '00', '01', '042', '-1', '+1', '1.0', '1e3', 'abc', ' 42', '42 ', '9007199254740992'];
    for (const scope of ['user', 'group'] as const) {
      for (const scopeId of malformed) {
        expect(validatePolicyDraft(draft({ scope, scopeId }))).toEqual(rejected('scopeId'));
      }
    }
  });

  it('requires canonical nonnegative days within the inclusive 0..365 range', () => {
    const malformed = ['', '-0', '-1', '366', '0365', '00', '+1', '1.0', '1e2', '0x10', ' 1', '1 ', 'abc'];
    for (const days of malformed) {
      expect(validatePolicyDraft(draft({ days }))).toEqual(rejected('days'));
    }
  });

  it('requires canonical nonnegative priority within the inclusive 0..9999 range', () => {
    const malformed = ['', '-0', '-1', '10000', '09999', '00', '+1', '1.5', '1e3', '0x10', ' 1', '1 ', 'abc'];
    for (const priority of malformed) {
      expect(validatePolicyDraft(draft({ priority }))).toEqual(rejected('priority'));
    }
  });
});
