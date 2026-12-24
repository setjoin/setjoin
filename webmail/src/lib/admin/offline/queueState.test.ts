import { describe, expect, it } from 'vitest';
import { decodePolicies, decodePending } from './queueState';

const pendingRow = (overrides: Record<string, unknown> = {}) => ({
  id: 1, user_id: 7, platform: 'desktop', device_name: 'Workstation',
  offline_approval: 'pending', last_seen_at: '2026-04-05T06:07:08Z',
  ...overrides,
});

const policyRow = (overrides: Record<string, unknown> = {}) => ({
  id: 11, name: 'Scoped policy', scope_type: 'group', scope_id: 4,
  enabled: true, max_offline_days: 14, require_approval: true,
  background_sync_allowed: false, automatic_network_max: 'unmetered',
  attachment_prefetch_max: 'always', wipe_on_logout: 'admin_default',
  priority: 3, updated_at: '2026-04-05T06:07:08Z',
  ...overrides,
});

describe('decodePending', () => {
  it('accepts pending arrays and rejects malformed containers', () => {
    const row = pendingRow();
    expect(decodePending([])).toEqual([]);
    const decoded = decodePending([row]);
    expect(decoded).toHaveLength(1);
    expect(decoded).toMatchObject([row]);
    expect(() => decodePending({})).toThrow();
    expect(() => decodePending([null])).toThrow();
  });

  it('rejects duplicate device ids', () => {
    expect(() => decodePending([pendingRow(), pendingRow({ device_name: 'Other' })])).toThrow();
  });

  it('accepts missing device names and emails', () => {
    const rows = decodePending([
      { id: 2, user_id: 8, platform: 'ios', offline_approval: 'pending', last_seen_at: '2026-04-05T06:07:08Z' },
    ]);
    expect(rows).toHaveLength(1);
    for (const row of rows) {
      expect(row.device_name).toBe('');
      expect(row.user_email ?? '').toBe('');
      expect(row).toMatchObject({ id: 2, user_id: 8, platform: 'ios', offline_approval: 'pending' });
    }
  });

  it('normalizes missing and non-string timestamps', () => {
    const rows = decodePending([
      pendingRow({ id: 3, last_seen_at: undefined }),
      pendingRow({ id: 4, last_seen_at: 42 }),
      pendingRow({ id: 5, last_seen_at: null }),
      pendingRow({ id: 6, last_seen_at: '2026-01-02T03:04:05Z' }),
    ]);
    expect(rows.map((row) => row.last_seen_at)).toEqual(['', '', '', '2026-01-02T03:04:05Z']);
  });

  it('rejects approval-history rows', () => {
    for (const offline_approval of ['approved', 'denied', 'revoked']) {
      expect(() => decodePending([pendingRow({ offline_approval })])).toThrow();
    }
  });

  it('rejects unknown platforms', () => {
    expect(() => decodePending([pendingRow({ platform: 'linux' })])).toThrow();
  });
});

describe('decodePolicies', () => {
  it('accepts policy arrays and rejects malformed containers', () => {
    const row = policyRow();
    expect(decodePolicies([])).toEqual([]);
    const decoded = decodePolicies([row]);
    expect(decoded).toHaveLength(1);
    expect(decoded).toMatchObject([row]);
    expect(() => decodePolicies({})).toThrow();
    expect(() => decodePolicies([null])).toThrow();
  });

  it('rejects duplicate policy ids', () => {
    expect(() => decodePolicies([policyRow(), policyRow({ name: 'Duplicate id' })])).toThrow();
  });

  it('accepts supported scopes and rejects wrong scope inputs', () => {
    for (const [scope_type, scope_id] of [['global', null], ['group', 4], ['user', 9]] as const) {
      const decoded = decodePolicies([policyRow({ scope_type, scope_id })]);
      expect(decoded).toHaveLength(1);
      expect(decoded).toMatchObject([{ scope_type, scope_id }]);
    }
    expect(() => decodePolicies([policyRow({ scope_type: 'domain', scope_id: null })])).toThrow();
    expect(() => decodePolicies([policyRow({ scope_type: 7 })])).toThrow();
    expect(() => decodePolicies([policyRow({ scope_id: '4' })])).toThrow();
  });

  it('preserves application policy dimensions', () => {
    const row = policyRow({
      scope_type: 'global',
      scope_id: null,
      enabled: false,
      max_offline_days: 30,
      require_approval: false,
      background_sync_allowed: true,
      automatic_network_max: 'any',
      attachment_prefetch_max: 'never',
      wipe_on_logout: 'never',
      priority: 12,
    });
    expect(decodePolicies([row])).toMatchObject([row]);
  });

  it('rejects invalid application policy dimensions', () => {
    const badDimensions: Array<Record<string, unknown>> = [
      { enabled: 'true' }, { max_offline_days: '14' }, { require_approval: 1 }, { background_sync_allowed: null },
      { automatic_network_max: 'sometimes' }, { attachment_prefetch_max: 'sometimes' }, { wipe_on_logout: 'sometimes' }, { priority: '3' },
    ];
    for (const patch of badDimensions) {
      expect(() => decodePolicies([policyRow(patch)])).toThrow();
    }
  });
});
