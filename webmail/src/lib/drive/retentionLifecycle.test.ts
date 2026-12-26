import { describe, expect, it } from 'vitest';
import {
	evaluateExports,
	evaluateLifecycle,
	evaluateRetentionLabel,
	type LifecycleAction,
	type LifecycleContext,
	type LifecycleItem,
	type LifecyclePolicy,
	type LifecycleTarget,
	type RetentionLabel,
} from './retentionLifecycle';

const now = Date.parse('2024-06-15T00:00:00Z');
const scope = { tenantId: 'tenant-a', accountId: 'account-a' };
const context: LifecycleContext = { ...scope, actorId: 7, now };
const file: LifecycleTarget = { ...scope, spaceId: 3, fileId: 41, versionId: null };
const version = { ...file, versionId: 9 };
const windowMs = { checkedAt: now - 1000, validUntil: now + 1000 };
const automatic = { kind: 'until', expiresAt: now, onExpiry: 'auto-dispose' } as const;
const pending = { kind: 'until', expiresAt: now, onExpiry: 'review', review: 'pending' } as const;
const approved = { ...pending, review: 'approved' } as const;

function sample(target = file, overrides: Partial<LifecyclePolicy> = {}) {
	const policy: LifecyclePolicy = {
		target,
		...windowMs,
		actorId: context.actorId,
		itemState: target.versionId === null ? 'active' : 'history',
		label: { kind: 'none' },
		permissions: [
			'delete', 'purge', 'prune-version', 'restore', 'export',
			'approve', 'reject', 'dispose', 'auto-dispose', 'retire-source',
		],
		...overrides,
	};
	return { target, policy, hold: { target, ...windowMs, status: 'clear' as const } };
}

function decide(item: LifecycleItem, action: LifecycleAction) {
	return evaluateLifecycle(context, item, action);
}

describe('Drive lifecycle consequences', () => {
	it('distinguishes the two bins from removing one history version', () => {
		const trash = sample(file, { itemState: 'trash' });
		const adminBin = sample(file, { itemState: 'admin-bin' });
		expect(decide(sample(), 'delete').effect).toBe('move-to-trash');
		expect(decide(trash, 'purge').effect).toBe('move-to-admin-bin');
		expect(decide(trash, 'restore').effect).toBe('restore-file');
		expect(decide(adminBin, 'restore').effect).toBe('restore-file');
		expect(decide(sample(version), 'prune-version').effect).toBe('remove-history-version');
		expect(decide(sample(version), 'restore').effect).toBe('restore-as-new-version');
		expect(decide(sample(), 'purge').allowed).toBe(false);
		expect(decide(adminBin, 'purge').allowed).toBe(false);
		expect(decide(sample(), 'prune-version').allowed).toBe(false);
		expect(decide(sample(version), 'delete').allowed).toBe(false);
	});

	it('preserves heads and pinned versions even after expiry or approval', () => {
		for (const itemState of ['head', 'pinned'] as const) {
			expect(decide(sample(version, { itemState }), 'prune-version').allowed).toBe(false);
			expect(decide(sample(version, { itemState, label: automatic }), 'auto-dispose').allowed).toBe(false);
			expect(decide(sample(version, { itemState, label: approved }), 'dispose').allowed).toBe(false);
		}
		expect(decide(sample(version, { itemState: 'active' }), 'export').allowed).toBe(false);
		expect(decide(sample({ ...file, versionId: 0 }), 'prune-version').allowed).toBe(false);
	});

	it('requires an explicit grant for each operation, including review and restore', () => {
		const item = sample(version, { label: pending, permissions: ['export'] });
		expect(decide(item, 'export').allowed).toBe(true);
		for (const action of ['restore', 'approve', 'reject', 'dispose'] as const) {
			expect(decide(item, action)).toMatchObject({ allowed: false, reason: 'permission-denied' });
		}
	});
});

describe('retention and review', () => {
	it('releases exactly at the deadline and never infers expiry from an invalid clock', () => {
		const label: RetentionLabel = { kind: 'until', onExpiry: 'release', expiresAt: now };
		const item = sample(file, { label });
		expect(evaluateLifecycle({ ...context, now: now - 1 }, item, 'delete')).toMatchObject({
			allowed: false, state: 'retained', effect: 'preserve',
		});
		expect(decide(item, 'delete')).toMatchObject({ allowed: true, state: 'released' });
		expect(evaluateRetentionLabel({ kind: 'indefinite' }, now)).toBe('retained');
		expect(decide(sample(version, { label: { kind: 'indefinite' } }), 'prune-version').allowed).toBe(false);
		expect(evaluateLifecycle({ ...context, now: NaN }, item, 'delete').allowed).toBe(false);
		expect(decide(sample(file, { label: { ...automatic, expiresAt: NaN } }), 'auto-dispose').allowed).toBe(false);
	});

	it('opens review at expiry and keeps approval separate from execution', () => {
		const item = sample(file, { label: pending });
		expect(evaluateLifecycle({ ...context, now: now - 1 }, item, 'approve').allowed).toBe(false);
		for (const action of ['delete', 'dispose', 'auto-dispose'] as const) {
			expect(decide(item, action)).toMatchObject({ state: 'review-pending', allowed: false });
		}
		expect(decide(item, 'approve')).toMatchObject({
			state: 'review-pending', effect: 'record-approval', nextState: 'review-approved',
		});
		expect(decide(item, 'dispose').allowed).toBe(false);
		const reviewed = sample(file, { label: approved });
		expect(decide(reviewed, 'dispose').effect).toBe('request-file-disposition');
		expect(decide(reviewed, 'approve').allowed).toBe(false);
		expect(decide(reviewed, 'auto-dispose').allowed).toBe(false);
		expect(decide(reviewed, 'delete').allowed).toBe(false);
		expect(evaluateLifecycle({ ...context, now: now - 1 }, reviewed, 'dispose').allowed).toBe(false);
	});

	it('preserves a rejected version and disallows review replay', () => {
		expect(decide(sample(version, { label: pending }), 'reject')).toMatchObject({
			effect: 'record-rejection', nextState: 'review-rejected',
		});
		const rejected = sample(version, { label: { ...pending, review: 'rejected' } });
		for (const action of ['approve', 'dispose', 'prune-version', 'auto-dispose'] as const) {
			expect(decide(rejected, action)).toMatchObject({ state: 'review-rejected', effect: 'preserve' });
		}
	});

	it('keeps automatic disposition separate from manual cleanup', () => {
		const item = sample(version, { label: automatic });
		expect(evaluateLifecycle({ ...context, now: now - 1 }, item, 'auto-dispose').allowed).toBe(false);
		expect(decide(item, 'auto-dispose')).toMatchObject({
			state: 'auto-dispose-due', effect: 'remove-history-version',
		});
		expect(decide(item, 'prune-version').allowed).toBe(false);
		expect(decide(item, 'dispose').allowed).toBe(false);
		expect(decide(sample(), 'auto-dispose').allowed).toBe(false);
	});
});

describe('effective holds and per-item isolation', () => {
	it('overrides otherwise eligible actions, including disposition after approval', () => {
		const cases: [LifecycleAction, ReturnType<typeof sample>][] = [
			['delete', sample()],
			['purge', sample(file, { itemState: 'trash' })],
			['prune-version', sample(version)],
			['approve', sample(file, { label: pending })],
			['dispose', sample(version, { label: approved })],
			['auto-dispose', sample(file, { label: automatic })],
			['retire-source', sample(file, { sourceGovernance: { required: ['hold'], covered: ['hold'] } })],
		];
		for (const [action, item] of cases) {
			expect(decide(item, action).allowed).toBe(true);
			expect(decide({ ...item, hold: { ...item.hold, status: 'held' } }, action)).toMatchObject({
				allowed: false, reason: 'legal-hold', effect: 'preserve',
			});
		}
	});

	it('denies absent, future, invalid and expired evidence even for non-destructive operations', () => {
		const item = sample(version);
		expect(decide({ ...item, policy: null }, 'export')).toMatchObject({ reason: 'missing-policy' });
		expect(decide({ ...item, hold: null }, 'restore')).toMatchObject({ reason: 'missing-hold' });
		for (const times of [{ checkedAt: now + 1 }, { validUntil: now }, { checkedAt: NaN }, { validUntil: Infinity }]) {
			const badPolicy = { ...item, policy: { ...item.policy, ...times } };
			const badHold = { ...item, hold: { ...item.hold, ...times } };
			for (const action of ['export', 'restore', 'prune-version'] as const) {
				expect(decide(badPolicy, action)).toMatchObject({ allowed: false, reason: 'stale-policy' });
				expect(decide(badHold, action)).toMatchObject({ allowed: false, reason: 'stale-hold' });
			}
		}
	});

	it('rejects foreign contexts, reused grants and substituted hold lookups', () => {
		const item = sample(version);
		for (const change of [{ tenantId: 'tenant-b' }, { accountId: 'account-b' }, { actorId: 8 }]) {
			const result = evaluateLifecycle({ ...context, ...change }, item, 'export');
			expect(result).toMatchObject({ allowed: false, state: 'unknown', reason: 'scope-mismatch' });
			expect(result.audit).not.toHaveProperty('fileId');
		}
		for (const change of [
			{ tenantId: 'tenant-b' }, { accountId: 'account-b' }, { spaceId: 4 },
			{ fileId: 42 }, { versionId: 10 }, { versionId: null },
		]) {
			const other = sample({ ...version, ...change });
			expect(decide({ ...item, policy: other.policy }, 'export')).toMatchObject({ reason: 'scope-mismatch' });
			expect(decide({ ...item, hold: other.hold }, 'prune-version')).toMatchObject({ reason: 'scope-mismatch' });
		}
	});

	it('checks exports independently in input order and freezes only minimal output', () => {
		const item = sample(version);
		const held = { ...item.hold, status: 'held' as const, caseName: 'synthetic investigation' };
		const results = evaluateExports(context, [
			{ ...item, hold: held },
			sample({ ...version, versionId: 10 }, { permissions: ['restore'] }),
			sample({ ...version, accountId: 'account-b' }),
			{ ...item, hold: null },
		]);
		expect(results.map((result) => result.allowed)).toEqual([true, false, false, false]);
		expect(results[0].audit).toEqual({
			at: now, actorId: 7, action: 'export', reason: 'allowed', spaceId: 3, fileId: 41, versionId: 9,
		});
		expect(Object.isFrozen(results)).toBe(true);
		expect(Object.isFrozen(results[0])).toBe(true);
		expect(Object.isFrozen(results[0].audit)).toBe(true);
		expect(Object.isFrozen(held)).toBe(false);
	});

	it('blocks source retirement if coverage is absent, malformed or incomplete', () => {
		const required = ['retention', 'investigation'];
		for (const sourceGovernance of [
			undefined, { required: [' '], covered: [' '] }, { required, covered: ['retention', 'retention'] },
		]) {
			expect(decide(sample(file, { sourceGovernance }), 'retire-source')).toMatchObject({
				allowed: false, reason: 'governance-gap',
			});
		}
		const sourceGovernance = { required, covered: [...required].reverse() };
		expect(decide(sample(file, { sourceGovernance }), 'retire-source').effect).toBe('eligible-for-retirement');
	});
});
