import { describe, expect, it } from 'vitest';
import {
	evaluateErpUpgradeFailureRecovery as recover,
	evaluateErpUpgradePreflight as preflight,
	type ErpUpgradeFailureRecovery
} from './erpUpgradeFailureRecovery';

const stopAt = Date.parse('2024-06-15T09:00:00Z');
const restoredAt = stopAt + 60_000;
const scope = {
	organizationId: 'org-1', companyId: 'company-1', appId: 'ledger', copyId: 'copy-1', planId: 'plan-1'
};
const before = {
	programVersion: '1.2', schemaVersion: '12', storageVersion: '3',
	permissionVersion: '5', legacySwitch: true
};
const target = { ...before, programVersion: '2.0', schemaVersion: '13' };
const approval = {
	scope, operatorId: 'operator-1', approvedBy: 'approver-2', approved: true, revoked: false,
	revision: 9, validFrom: stopAt - 1000, expiresAt: restoredAt + 1,
	kind: 'major', before, target, maxLoad: 50
} as const;
const hostPoint = {
	scope, id: 'point-1', source: 'host', capturedAt: stopAt - 86_400_000, release: before
} as const;
const platformSnapshot = { id: 'snapshot-1', synchronized: false };
const file = {
	fileId: 'file-1', businessRef: 'order-1', subjectId: 'subject-1',
	authorizationRevision: 8, revokedThrough: 6
};
const grant = { revision: 8, expiresAt: restoredAt + 1, revoked: false };
const authority = { ...file, host: grant, business: { ...grant, revision: 7 } };
const observed = { ...file, readable: true };
const revoked = { ...file, fileId: 'file-2', businessRef: 'order-2', revokedThrough: 8 };
const queued = {
	effectKey: 'effect-1', subjectId: 'subject-1', action: 'issue', requestDigest: 'digest-1',
	contractId: 'contract-1', authorizationRevision: 8, leaseRevision: 4, leaseActive: false,
	state: 'queued', channelId: 'channel-1', receiptId: 'receipt-1', receiptSequence: 10, acceptanceId: null
} as const;
const accepted = {
	...queued, effectKey: 'effect-2', requestDigest: 'digest-2', state: 'accepted',
	receiptId: 'receipt-2', receiptSequence: 11, acceptanceId: 'acceptance-1'
} as const;
const current = {
	scope, files: [authority, { ...authority, ...revoked }], jobs: [queued, accepted], receiptWatermark: 11
};
const restored = {
	scope, at: restoredAt, source: 'host', pointId: hostPoint.id, release: before, dispatchEnabled: false,
	files: [{ ...revoked, readable: false }, observed], jobs: [accepted, queued], receiptWatermark: 11
} as const;
const failure = { scope, at: stopAt + 1000, status: 'failed', attempted: target } as const;
const sample: ErpUpgradeFailureRecovery = {
	scope, environment: 'isolated', operatorId: approval.operatorId, role: 'host-ops',
	grantRevision: 9, kind: 'major', before, target, load: 50, stopAt,
	approval, hostPoint, platformSnapshot, failure, current, restored
};

type Blocker = NonNullable<ReturnType<typeof recover>['blocker']>;

function blocked(patch: Partial<ErpUpgradeFailureRecovery>, blocker: Blocker) {
	expect(recover({ ...sample, ...patch })).toMatchObject({
		matches: false, blocker, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
	});
}

describe('T30.AC1 isolated upgrade preflight', () => {
	it.each(['major', 'destructive'] as const)('checks the 24-hour boundary for %s', kind => {
		const plan = { ...sample, kind, approval: { ...approval, kind } };
		expect(preflight(plan)).toMatchObject({ phase: 'preflight', matches: true, snapshot: 'unsynchronized' });
		for (const capturedAt of [hostPoint.capturedAt - 1, stopAt, stopAt + 1, NaN, Infinity]) {
			expect(preflight({ ...plan, hostPoint: { ...hostPoint, capturedAt } }).blocker).toBe('host-point');
		}
		expect(preflight({ ...plan, hostPoint: null, platformSnapshot: null }).blocker).toBe('host-point');
	});

	it('permits minor preflight without a point but requires one for recovery', () => {
		const minor = {
			...sample, kind: 'minor', approval: { ...approval, kind: 'minor' }, hostPoint: null
		} as const;
		expect(preflight(minor).matches).toBe(true);
		expect(recover(minor).blocker).toBe('host-point');
		blocked({ kind: 'minor', hostPoint: null }, 'ops-scope');
	});

	it.each([true, false])('keeps platform evidence separate when synchronized is %s', synchronized => {
		const snapshot = { ...platformSnapshot, synchronized };
		expect(preflight({ ...sample, platformSnapshot: snapshot, hostPoint: null }).blocker).toBe('host-point');
		blocked({ platformSnapshot: snapshot, hostPoint: { ...hostPoint, source: 'platform' } }, 'host-point');
		blocked({ platformSnapshot: snapshot, restored: { ...restored, source: 'platform' } }, 'restore');
		blocked({ hostPoint: { ...hostPoint, id: snapshot.id } }, 'host-point');
	});

	it('requires independent, current approval for the exact operator, company and budget', () => {
		blocked({ role: 'viewer' }, 'ops-scope');
		blocked({ environment: 'production' }, 'ops-scope');
		blocked({ operatorId: 'operator-2' }, 'ops-scope');
		blocked({ grantRevision: 8 }, 'ops-scope');
		blocked({ load: 51 }, 'ops-scope');
		for (const patch of [
			{ scope: { ...scope, companyId: 'company-2' } }, { approvedBy: sample.operatorId },
			{ approved: false }, { revoked: true }, { validFrom: stopAt + 1 },
			{ expiresAt: stopAt }, { expiresAt: restoredAt }, { maxLoad: Infinity }
		]) blocked({ approval: { ...approval, ...patch } }, 'ops-scope');
	});

	it('rejects invalid references even when both sides agree', () => {
		for (const planId of ['', ' ', 'invalid id', 'id\n', 'a'.repeat(129)]) {
			const invalid = { ...scope, planId };
			expect(preflight({ ...sample, scope: invalid, approval: { ...approval, scope: invalid } }).blocker)
				.toBe('ops-scope');
		}
		blocked({ platformSnapshot: { ...platformSnapshot, id: '' } }, 'platform-snapshot');
	});

	it.each(['programVersion', 'schemaVersion', 'storageVersion', 'permissionVersion'] as const)(
		'pins %s across approval, recovery point, attempt and readback', field => {
			const wrong = { ...before, [field]: 'other' };
			blocked({ before: wrong }, 'version-or-switch');
			blocked({ target: wrong }, 'version-or-switch');
			blocked({ hostPoint: { ...hostPoint, release: wrong } }, 'host-point');
			blocked({ failure: { ...failure, attempted: wrong } }, 'failure');
			blocked({ restored: { ...restored, release: wrong } }, 'restore');
		}
	);

	it('preserves the legacy switch even if a different target switch was approved', () => {
		const changed = { ...target, legacySwitch: false };
		blocked({ target: changed, approval: { ...approval, target: changed } }, 'version-or-switch');
		blocked({ restored: { ...restored, release: { ...before, legacySwitch: false } } }, 'restore');
	});
});

describe('T30.AC3.a restored_access on the same isolated copy', () => {
	it('matches reordered evidence, including a recent denial and retained external acceptance', () => {
		const snapshot = { ...platformSnapshot };
		const result = recover({ ...sample, platformSnapshot: snapshot });
		expect(result).toEqual({
			stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending',
			phase: 'restored_access', snapshot: 'unsynchronized', matches: true, blocker: null
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(preflight(sample))).toBe(true);
		expect(Object.isFrozen(current.jobs)).toBe(false);
		expect(Object.isFrozen(authority.host)).toBe(false);
		snapshot.synchronized = true;
		expect(result.snapshot).toBe('unsynchronized');
		expect(current.jobs).toEqual([queued, accepted]);
	});

	it('requires the ordered failure and restore of the approved copy and point', () => {
		const other = { ...scope, copyId: 'copy-2' };
		blocked({ hostPoint: { ...hostPoint, scope: other } }, 'host-point');
		blocked({ failure: { ...failure, scope: other } }, 'failure');
		blocked({ current: { ...current, scope: other } }, 'restore');
		blocked({ restored: { ...restored, scope: other } }, 'restore');
		blocked({ restored: { ...restored, pointId: 'point-2' } }, 'restore');
		blocked({ failure: { ...failure, status: 'succeeded' } }, 'failure');
		for (const at of [stopAt, restoredAt, Infinity]) blocked({ failure: { ...failure, at } }, 'failure');
	});

	it.each(['host', 'business'] as const)('denies reads without a current %s grant', side => {
		for (const patch of [{ revoked: true }, { expiresAt: restoredAt }, { revision: 6 }]) {
			const files = [{ ...authority, [side]: { ...grant, ...patch } }];
			const evidence = { ...current, files };
			blocked({ current: evidence, restored: { ...restored, files: [observed] } }, 'file-access');
			expect(recover({
				...sample, current: evidence, restored: { ...restored, files: [{ ...observed, readable: false }] }
			}).matches).toBe(true);
		}
	});

	it('detects lost revocations, substituted references, duplicates and missing files', () => {
		const [denied] = restored.files;
		for (const files of [
			[], [observed], [observed, observed], [observed, { ...denied, readable: true }],
			[observed, { ...denied, revokedThrough: 6 }], [denied, { ...observed, authorizationRevision: 7 }],
			[denied, { ...observed, businessRef: 'order-2' }], [denied, { ...observed, subjectId: 'subject-2' }]
		]) blocked({ restored: { ...restored, files } }, 'file-access');
		blocked({ current: { ...current, files: [authority, authority] } }, 'file-access');
	});

	it('keeps dispatch and leases inactive and binds every effect to its current receipt', () => {
		blocked({ restored: { ...restored, dispatchEnabled: true } }, 'restore');
		blocked({ restored: { ...restored, receiptWatermark: 10 } }, 'job-receipts');
		for (const patch of [
			{ authorizationRevision: 7 }, { leaseRevision: 3 }, { leaseActive: true },
			{ requestDigest: 'digest-3' }, { contractId: 'contract-2' }, { action: 'cancel' },
			{ receiptId: '' }, { channelId: 'channel-2' }, { acceptanceId: null },
			{ state: 'queued' as const, acceptanceId: null }
		]) blocked({ restored: { ...restored, jobs: [queued, { ...accepted, ...patch }] } }, 'job-receipts');
		for (const jobs of [[], [queued], [accepted], [accepted, accepted]]) {
			blocked({ restored: { ...restored, jobs } }, 'job-receipts');
		}
	});

	it('blocks contradictory or unresolved evidence even if the copy agrees', () => {
		for (const jobs of [
			[queued, queued], [queued, { ...accepted, receiptId: queued.receiptId }],
			[queued, { ...accepted, receiptSequence: queued.receiptSequence }],
			[queued, { ...accepted, acceptanceId: null }], [accepted, { ...queued, acceptanceId: 'extra' }],
			[accepted, { ...queued, state: 'unknown' as const }], [accepted, { ...queued, state: 'submitted' as const }],
			[accepted, { ...queued, state: 'unexpected' as never }]
		]) blocked({ current: { ...current, jobs }, restored: { ...restored, jobs } }, 'job-receipts');
	});

	it('fails closed on malformed runtime values', () => {
		const kind = 'unexpected' as never;
		blocked({ kind, approval: { ...approval, kind } }, 'ops-scope');
		blocked({ role: 'unexpected' as never }, 'ops-scope');
		blocked({ current: { ...current, jobs: undefined as never } }, 'job-receipts');
		for (const value of [NaN, Infinity, -Infinity, 1.5]) {
			blocked({ load: value }, 'ops-scope');
			blocked({ restored: { ...restored, at: value } }, 'ops-scope');
			blocked({ current: { ...current, receiptWatermark: value } }, 'job-receipts');
			const files = [{ ...authority, host: { ...grant, expiresAt: value } }, { ...authority, ...revoked }];
			blocked({ current: { ...current, files } }, 'file-access');
		}
	});
});
