import { describe, expect, it } from 'vitest';
import {
	evaluateErpInflightAppDeactivation as evaluate,
	type ErpInflightAppDeactivation as Scenario,
} from './erpInflightAppDeactivation';

type Job = Scenario['jobs'][number];
type Review = NonNullable<Scenario['reentry']>['reviews'][number];
type Grant = NonNullable<Review['grant']>;

const atMs = Date.parse('2024-06-15T12:00:00Z');
const scope = { organizationId: 'org-1', companyId: 'company-1', appId: 'app-1' };
const target = {
	...scope, programVersion: '2.1', schemaVersion: '3', storageVersion: '4',
	recoveryPointId: 'point-1', platformSnapshotId: 'snapshot-1', fileRef: 'file-1',
};
const operator = { ...scope, id: 'operator-1', role: 'host-ops' } as const;
const approval = {
	...target, operatorId: operator.id, approverId: 'approver-1', status: 'approved',
	isolated: true, expiresAtMs: atMs + 5000, switchRevision: 4, authorizationRevision: 7, jobBudget: 5,
} as const;
const transfer = {
	atMs, switchState: 'on', switchRevision: 4, authorizationRevision: 7, receiptWatermark: 20, approval,
} as const;
const current = {
	atMs: atMs + 2000, switchState: 'off', switchRevision: 5, authorizationRevision: 8,
	receiptWatermark: 22, approval: { ...approval, switchRevision: 5, authorizationRevision: 8 },
} as const;
const dependency = { ...scope, id: 'dependent-1', status: 'active' } as const;

function job(id: string, kind: Job['kind'], outcome: Job['receipt']['outcome']): Job {
	const effect = {
		...scope, jobId: id, subjectId: 'subject-1', action: 'deliver', contractId: 'contract-1',
		effectKey: `effect-${id}`, requestDigest: `digest-${id}`, leaseId: `lease-${id}`,
	};
	return {
		...effect, kind, authorizationRevision: 6,
		receipt: {
			...effect, receiptId: `before-${id}`, switchRevision: transfer.switchRevision,
			watermark: transfer.receiptWatermark, outcome,
		},
	};
}

function review(work: Job, outcome: Review['receipt']['outcome']) {
	const { organizationId, companyId, appId, jobId, subjectId, action, effectKey, requestDigest, contractId } = work;
	const grant: Grant = {
		organizationId, companyId, appId, jobId, subjectId, action, effectKey, requestDigest, contractId,
		grantId: `grant-${jobId}`, newJobId: `replacement-${jobId}`, newLeaseId: `fresh-${jobId}`,
		kind: 'direct', status: 'approved', switchRevision: current.switchRevision,
		authorizationRevision: current.authorizationRevision,
		issuedAtMs: atMs + 1000, expiresAtMs: atMs + 4000,
	};
	return {
		receipt: {
			...work.receipt, receiptId: `after-${jobId}`, switchRevision: current.switchRevision,
			watermark: current.receiptWatermark, outcome,
		},
		grant,
	};
}

const queued = job('queue', 'queued', 'not-accepted');
const submitting = job('submit', 'submitting', 'pending');
const outbound = job('send', 'unknown-outbound', 'unknown');
const accepted = job('done', 'submitting', 'accepted');
const candidate = review(queued, 'not-accepted');
const base: Scenario = {
	target, operator, transfer, inventoryComplete: true, dependencies: [], jobs: [queued], reentry: null,
};

function scenario(reviews: readonly Review[] = [candidate], jobs: readonly Job[] = [queued]) {
	return { ...base, jobs, reentry: { ...current, reviews } };
}

function expectBlocked(input: unknown, status: string) {
	// Exercise malformed runtime fixtures as well as well-typed denials.
	const result = evaluate(input as Scenario);
	expect(result).toMatchObject({
		enabled: false, g0Status: 'no-go', liveVerification: 'pending', status, decisions: [],
	});
	expect(result.decisions).toHaveLength(0);
}

describe('T30.AC2 synthetic ordinary deactivation', () => {
	it('lists every active dependency and retains distinct reconciliation routes while blocked', () => {
		const result = evaluate({
			...base,
			dependencies: [dependency, { ...dependency, id: 'unused', status: 'inactive' },
				{ ...dependency, id: 'dependent-2' }],
			jobs: [submitting, queued, outbound, accepted],
		});
		expect(result).toEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending', status: 'blocked-dependencies',
			activeDependencyIds: ['dependent-1', 'dependent-2'], decisions: [],
			impacts: [
				{ jobId: 'submit', receiptId: 'before-submit', route: 'reconcile-submission' },
				{ jobId: 'queue', receiptId: 'before-queue', route: 'hold-queue' },
				{ jobId: 'send', receiptId: 'before-send', route: 'trace-outbound' },
				{ jobId: 'done', receiptId: 'before-done', route: 'preserve-accepted' },
			],
		});
		expectBlocked({ ...scenario(), dependencies: [dependency] }, 'blocked-dependencies');
		expect(evaluate({ ...base, dependencies: [{ ...dependency, status: 'inactive' }] }))
			.toMatchObject({ status: 'deactivation-ready', activeDependencyIds: [], decisions: [] });
	});

	it('requires separate host approval for the exact isolated target, operator, revisions and budget', () => {
		for (const patch of [
			{ id: ' ' }, { id: 'other' }, { role: 'viewer' }, { role: 'owner' },
			{ companyId: 'other' }, { organizationId: 'other' }, { appId: 'other' },
		]) expectBlocked({ ...base, operator: { ...operator, ...patch } }, 'invalid-scope');
		for (const patch of [
			{ approverId: operator.id }, { approverId: '' }, { isolated: false }, { status: 'revoked' },
			{ status: 'unknown' }, { expiresAtMs: atMs }, { expiresAtMs: Infinity }, { jobBudget: NaN },
			{ switchRevision: 3 }, { authorizationRevision: 6 }, { companyId: 'other' },
			{ programVersion: '1' }, { schemaVersion: '4' }, { storageVersion: '3' },
			{ recoveryPointId: 'other' }, { platformSnapshotId: 'other' }, { fileRef: 'other' },
		]) expectBlocked({ ...base, transfer: { ...transfer, approval: { ...approval, ...patch } } }, 'invalid-scope');
		expectBlocked({ ...base, jobs: [queued, submitting],
			transfer: { ...transfer, approval: { ...approval, jobBudget: 1 } } }, 'invalid-scope');
		for (const patch of [{ switchState: 'paused' }, { atMs: NaN }, { receiptWatermark: 1.5 }]) {
			expectBlocked({ ...base, transfer: { ...transfer, ...patch } }, 'invalid-scope');
		}
	});

	it('rejects incomplete, duplicate, contradictory and cross-company inventory', () => {
		expectBlocked({ ...base, inventoryComplete: false }, 'invalid-inventory');
		for (const dependencies of [
			[dependency, dependency], [dependency, { ...dependency, status: 'inactive' }],
			[{ ...dependency, id: '*' }], [{ ...dependency, status: 'pending' }], [{ ...dependency, companyId: 'other' }],
		]) expectBlocked({ ...base, dependencies }, 'invalid-inventory');
		for (const patch of [
			{ jobId: 'bad id' }, { subjectId: '' }, { kind: 'running' }, { kind: 'unknown-outbound' },
			{ authorizationRevision: 8 }, { authorizationRevision: Infinity }, { receipt: null },
			{ receipt: { ...queued.receipt, watermark: 19 } }, { receipt: { ...queued.receipt, outcome: 'accepted' } },
			{ ...queued, companyId: 'other', receipt: { ...queued.receipt, companyId: 'other' } },
		]) expectBlocked({ ...base, jobs: [{ ...queued, ...patch }] }, 'invalid-inventory');
		for (const patch of [{ jobId: queued.jobId }, { effectKey: queued.effectKey },
			{ leaseId: queued.leaseId }, { receiptId: queued.receipt.receiptId }]) {
			const second = { ...submitting, ...patch, receipt: { ...submitting.receipt, ...patch } };
			expectBlocked({ ...base, jobs: [queued, second] }, 'invalid-inventory');
		}
	});
});

describe('T30.AC3.b synthetic controlled re-entry', () => {
	it('matches by job and only projects a replacement for a resolved unaccepted effect', () => {
		const result = evaluate(scenario([
			review(outbound, 'unknown'), review(accepted, 'accepted'), candidate, review(submitting, 'pending'),
		], [submitting, queued, outbound, accepted]));
		expect(result).toMatchObject({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending', status: 'reviewed',
			decisions: [
				{ jobId: 'send', reason: 'unresolved', eligibleJobId: null },
				{ jobId: 'done', reason: 'already-accepted', eligibleJobId: null },
				{ jobId: 'queue', reason: 'eligible-replacement', eligibleJobId: 'replacement-queue' },
				{ jobId: 'submit', reason: 'unresolved', eligibleJobId: null },
			],
		});
		expect(evaluate(scenario([review(outbound, 'accepted')], [outbound])).decisions[0])
			.toMatchObject({ reason: 'already-accepted', eligibleJobId: null });
		expect(evaluate(scenario([review(outbound, 'not-accepted')], [outbound])).decisions[0])
			.toMatchObject({ reason: 'eligible-replacement', eligibleJobId: 'replacement-send' });
		expectBlocked(scenario([review(accepted, 'not-accepted')], [accepted]), 'invalid-reentry');
	});

	it('never revives a prior, delegated, revoked, expired, future or missing grant', () => {
		const grants: readonly (Grant | null)[] = [
			null, { ...candidate.grant, status: 'revoked' }, { ...candidate.grant, kind: 'delegated' },
			{ ...candidate.grant, switchRevision: transfer.switchRevision },
			{ ...candidate.grant, issuedAtMs: atMs }, { ...candidate.grant, expiresAtMs: current.atMs },
			{ ...candidate.grant, issuedAtMs: current.atMs + 1 }, { ...candidate.grant, authorizationRevision: 7 },
		];
		for (const grant of grants) {
			expect(evaluate(scenario([{ ...candidate, grant }])).decisions).toEqual([
				{ jobId: 'queue', receiptId: 'after-queue', reason: 'no-current-grant', eligibleJobId: null },
			]);
		}
	});

	it('requires a fresh approved checkpoint without a revision or receipt rollback', () => {
		for (const patch of [
			{ switchState: 'on' }, { atMs }, { atMs: Infinity }, { receiptWatermark: 20 },
			{ receiptWatermark: NaN }, { approval: { ...current.approval, status: 'revoked' } },
			{ approval: { ...current.approval, expiresAtMs: current.atMs } },
			{ switchRevision: 6, approval: { ...current.approval, switchRevision: 6 } },
			{ authorizationRevision: 6, approval: { ...current.approval, authorizationRevision: 6 } },
		]) expectBlocked({ ...base, reentry: { ...current, ...patch, reviews: [candidate] } }, 'invalid-reentry');
	});

	it('rejects missing, mismatched, stale and unrecognized evidence', () => {
		expectBlocked(scenario([]), 'invalid-reentry');
		const mismatches = [
			{ companyId: 'other' }, { subjectId: 'other' }, { action: 'cancel' }, { jobId: 'other' },
			{ contractId: 'other' }, { requestDigest: 'other' }, { effectKey: 'other' },
		];
		for (const patch of [...mismatches, { leaseId: 'other' }, { receiptId: queued.receipt.receiptId },
			{ outcome: 'unsent' }, { switchRevision: transfer.switchRevision }, { watermark: 21 }]) {
			const receipt = { ...candidate.receipt, ...patch };
			expectBlocked({ ...base, reentry: { ...current, reviews: [{ ...candidate, receipt }] } }, 'invalid-reentry');
		}
		for (const patch of [...mismatches, { kind: 'legacy' }, { status: 'pending' }, { newJobId: queued.jobId },
			{ newLeaseId: queued.leaseId }, { grantId: '' }, { expiresAtMs: Infinity },
			{ authorizationRevision: NaN }, { issuedAtMs: -Infinity }]) {
			const grant = { ...candidate.grant, ...patch };
			expectBlocked({ ...base, reentry: { ...current, reviews: [{ ...candidate, grant }] } }, 'invalid-reentry');
		}
	});

	it('discards earlier eligibility on conflicting rows and reuse across jobs', () => {
		const second = review(submitting, 'not-accepted');
		for (const conflict of [
			{ ...candidate, grant: null },
			{ ...second, receipt: { ...second.receipt, receiptId: candidate.receipt.receiptId } },
			{ ...second, grant: { ...second.grant, grantId: candidate.grant.grantId } },
			{ ...second, grant: { ...second.grant, newJobId: candidate.grant.newJobId } },
			{ ...second, grant: { ...second.grant, newLeaseId: candidate.grant.newLeaseId } },
			{ ...second, grant: { ...second.grant, newJobId: queued.jobId } },
		]) expectBlocked(scenario([candidate, conflict], [queued, submitting]), 'invalid-reentry');
	});

	it('freezes detached reports without changing or freezing caller data', () => {
		const row = { receipt: { ...candidate.receipt }, grant: { ...candidate.grant } };
		const input = scenario([row]);
		const result = evaluate(input);
		expect(input).toEqual(scenario());
		for (const value of [result, result.activeDependencyIds, result.impacts, result.impacts[0],
			result.decisions, result.decisions[0]]) expect(Object.isFrozen(value)).toBe(true);
		for (const value of [input, input.jobs, queued, queued.receipt, input.reentry, input.reentry.reviews,
			row, row.receipt, row.grant]) expect(Object.isFrozen(value)).toBe(false);
		row.grant.newJobId = 'changed';
		row.receipt.receiptId = 'changed';
		expect(result.decisions[0]).toMatchObject({ eligibleJobId: 'replacement-queue', receiptId: 'after-queue' });
	});
});
