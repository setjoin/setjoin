import { describe, expect, it } from 'vitest';
import {
	modelErpAsyncEffectBoundary as model,
	type ErpAsyncEffectScenario,
	type ErpEffectBinding,
	type ErpEffectStep
} from './erpAsyncEffectBoundary';

const start = Date.parse('2024-06-15T12:00:00Z');
const job: ErpEffectBinding = {
	jobId: 'job-1', organizationId: 'org-1', companyId: 'company-1', subjectId: 'subject-1',
	action: 'notify', operationKey: 'operation-1', effectKey: 'effect-1', requestDigest: 'a'.repeat(64),
	contractVersion: 3, rowKey: 'order:1:line:2', rowRevision: 7, grantId: 'grant-1',
	authorizationGeneration: 5, authoritySource: 'delegation', obligationBasis: null, receiverLookup: true
};

function fixture(binding = job, workerId = 'worker-1', leaseGeneration = 1, now = start) {
	const grant = {
		binding, workerId, role: binding.authoritySource === 'delegation' ? 'delegate' : 'organization-officer',
		revoked: false, validFrom: start - 1000, expiresAt: start + 60000
	} as const;
	const current = {
		organizationId: binding.organizationId, companyId: binding.companyId,
		contractVersion: binding.contractVersion, rowRevision: binding.rowRevision,
		authorizationGeneration: binding.authorizationGeneration,
		subjectActive: binding.authoritySource === 'delegation', grants: [grant]
	} as const;
	const base = { binding, workerId, leaseGeneration, now, current, receipts: [] } as const;
	const claim = { ...base, kind: 'claim', leaseExpiresAt: now + 1000 } as const;
	const dispatch = { ...base, kind: 'dispatch' } as const;
	const query = { ...base, kind: 'query' } as const;
	const handoff = { ...base, kind: 'handoff' } as const;
	const receipt = {
		binding, dispatchGeneration: leaseGeneration, receiptId: 'receiver-1', status: 'accepted'
	} as const;
	const commit = { binding, receiptId: 'commit-1', status: 'committed' } as const;
	const scenario: ErpAsyncEffectScenario = {
		job: binding, commitStatus: 'committed', commitReceipts: [commit], steps: [claim, dispatch]
	};
	function replay(...steps: readonly ErpEffectStep[]) {
		return model({ ...scenario, steps });
	}
	return { scenario, replay, grant, current, claim, dispatch, query, handoff, receipt, commit };
}

const { scenario, replay, grant, current, claim, dispatch, query, handoff, receipt, commit } = fixture();
const next = fixture(job, 'worker-2', 2, claim.leaseExpiresAt);
const pending = {
	commitStatus: 'committed', acceptanceStatus: 'unknown', operationKey: job.operationKey,
	effectKey: job.effectKey, dispatchGeneration: 1, exactlyOnce: false
} as const;

describe('T08.AC2.b — committed job, authority and lease', () => {
	it('keeps the synthetic model off and separates commit from initial delivery', () => {
		expect(replay()).toMatchObject({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending', status: 'ready',
			commitStatus: 'committed', acceptanceStatus: 'not-sent', dispatchGeneration: null,
			obligationBasis: null, leaseGeneration: 0
		});
		expect(replay(claim)).toMatchObject({ status: 'claimed', leaseGeneration: 1 });
		expect(replay(claim, { ...dispatch, receipts: [receipt] })).toMatchObject({
			status: 'accepted', acceptanceStatus: 'accepted', commitStatus: 'committed', exactlyOnce: false
		});
	});

	it('requires one matching commit receipt and a known committed state', () => {
		for (const commitStatus of ['pending', 'rolled-back', 'other'] as const) {
			expect(model({
				...scenario, commitStatus: commitStatus as ErpAsyncEffectScenario['commitStatus'], commitReceipts: []
			})).toMatchObject({ status: 'blocked', leaseGeneration: 0, dispatchGeneration: null });
		}
		for (const commitReceipts of [
			[], [commit, commit], [{ ...commit, receiptId: '' }],
			[{ ...commit, binding: { ...job, operationKey: 'other' } }],
			[{ ...commit, status: 'unknown' as 'committed' }]
		]) {
			expect(model({ ...scenario, commitReceipts })).toMatchObject({
				status: 'blocked', reason: 'commit-receipt', commitStatus: 'unverified'
			});
		}
		expect(model({ ...scenario, commitStatus: 'rolled-back' }).reason).toBe('commit-receipt');
	});

	it('binds every command, grant and receipt to the original job', () => {
		const changes: readonly Partial<ErpEffectBinding>[] = [
			{ jobId: 'job-2' }, { organizationId: 'org-2' }, { companyId: 'company-2' },
			{ subjectId: 'subject-2' }, { action: 'submit-report' }, { operationKey: 'operation-2' },
			{ effectKey: 'effect-2' }, { requestDigest: 'b'.repeat(64) }, { contractVersion: 4 },
			{ rowKey: 'order:1:line:3' }, { rowRevision: 6 }, { grantId: 'grant-2' },
			{ authorizationGeneration: 6 }, { authoritySource: 'organization' },
			{ obligationBasis: 'duty-1' }, { receiverLookup: false }
		];
		for (const change of changes) {
			const binding = { ...job, ...change };
			expect(replay(claim, { ...dispatch, binding }).reason).toBe('binding');
			expect(replay({ ...claim, current: { ...current, grants: [{ ...grant, binding }] } }).status)
				.toBe('paused');
			expect(model({ ...scenario, commitReceipts: [{ ...commit, binding }] }).reason).toBe('commit-receipt');
			expect(replay(claim, dispatch, { ...query, receipts: [{ ...receipt, binding }] }).reason)
				.toBe('acceptance-receipt');
		}
	});

	it('rejects malformed identifiers and unknown runtime values even in consistent fixtures', () => {
		const invalid: readonly Partial<ErpEffectBinding>[] = [
			{ jobId: '' }, { organizationId: ' ' }, { companyId: 'bad id' }, { rowKey: 'row\n' },
			{ effectKey: ' key' }, { grantId: 'bad/id' }, { requestDigest: 'aaa' },
			{ action: 'other' as ErpEffectBinding['action'] },
			{ authoritySource: 'other' as ErpEffectBinding['authoritySource'] },
			{ receiverLookup: 'true' as unknown as boolean }, { obligationBasis: 'self-assigned' },
			{ authoritySource: 'organization', obligationBasis: null }
		];
		for (const change of invalid) {
			expect(model(fixture({ ...job, ...change }).scenario).reason).toBe('invalid-job');
		}
		expect(replay({ ...claim, workerId: '' }).reason).toBe('invalid-step');
		expect(replay(claim, { ...dispatch, kind: 'other' as 'dispatch' }).reason).toBe('invalid-step');
	});

	it.each([NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1])(
		'rejects invalid numeric evidence %s', value => {
			for (const change of [
				{ contractVersion: value }, { rowRevision: value }, { authorizationGeneration: value }
			]) expect(model(fixture({ ...job, ...change }).scenario).reason).toBe('invalid-job');
			expect(replay({ ...claim, now: value }).status).toBe('blocked');
			expect(replay({ ...claim, leaseGeneration: value }).status).toBe('blocked');
			expect(replay({ ...claim, leaseExpiresAt: value }).status).toBe('blocked');
			expect(replay({ ...claim, current: { ...current, grants: [{ ...grant, expiresAt: value }] } }).status)
				.toBe('paused');
		}
	);

	it('rechecks current authority before sending and before reconciling', () => {
		const denied: readonly ErpEffectStep['current'][] = [
			{ ...current, organizationId: 'org-2' }, { ...current, companyId: 'company-2' },
			{ ...current, contractVersion: 4 }, { ...current, rowRevision: 8 },
			{ ...current, authorizationGeneration: 6 }, { ...current, subjectActive: false },
			{ ...current, grants: [] }, { ...current, grants: [grant, grant] },
			{ ...current, grants: [grant, { ...grant, revoked: true }] },
			{ ...current, grants: [{ ...grant, role: 'viewer' }] },
			{ ...current, grants: [{ ...grant, role: 'other' as 'delegate' }] },
			{ ...current, grants: [{ ...grant, workerId: 'worker-2' }] },
			{ ...current, grants: [{ ...grant, revoked: true }] },
			{ ...current, grants: [{ ...grant, validFrom: start + 1 }] },
			{ ...current, grants: [{ ...grant, expiresAt: start }] }
		];
		for (const snapshot of denied) {
			expect(replay(claim, { ...dispatch, current: snapshot })).toMatchObject({
				status: 'paused', reason: 'authority', dispatchGeneration: null
			});
			expect(replay(claim, dispatch, { ...query, current: snapshot, receipts: [receipt] }))
				.toMatchObject({ ...pending, status: 'paused' });
		}
	});

	it('requires a separately committed organization basis, valid permit, current contract and own lease', () => {
		const duty = fixture({
			...job, authoritySource: 'organization', obligationBasis: 'duty-1',
			action: 'submit-report', grantId: 'permit-1'
		});
		expect(duty.current.subjectActive).toBe(false);
		expect(model(duty.scenario)).toMatchObject({ ...pending, obligationBasis: 'duty-1' });
		expect(replay(claim, duty.dispatch).reason).toBe('binding');
		expect(duty.replay(duty.dispatch).reason).toBe('lease');
		expect(duty.replay(duty.claim, { ...duty.dispatch, now: duty.claim.leaseExpiresAt }).reason).toBe('lease');
		for (const snapshot of [
			{ ...duty.current, contractVersion: 4 }, { ...duty.current, grants: [] },
			{ ...duty.current, grants: [{ ...duty.grant, revoked: true }] },
			{ ...duty.current, grants: [{ ...duty.grant, expiresAt: start }] },
			{ ...duty.current, grants: [{ ...duty.grant, role: 'delegate' as const }] }
		]) {
			expect(duty.replay(duty.claim, { ...duty.dispatch, current: snapshot }).status).toBe('paused');
		}
	});

	it('fences duplicate claims, clock regression, wrong holders and stale generations', () => {
		expect(replay(claim, claim).reason).toBe('duplicate-claim');
		expect(replay(claim, { ...next.claim, now: start }).reason).toBe('duplicate-claim');
		expect(replay(claim, { ...dispatch, now: start - 1 }).reason).toBe('invalid-step');
		expect(replay(claim, { ...next.dispatch, now: start, leaseGeneration: 1 }).reason).toBe('lease');
		expect(replay(claim, { ...dispatch, now: claim.leaseExpiresAt }).reason).toBe('lease');
		expect(replay(claim, { ...next.claim, leaseGeneration: 1 }).reason).toBe('lease');
		expect(replay(claim, { ...next.claim, leaseGeneration: 3 }).reason).toBe('lease');
		expect(replay(claim, next.claim, next.dispatch)).toMatchObject({
			status: 'pending-reconciliation', leaseGeneration: 2, dispatchGeneration: 2
		});
	});
});

describe('T08.AC3.b — uncertain external acceptance', () => {
	it('keeps a lost reply pending across empty lookups and a fresh lease, without resending', () => {
		expect(model(scenario)).toMatchObject({ ...pending, status: 'pending-reconciliation' });
		expect(replay(claim, dispatch, query, next.claim, next.query)).toMatchObject({
			...pending, leaseGeneration: 2, status: 'pending-reconciliation'
		});
		expect(replay(claim, dispatch, dispatch)).toMatchObject({ ...pending, reason: 'already-dispatched' });
		expect(replay(claim, dispatch, next.claim, next.dispatch)).toMatchObject({
			...pending, reason: 'already-dispatched'
		});
	});

	it('requires a live lease to reconcile the original attempt', () => {
		const late = { ...query, now: claim.leaseExpiresAt, receipts: [receipt] };
		expect(replay(claim, dispatch, late)).toMatchObject({ ...pending, reason: 'lease' });
		expect(replay(claim, dispatch, next.claim, late)).toMatchObject({ ...pending, reason: 'lease' });
		expect(replay(claim, dispatch, next.claim, { ...next.query, leaseGeneration: 1, receipts: [receipt] })
			.reason).toBe('lease');
		expect(replay(claim, dispatch, next.claim, { ...next.query, receipts: [receipt] })).toMatchObject({
			status: 'accepted', acceptanceStatus: 'accepted', leaseGeneration: 2, dispatchGeneration: 1
		});
	});

	it('never infers acceptance from absent, duplicate or contradictory receipts', () => {
		expect(replay(claim, query).reason).toBe('no-dispatch');
		expect(replay({ ...claim, receipts: [receipt] }).reason).toBe('acceptance-receipt');
		for (const receipts of [
			[receipt, receipt], [receipt, { ...receipt, dispatchGeneration: 2 }],
			[{ ...receipt, receiptId: '' }], [{ ...receipt, receiptId: commit.receiptId }],
			[{ ...receipt, dispatchGeneration: 2 }], [{ ...receipt, status: 'other' as 'accepted' }]
		]) {
			expect(replay(claim, dispatch, { ...query, receipts })).toMatchObject({
				...pending, status: 'blocked', reason: 'acceptance-receipt'
			});
		}
		expect(replay(claim, { ...dispatch, receipts: [receipt] }, dispatch)).toMatchObject({
			acceptanceStatus: 'accepted', reason: 'terminal'
		});
	});

	it('leaves manual review as the only fallback without receiver lookup', () => {
		const offline = fixture({ ...job, receiverLookup: false });
		expect(offline.replay(offline.claim, offline.dispatch, offline.query).reason).toBe('lookup-unavailable');
		expect(offline.replay(offline.claim, offline.dispatch, offline.handoff))
			.toMatchObject({ ...pending, status: 'manual-review' });
		expect(replay(claim, dispatch, handoff, dispatch)).toMatchObject({ ...pending, reason: 'terminal' });
	});

	it('returns frozen scalar snapshots and leaves nested fixture inputs mutable', () => {
		const binding = { ...job };
		const input = fixture(binding);
		const output = model(input.scenario);
		expect(Object.isFrozen(output)).toBe(true);
		expect(Object.values(output).every(value => value === null || typeof value !== 'object')).toBe(true);
		for (const evidence of [input.scenario, input.scenario.steps, input.current.grants, input.grant, binding]) {
			expect(Object.isFrozen(evidence)).toBe(false);
		}
		binding.effectKey = 'effect-2';
		expect(output.effectKey).toBe('effect-1');
	});
});
