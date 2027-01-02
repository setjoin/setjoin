import { describe, expect, it } from 'vitest';
import {
	buildExitDrillRetentionManifest as build, type ExitDrill, type ExitDrillBatch,
	type ExitDrillReview, type SourceRetentionEntry
} from './exitDrillRetentionManifest';

const asOf = '2024-06-15';
const retained: SourceRetentionEntry = {
	objectId: 'thread-2', evidencePath: 'archive/thread-2', approvalRef: 'path-approval',
	readOnly: true, permissionsExpanded: false, ownerId: 'custodian', renewOn: '2024-06-30'
};
const drill: ExitDrill = {
	stoppedAt: '2024-06-14T23:59:00Z', stopReceipt: 'stop-1',
	restoredAt: '2024-06-15T00:01:00Z', restoreReceipt: 'restore-1', maxRollbackSeconds: 120,
	oldDeviceWriteAt: '2024-06-15T00:00:00Z', oldDeviceWrite: 'rejected', oldDeviceWriteReceipt: 'rejection-1',
	historicalPermissions: 'preserved', historicalPermissionsRef: 'history-1'
};
const batch: ExitDrillBatch = {
	scope: {
		batchId: 'batch-1', environmentId: 'isolated-lab', migrationAuthorizationId: 'migration-only',
		adminId: 'admin-1', memberId: 'member-2', sampleId: 'fixture-1', sampleSha256: 'a'.repeat(64),
		referenceBuild: 'ref-1', candidateBuild: 'candidate-1', referenceCopyId: 'copy-a',
		candidateCopyId: 'copy-b', stepsRef: 'steps-1', locale: 'zh-CN', region: 'CN',
		configurationRef: 'profile-1'
	},
	sourceIds: ['file-1', 'thread-2'], verifiedExportIds: ['thread-2', 'file-1'],
	migratedIds: ['file-1'], unmigrated: [retained], drill, decision: 'request-source-exit'
};

function reviewsFor(input: ExitDrillBatch) {
	const target = build(input, asOf).reviewTarget;
	if (target === null) throw new Error('Expected a reviewable synthetic batch');
	function review(reviewerId: string, target: string): ExitDrillReview {
		return {
			reviewerId, target, receiptRef: 'receipt-' + reviewerId, conclusion: 'signed',
			referenceRef: 'expected-' + reviewerId, observedRef: 'actual-' + reviewerId,
			difference: 'none'
		};
	}
	return { admin: review(input.scope.adminId, target), member: review(input.scope.memberId, target) };
}

describe('H14 synthetic exit drill and source retention', () => {
	it('records only an exit request even at the exact rollback and renewal boundaries', () => {
		const input = { ...batch, unmigrated: [{ ...retained, renewOn: asOf }] };
		const result = build(input, asOf, reviewsFor(input));
		expect(result).toMatchObject({
			exportComplete: true, accountedFor: true, drill: { rollbackSeconds: 120 },
			exitBlockers: [], reviewBlockers: [], syntheticDecision: 'request-source-exit',
			externalDrill: 'pending', externalComparison: 'pending',
			retirementRecommended: false, canRetireSource: false
		});
	});

	it('keeps observation and rollback available for review after a failed drill', () => {
		for (const decision of ['observe', 'rollback'] as const) {
			const input = { ...batch, decision, drill: {} };
			const result = build(input, asOf, reviewsFor(input));
			expect(result.syntheticDecision).toBe(decision);
			expect(result.exitBlockers).toEqual(expect.arrayContaining([
				'missing-stop', 'missing-recovery', 'late-write-not-rejected', 'historical-permissions-unverified'
			]));
			expect(result.retirementRecommended).toBe(false);
		}
	});

	it('reconciles exact identities separately for export and final disposition', () => {
		for (const verifiedExportIds of [['file-1'], ['file-1', 'file-1'], ['other', 'thread-2']]) {
			expect(build({ ...batch, verifiedExportIds }, asOf)).toMatchObject({
				exportComplete: false, accountedFor: true, reviewTarget: null
			});
		}
		for (const change of [
			{ sourceIds: [] }, { sourceIds: ['file-1', 'file-1'] }, { migratedIds: ['thread-2'] },
			{ unmigrated: [] }, { unmigrated: [retained, retained] }
		]) {
			expect(build({ ...batch, ...change }, asOf)).toMatchObject({
				accountedFor: false, reviewTarget: null
			});
		}
		const allMigrated = { ...batch, migratedIds: batch.sourceIds, unmigrated: [] };
		expect(build(allMigrated, asOf).exitBlockers).toEqual([]);
	});

	it('does not reuse signed array evidence for a scalar ID split into characters', () => {
		const ids = ['a', 'b'];
		const input = { ...batch, sourceIds: ids, verifiedExportIds: ids, migratedIds: ids, unmigrated: [] };
		const reviews = reviewsFor(input);
		for (const field of ['sourceIds', 'verifiedExportIds', 'migratedIds']) {
			const changed = { ...input };
			Reflect.set(changed, field, 'ab');
			expect(build(changed, asOf, reviews)).toMatchObject({
				exportComplete: field === 'migratedIds', accountedFor: field === 'verifiedExportIds',
				reviewTarget: null, syntheticDecision: 'pending',
			});
		}
	});

	it('flags unsafe custody on the affected row and withholds the exit request', () => {
		for (const change of [
			{ evidencePath: '' }, { evidencePath: '../thread-2' }, { evidencePath: 'archive/\nfile' },
			{ approvalRef: '' }, { readOnly: false }, { permissionsExpanded: true },
			{ ownerId: ' ' }, { renewOn: '2024-06-14' }, { renewOn: '2024-06-31' }
		]) {
			const result = build({ ...batch, unmigrated: [{ ...retained, ...change }] }, asOf);
			expect(result.unmigrated[0].issues.length).toBeGreaterThan(0);
			expect(result.exitBlockers).toContain('unsafe-retention');
			expect(result.reviewTarget).toBeNull();
		}
	});

	it('requires independent receipts, a denied late write and preserved historical access', () => {
		const failures: readonly Partial<ExitDrill>[] = [
			{ stopReceipt: '' }, { restoreReceipt: drill.stopReceipt }, { restoreReceipt: '' },
			{ oldDeviceWriteAt: '2024-06-14T23:58:59Z' }, { oldDeviceWriteAt: '' },
			{ oldDeviceWrite: 'accepted' }, { oldDeviceWriteReceipt: '' },
			{ historicalPermissions: 'expanded' }, { historicalPermissionsRef: '' }
		];
		for (const change of failures) {
			expect(build({ ...batch, drill: { ...drill, ...change } }, asOf).reviewTarget).toBeNull();
		}
	});

	it.each([drill.stoppedAt, drill.restoredAt, '2024-06-15T00:01:01Z'])(
		'blocks exit but preserves observation and rollback for a rejected write outside the stop window at %s',
		oldDeviceWriteAt => {
			const input = { ...batch, drill: { ...drill, oldDeviceWriteAt } };
			expect(build(input, asOf)).toMatchObject({
				exitBlockers: ['late-write-not-rejected'], reviewTarget: null, syntheticDecision: 'pending'
			});
			for (const decision of ['observe', 'rollback'] as const) {
				const fallback = { ...input, decision };
				expect(build(fallback, asOf, reviewsFor(fallback))).toMatchObject({
					exitBlockers: ['late-write-not-rejected'], syntheticDecision: decision,
					retirementRecommended: false, canRetireSource: false
				});
			}
		}
	);

	it('allows a rejected write one second inside either boundary', () => {
		for (const oldDeviceWriteAt of ['2024-06-14T23:59:01Z', '2024-06-15T00:00:59Z']) {
			const input = { ...batch, drill: { ...drill, oldDeviceWriteAt } };
			expect(build(input, asOf, reviewsFor(input)).syntheticDecision).toBe('request-source-exit');
		}
	});

	it('rejects reversed, impossible, future and over-budget recoveries', () => {
		for (const change of [
			{ restoredAt: drill.stoppedAt }, { restoredAt: '2024-06-14T23:58:59Z' },
			{ stoppedAt: '2024-02-30T00:00:00Z' }, { restoredAt: '2024-06-16T00:00:00Z' },
			{ maxRollbackSeconds: Number.NaN }, { maxRollbackSeconds: 0 }
		]) {
			const result = build({ ...batch, drill: { ...drill, ...change } }, asOf);
			expect(result.exitBlockers).toContain('invalid-rollback-window');
		}
		const tooSlow = { ...drill, restoredAt: '2024-06-15T00:01:01Z' };
		expect(build({ ...batch, drill: tooSlow }, asOf).exitBlockers).toEqual(['rollback-too-slow']);
	});

	it('blocks drill timing, renewal and exit when the review day is invalid', () => {
		const reviews = reviewsFor(batch);
		// The first two strings sort between the drill and renewal dates.
		for (const day of ['2024-06-2', '2024-06-15T00:00:00Z', '2024-06-31', '']) {
			const result = build(batch, day, reviews);
			expect(result.drill.rollbackSeconds).toBeNull();
			expect(result.drill.issues).toEqual(expect.arrayContaining([
				'missing-stop', 'missing-recovery', 'late-write-not-rejected', 'invalid-rollback-window'
			]));
			expect(result.unmigrated[0].issues).toEqual(['invalid-or-overdue-renewal']);
			expect(result.exitBlockers).toEqual(expect.arrayContaining(['invalid-review-day', 'unsafe-retention']));
			expect(result.reviewBlockers).toContain('invalid-review-scope');
			expect(result.reviewTarget).toBeNull();
			expect(result.syntheticDecision).toBe('pending');
		}
	});

	it('requires a valid review day even without retained rows or an exit request', () => {
		const allMigrated = { ...batch, migratedIds: batch.sourceIds, unmigrated: [] };
		for (const decision of ['request-source-exit', 'observe', 'rollback'] as const) {
			const result = build({ ...allMigrated, decision }, '2024-02-30');
			expect(result.exitBlockers).toContain('invalid-review-day');
			expect(result.reviewTarget).toBeNull();
			expect(result.syntheticDecision).toBe('pending');
		}
	});

	it('leaves missing scope, shared copies or a single reviewer pending', () => {
		for (const change of [
			{ migrationAuthorizationId: '' }, { environmentId: '' }, { candidateBuild: '' },
			{ sampleSha256: 'invalid' }, { memberId: 'ADMIN-1' }, { candidateCopyId: 'copy-a' }
		]) {
			const scope = { ...batch.scope, ...change };
			expect(build({ ...batch, scope }, asOf).reviewTarget).toBeNull();
		}
		expect(build(batch, '2024-02-30').reviewTarget).toBeNull();
		const { admin, member } = reviewsFor(batch);
		expect(build(batch, asOf, { admin }).reviewBlockers).toEqual(['member-review-required']);
		expect(build(batch, asOf, { member }).reviewBlockers).toEqual(['admin-review-required']);
		expect(build(batch, asOf, { admin, member: admin }).syntheticDecision).toBe('pending');
	});

	it('requires distinct sign-offs and an approved decision for intentional differences', () => {
		const { admin, member } = reviewsFor(batch);
		const failures: readonly Partial<ExitDrillReview>[] = [
			{ receiptRef: admin.receiptRef }, { conclusion: 'declined' }, { observedRef: '' },
			{ difference: 'unexplained', approvedDecisionRef: 'decision-1' }, { difference: 'intentional' }
		];
		for (const change of failures) {
			const result = build(batch, asOf, { admin, member: { ...member, ...change } });
			expect(result.syntheticDecision).toBe('pending');
		}
		const accepted = build(batch, asOf, {
			admin, member: { ...member, difference: 'intentional', approvedDecisionRef: 'decision-1' }
		});
		expect(accepted.syntheticDecision).toBe('request-source-exit');
		expect(accepted.externalComparison).toBe('pending');
	});

	it('keeps reviews valid across key reordering and ignores undeclared metadata', () => {
		const reviews = reviewsFor(batch);
		const { configurationRef, ...scope } = batch.scope;
		const { renewOn, ...row } = retained;
		const { historicalPermissions, ...cycle } = drill;
		const reordered = {
			decision: batch.decision,
			drill: { historicalPermissions, ...cycle, note: 'local' },
			unmigrated: [{ renewOn, ...row, note: 'local' }],
			migratedIds: batch.migratedIds, verifiedExportIds: batch.verifiedExportIds,
			sourceIds: batch.sourceIds,
			scope: { configurationRef, ...scope, note: 'local' },
			note: 'local'
		};
		const result = build(reordered, asOf, reviews);
		expect(result.reviewTarget).toBe(reviews.admin.target);
		expect(result.syntheticDecision).toBe('request-source-exit');
	});

	it('keeps caller serialization hooks from hiding changed evidence', () => {
		const reviews = reviewsFor(batch);
		const replacement = { ...drill, restoreReceipt: 'replacement', toJSON: () => drill };
		const result = build({ ...batch, drill: replacement }, asOf, reviews);
		expect(result.exitBlockers).toEqual([]);
		expect(result.reviewTarget).not.toBeNull();
		expect(result.reviewTarget).not.toBe(reviews.admin.target);
		expect(result.syntheticDecision).toBe('pending');
	});

	it('invalidates reviews after a change of batch, decision, evidence or review day', () => {
		const reviews = reviewsFor(batch);
		const changed: readonly ExitDrillBatch[] = [
			{ ...batch, scope: { ...batch.scope, batchId: 'batch-2' } }, { ...batch, decision: 'observe' },
			{ ...batch, unmigrated: [{ ...retained, ownerId: 'different-owner' }] },
			{ ...batch, drill: { ...drill, restoreReceipt: 'replacement' } }
		];
		for (const input of changed) {
			expect(build(input, asOf, reviews).syntheticDecision).toBe('pending');
		}
		expect(build(batch, '2024-06-16', reviews).syntheticDecision).toBe('pending');
	});

	it('freezes a detached manifest without freezing the caller', () => {
		const row = { ...retained };
		const result = build({ ...batch, unmigrated: [row] }, asOf);
		row.ownerId = 'new-owner';
		expect(result.unmigrated[0]).toEqual({ ...retained, issues: [] });
		for (const value of [
			result, result.unmigrated, result.unmigrated[0], result.unmigrated[0].issues,
			result.drill, result.drill.issues, result.exitBlockers, result.reviewBlockers
		]) expect(Object.isFrozen(value)).toBe(true);
	});
});
