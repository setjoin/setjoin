import { describe, expect, it } from 'vitest';
import {
	buildCrossHostActionSignoff, type CrossHostBinding, type CrossHostPlan,
	type CrossHostReview, type CrossHostRun
} from './crossHostActionSignoff';

// All records, including claims about isolated originals, are synthetic fixtures.
const binding: CrossHostBinding = {
	sampleId: 'totals-2024-06-15', sampleDigest: 'a'.repeat(64),
	kind: 'com', packageName: 'FixtureTotals', packageVersion: '1.2', packageDigest: 'b'.repeat(64),
	from: 'Excel', to: 'Outlook', operation: 'draft-summary', receiverId: 'sink-1',
	environment: 'windows-lab-1', configuration: 'profile-1', role: 'editor', locale: 'zh-CN', region: 'CN'
};
const plan: CrossHostPlan = {
	binding, referenceBuild: '16.0.100', candidateBuild: '16.0.101',
	authorizationId: 'approval-1', reviewerId: 'reviewer-1'
};
const action = { output: 'draft-1', permissions: 'draft-only', state: 'isolated' };
const rollback = {
	interruptedWorkStopped: true, accessRevoked: true, uninstalled: true,
	returnedHost: binding.from, beforeDigest: 'c'.repeat(64), restoredDigest: 'c'.repeat(64)
};
const match = { conclusion: 'match' } as const;

function review(scope: CrossHostReview['scope'] = 'local', target = binding): CrossHostReview {
	const reference: CrossHostRun = {
		binding: target, scope, build: plan.referenceBuild, copyId: 'copy-a',
		source: 'isolated-windows-original', syntheticInput: true, isolatedReceiver: true, externalDeliveries: 0,
		observations: {
			action,
			interruption: { output: 'cancelled', permissions: 'draft-only', state: 'idle' },
			revocation: { output: 'denied', permissions: 'none', state: 'revoked' },
			uninstall: { output: 'removed', permissions: 'none', state: 'absent' },
			'return-to-host': { output: target.from, permissions: 'none', state: 'restored' }
		},
		rollback: { ...rollback, returnedHost: target.from }
	};
	return {
		scope, evidenceId: 'record-' + scope, redacted: true,
		authorizationId: plan.authorizationId, reviewerId: plan.reviewerId,
		reference, candidate: { ...reference, build: plan.candidateBuild, copyId: 'copy-b' },
		findings: {
			action: match, interruption: match, revocation: match, uninstall: match, 'return-to-host': match
		}
	};
}

const sample = review();
function local(candidate: Partial<CrossHostRun> = {}, changes: Partial<CrossHostReview> = {}) {
	return buildCrossHostActionSignoff(plan, [{
		...sample, candidate: { ...sample.candidate, ...candidate }, ...changes
	}]).rows[0];
}

describe('cross-host original package sign-off', () => {
	it('keeps absent scopes pending and isolates local evidence from other dependencies', () => {
		const empty = buildCrossHostActionSignoff(plan);
		expect(empty.rows.map(row => row.scope)).toEqual(['local', 'server', 'second-device', 'peripheral', 'license']);
		expect(empty.rows.every(row => row.verdict === 'pending')).toBe(true);
		const matrix = buildCrossHostActionSignoff(plan, [review('second-device'), sample]);
		expect(matrix.rows.map(row => row.verdict)).toEqual(['as-is', 'pending', 'as-is', 'pending', 'pending']);
		expect(matrix.comparison).toBe('pending');
		expect(matrix.rows[0].checks.map(result => result.check)).toEqual([
			'action', 'interruption', 'revocation', 'uninstall', 'return-to-host'
		]);
	});

	it('binds each direction and package independently across documents, sheets and mail', () => {
		const target: CrossHostBinding = { ...binding, from: 'Word', to: 'Excel', kind: 'vsto', operation: 'export-table' };
		const result = buildCrossHostActionSignoff({ ...plan, binding: target }, [review('local', target)]);
		expect(result.rows[0].verdict).toBe('as-is');
		expect(result.plan?.binding).toEqual(target);
		expect(local({ binding: target }).gaps).toEqual(['unbound-run']);
	});

	it('requires a complete plan, exact approval, redaction and one review per scope', () => {
		for (const change of [
			{ authorizationId: '' }, { reviewerId: ' ' }, { candidateBuild: '' },
			{ binding: 'invalid' as unknown as CrossHostBinding },
			{ binding: { ...binding, to: binding.from } }, { binding: { ...binding, environment: '' } },
			{ binding: { ...binding, sampleDigest: 'a'.repeat(63) } },
			{ binding: { ...binding, packageDigest: 'x'.repeat(64) } },
			{ binding: { ...binding, role: 'editor\nadmin' } }
		]) {
			expect(buildCrossHostActionSignoff({ ...plan, ...change }, [sample]).rows[0].gaps).toEqual(['incomplete-plan']);
		}
		for (const changes of [{ reviewerId: 'other' }, { authorizationId: 'other' }, { evidenceId: '' }, { redacted: false }]) {
			expect(local({}, changes)).toMatchObject({ verdict: 'pending', checks: [], gaps: ['unapproved-review'] });
		}
		expect(buildCrossHostActionSignoff(plan, [sample, sample]).rows[0].gaps).toEqual(['duplicate-review']);
	});

	it('withholds original and native evidence when a missing review could hide a duplicate', () => {
		const reviews: CrossHostReview[] = [
			sample, { ...sample, evidenceId: 'rewrite', candidate: { ...sample.candidate, source: 'native' } }
		];
		reviews.length += 1;
		const result = buildCrossHostActionSignoff(plan, reviews);
		expect(result.rows[0]).toMatchObject({ verdict: 'pending', evidenceId: null, checks: [], gaps: ['missing-review'] });
		expect(result.nativeAlternatives).toEqual([]);
	});

	it('rejects all-zero package or sample digests even when both runs match the plan', () => {
		for (const key of ['packageDigest', 'sampleDigest'] as const) {
			const target = { ...binding, [key]: '0'.repeat(64) };
			const result = buildCrossHostActionSignoff({ ...plan, binding: target }, [review('local', target)]);
			expect(result.plan).toBeNull();
			expect(result.rows[0]).toMatchObject({ verdict: 'pending', gaps: ['incomplete-plan'], checks: [] });
		}
	});

	it('rejects stale evidence on either copy even when both observations match', () => {
		const drift: readonly Partial<CrossHostBinding>[] = [
			{ sampleId: 'next' }, { sampleDigest: 'd'.repeat(64) }, { packageDigest: 'e'.repeat(64) },
			{ kind: 'vsto' }, { packageName: 'other' }, { packageVersion: '1.3' }, { from: 'Word' }, { to: 'Word' },
			{ operation: 'other' }, { environment: 'lab-2' }, { configuration: 'other' }, { role: 'viewer' },
			{ locale: 'zh-TW' }, { region: 'TW' }, { receiverId: 'sink-2' }
		];
		for (const change of drift) {
			const changed = { ...binding, ...change };
			expect(local({ binding: changed }).gaps).toEqual(['unbound-run']);
			expect(local({}, { reference: { ...sample.reference, binding: changed } }).gaps).toEqual(['unbound-run']);
		}
		expect(local({ scope: 'server' }).gaps).toEqual(['unbound-run']);
		expect(local({ build: plan.referenceBuild }).gaps).toEqual(['unbound-run']);
		expect(local({ copyId: sample.reference.copyId }).gaps).toEqual(['shared-copy']);
	});

	it('excludes unsafe runs, simulations and native rewrites from original credit', () => {
		for (const change of [{ syntheticInput: false }, { isolatedReceiver: false }, { externalDeliveries: 1 }]) {
			expect(local(change)).toMatchObject({ verdict: 'pending', checks: [], gaps: ['unsafe-run'] });
		}
		expect(local({ source: 'simulation' }).gaps).toEqual(['not-original']);
		const native: CrossHostReview = {
			...sample, evidenceId: 'rewrite', candidate: { ...sample.candidate, source: 'native' }
		};
		const result = buildCrossHostActionSignoff(plan, [native]);
		expect(result.nativeAlternatives).toEqual(['rewrite']);
		expect(result.rows[0].verdict).toBe('pending');
		expect(buildCrossHostActionSignoff(plan, [native, sample]).rows[0].evidenceId).toBe(sample.evidenceId);
	});

	it('rejects unsafe reference evidence with an unchanged candidate', () => {
		const localReview = review('local');
		const secondDevice = review('second-device');
		const reviews = [localReview, secondDevice];
		const baseline = buildCrossHostActionSignoff(plan, reviews);
		expect(baseline.rows.map(row => row.verdict)).toEqual(['as-is', 'pending', 'as-is', 'pending', 'pending']);
		expect(baseline.comparison).toBe('pending');
		expect(baseline.nativeAlternatives).toEqual([]);

		for (const change of [{ syntheticInput: false }, { isolatedReceiver: false }, { externalDeliveries: 1 }]) {
			const reference = { ...localReview.reference, ...change };
			const result = buildCrossHostActionSignoff(plan, [{ ...localReview, reference }, secondDevice]);
			expect(result.rows[0]).toEqual({
				scope: 'local', verdict: 'pending', gaps: ['unsafe-run'], evidenceId: null, checks: []
			});
			expect(result.rows.slice(1)).toEqual(baseline.rows.slice(1));
			expect(result.nativeAlternatives).toEqual([]);
			expect(result.comparison).toBe('pending');
		}

		expect(buildCrossHostActionSignoff(plan, reviews)).toEqual(baseline);
		expect(localReview.reference.rollback).toEqual(rollback);
		expect(localReview.candidate.rollback).toEqual(rollback);

		const reference = { ...localReview.reference, rollback: { ...rollback, restoredDigest: 'd'.repeat(64) } };
		const failed = buildCrossHostActionSignoff(plan, [{ ...localReview, reference }, secondDevice]);
		expect(failed.rows[0]).toMatchObject({
			scope: 'local', verdict: 'unavailable', gaps: ['unsafe-exit'],
			checks: [
				{ check: 'action', verdict: 'as-is' },
				{ check: 'interruption', verdict: 'as-is' },
				{ check: 'revocation', verdict: 'as-is' },
				{ check: 'uninstall', verdict: 'as-is' },
				{ check: 'return-to-host', verdict: 'unavailable', gap: 'unsafe-exit' }
			]
		});
		expect(failed.rows.slice(1)).toEqual(baseline.rows.slice(1));
		expect(buildCrossHostActionSignoff(plan, reviews)).toEqual(baseline);
	});

	it('distinguishes missing exit proof from an observed failure on either host', () => {
		expect(local({ rollback: undefined })).toMatchObject({ verdict: 'pending', gaps: ['missing-rollback'] });
		expect(local({ rollback: { ...rollback, beforeDigest: '' } }).verdict).toBe('pending');
		for (const change of [
			{ interruptedWorkStopped: false }, { accessRevoked: false }, { uninstalled: false },
			{ returnedHost: binding.to }, { restoredDigest: 'd'.repeat(64) }
		]) {
			const unsafe = { ...rollback, ...change };
			expect(local({ rollback: unsafe })).toMatchObject({ verdict: 'unavailable', gaps: ['unsafe-exit'] });
			expect(local({}, { reference: { ...sample.reference, rollback: unsafe } }).verdict).toBe('unavailable');
		}
		expect(local({ observations: { action } }).gaps).toEqual(['incomplete-check']);
		expect(local({}, { findings: {} }).verdict).toBe('pending');
	});

	it('treats all-zero restore digests as missing proof on either copy', () => {
		// com_vsto_boundary::plan_trial requires a nonzero restore point.
		const zero = '0'.repeat(64);
		for (const change of [
			{ beforeDigest: zero }, { restoredDigest: zero }, { beforeDigest: zero, restoredDigest: zero }
		]) {
			const proof = { ...rollback, ...change };
			for (const row of [
				local({ rollback: proof }),
				local({}, { reference: { ...sample.reference, rollback: proof } })
			]) {
				expect(row).toMatchObject({ verdict: 'pending', gaps: ['missing-rollback'] });
				expect(row.checks.find(check => check.check === 'return-to-host')).toMatchObject({
					verdict: 'pending', gap: 'missing-rollback'
				});
			}
		}
		const valid = '0'.repeat(63) + '1';
		expect(local({ rollback: { ...rollback, beforeDigest: valid, restoredDigest: valid } }).verdict).toBe('as-is');
	});

	it('checks the actual values even when marked matched and retains approved differences as partial', () => {
		for (const change of [{ output: 'other' }, { permissions: 'expanded' }, { state: 'queued' }]) {
			const observations = { ...sample.candidate.observations, action: { ...action, ...change } };
			expect(local({ observations }).gaps).toEqual(['unresolved-difference']);
		}
		const observed = { ...action, output: 'draft-2' };
		const observations = { ...sample.candidate.observations, action: observed };
		const intentional = { conclusion: 'intentional', difference: 'draft numbering' } as const;
		const findings = { ...sample.findings, action: intentional };
		expect(local({ observations }, { findings }).verdict).toBe('pending');
		const partial = local({ observations }, {
			findings: { ...findings, action: { ...intentional, approvedDecisionId: 'decision-1' } }
		});
		expect(partial.verdict).toBe('partial');
		expect(partial.checks[0]).toMatchObject({
			reference: action, observed, difference: 'draft numbering', approvedDecisionId: 'decision-1'
		});
		expect(local({ observations }, {
			findings: { ...findings, action: { conclusion: 'failed', difference: 'wrong draft' } }
		}).verdict).toBe('unavailable');
	});

	it('freezes detached snapshots without freezing or tracking caller data', () => {
		const input = { ...action };
		const candidate = { ...sample.candidate, observations: { ...sample.candidate.observations, action: input } };
		const result = buildCrossHostActionSignoff(plan, [{ ...sample, candidate }]);
		const row = result.rows[0];
		const check = row.checks[0];
		input.state = 'changed';
		expect(check.observed?.state).toBe('isolated');
		for (const value of [result, result.plan, result.plan?.binding, result.nativeAlternatives, result.rows,
			row, row.checks, row.gaps, check, check.reference, check.observed]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});
