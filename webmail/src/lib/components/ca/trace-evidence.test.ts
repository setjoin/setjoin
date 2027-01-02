import { describe, expect, it } from 'vitest';
import {
	decisionKey,
	decisionTone,
	mapFirstFailed,
	mapLegacyOutcome,
	readReportOnlyFinding,
	readSimulateEvidence,
	readTraceRows,
	reportOnlyOutcome
} from './trace-evidence';

describe('trace-evidence', () => {
	it('maps real service evaluated rows (name/scope/first_failed) and marks the matched policy', () => {
		const rows = readTraceRows([
			{
				policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
				outcome: 'skipped', first_failed: 'scope:group'
			},
			{ policy_id: 9402, name: 'Block legacy IMAP', priority: 10, scope: 'global', outcome: 'applied' },
			{ policy_id: 'not-a-number', name: 'Ignored', priority: 1, scope: 'global', outcome: 'applied' }
		], 9402);
		expect(rows).toHaveLength(2);
		expect(rows[0]).toMatchObject({
			policy_name: 'Skip beta',
			scope_type: 'global',
			first_failed_key: 'scope',
			first_failed_detail: 'group',
			matched: false
		});
		expect(rows[1]).toMatchObject({
			policy_name: 'Block legacy IMAP',
			scope_type: 'global',
			outcome: 'applied',
			matched: true
		});
		expect(rows[1].first_failed_key).toBeUndefined();
	});

	it('splits scope first_failed values and preserves other real condition keys', () => {
		expect(mapFirstFailed('scope:user')).toEqual({
			first_failed_key: 'scope',
			first_failed_detail: 'user'
		});
		expect(mapFirstFailed('device_platform')).toEqual({ first_failed_key: 'device_platform' });
		expect(mapFirstFailed('  ')).toEqual({});
	});

	it('keeps legacy first_failed_key/detail and explicit matched for compatibility', () => {
		const rows = readTraceRows([{
			policy_id: 5, priority: 1, policy_name: 'Geo block', outcome: 'would_block',
			first_failed_key: 'country_in', first_failed_detail: 'RU ∉ {US, CA}', matched: true
		}]);
		expect(rows[0]).toMatchObject({
			policy_name: 'Geo block',
			first_failed_key: 'country_in',
			first_failed_detail: 'RU ∉ {US, CA}',
			matched: true
		});
	});

	it('highlights the deciding row when no matched_policy_id exists, but never overrides one', () => {
		const skipped = {
			policy_id: 10, name: 'Skipped', priority: 2, scope: 'global',
			outcome: 'skipped', first_failed: 'country_in'
		};
		const reportBlock = {
			policy_id: 11, name: 'Report block', priority: 1, scope: 'global', outcome: 'would_block'
		};
		const rows = readTraceRows([skipped, reportBlock]);
		expect(rows[0].matched).toBeUndefined();
		expect(rows[1].matched).toBe(true);

		const allowed = readTraceRows([skipped, { ...reportBlock, outcome: 'applied' }]);
		expect(allowed[1].matched).toBe(true);

		// An authoritative matched_policy_id with no matching trace row stays unmatched.
		const missing = readTraceRows([skipped, { ...reportBlock, outcome: 'applied' }], 999);
		expect(missing.some((row) => row.matched === true)).toBe(false);
	});

	it('highlights the applied policy over an earlier report-only hit when the match ID is absent', () => {
		const rows = readTraceRows([
			{ policy_id: 1, name: 'Report block', priority: 20, outcome: 'would_block' },
			{ policy_id: 2, name: 'Enforced allow', priority: 10, outcome: 'applied' }
		]);
		expect(rows.filter((row) => row.matched).map((row) => row.policy_id)).toEqual([2]);
	});

	it('preserves an explicit negative match unless the service supplies a matched policy', () => {
		const row = { policy_id: 8, priority: 1, name: 'Audit', outcome: 'would_notify', matched: false };
		expect(readTraceRows([row])[0].matched).toBe(false);
		expect(readTraceRows([row], 8)[0].matched).toBe(true);
	});

	it('maps decision verbs to localized keys and tones without treating them as trace outcomes', () => {
		expect(decisionKey('allow')).toBe('admin.conditional_access.decision.allow');
		expect(decisionKey('block')).toBe('admin.conditional_access.decision.block');
		expect(decisionKey('step_up')).toBe('admin.conditional_access.decision.step_up');
		expect(decisionKey('notify')).toBe('admin.conditional_access.decision.notify');
		expect(decisionKey('throttle')).toBeNull();
		expect(decisionTone('block')).toBe('danger');
		expect(decisionTone('step_up')).toBe('warning');
		expect(decisionTone('allow')).toBe('success');
		expect(decisionTone('throttle')).toBe('neutral');
		expect(reportOnlyOutcome('block')).toBe('would_block');
		expect(reportOnlyOutcome('would_step_up')).toBe('would_step_up');
		expect(reportOnlyOutcome('allow')).toBeUndefined();
		expect(mapLegacyOutcome('blocked')).toBe('block');
		expect(mapLegacyOutcome('allowed')).toBe('allow');
	});

	it('reads the first would_* row exactly as evaluate() selects would_decision', () => {
		const trace = readTraceRows([
			{
				policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
				outcome: 'skipped', first_failed: 'country_in'
			},
			{
				policy_id: 9402, name: 'Report block', priority: 10, scope: 'global',
				outcome: 'would_block'
			}
		]);
		expect(readReportOnlyFinding(trace)).toEqual({
			outcome: 'would_block', decision: 'block', policyId: 9402, policyName: 'Report block'
		});
		expect(readReportOnlyFinding([])).toBeNull();
		expect(readReportOnlyFinding(readTraceRows([
			{ policy_id: 1, name: 'Skip', priority: 1, scope: 'global', outcome: 'skipped' }
		]))).toBeNull();
		// A leading would_allow decides the report-only outcome (would_decision=allow),
		// so a later would_block row must not be promoted.
		expect(readReportOnlyFinding(readTraceRows([
			{ policy_id: 1, name: 'Report allow', priority: 1, scope: 'global', outcome: 'would_allow' },
			{ policy_id: 2, name: 'Report block', priority: 2, scope: 'global', outcome: 'would_block' }
		]))).toBeNull();
		expect(readReportOnlyFinding(readTraceRows([
			{ policy_id: 3, name: 'Report step-up', priority: 3, scope: 'global', outcome: 'would_step_up' }
		]))).toMatchObject({ outcome: 'would_step_up', decision: 'step_up', policyId: 3 });
	});

	it('parses the real simulate body and rejects missing evidence', () => {
		const matched = readSimulateEvidence({
			matched_policy: 9402,
			decision: 'allow',
			grants: [{ type: 'allow' }],
			evaluated: [
				{
					policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
					outcome: 'skipped', first_failed: 'scope:group'
				},
				{ policy_id: 9402, name: 'Block legacy IMAP', priority: 10, scope: 'global', outcome: 'applied' }
			]
		});
		expect(matched).toMatchObject({
			matchedPolicyId: 9402,
			decision: 'allow',
			matchedPolicyName: 'Block legacy IMAP',
			matchedPolicyFound: true
		});
		expect(matched?.trace).toHaveLength(2);

		const none = readSimulateEvidence({ matched_policy: null, decision: 'applied', evaluated: [] });
		expect(none).toMatchObject({ matchedPolicyId: null, matchedPolicyFound: false });
		expect(none?.trace).toEqual([]);
		expect(none?.reportOnly).toBeNull();

		expect(readSimulateEvidence({ matched_policy: 1, decision: 'block' })).toBeNull();
		expect(readSimulateEvidence({ decision: 'block', evaluated: [] })).toBeNull();
		expect(readSimulateEvidence({ matched_policy: '1', decision: 'block', evaluated: [] })).toBeNull();
		expect(readSimulateEvidence(null)).toBeNull();
	});

	it('reports a report-only would-hit when no enforced policy matched', () => {
		const evidence = readSimulateEvidence({
			matched_policy: null,
			decision: 'applied',
			evaluated: [
				{
					policy_id: 9400, name: 'Skip beta', priority: 20, scope: 'global',
					outcome: 'skipped', first_failed: 'scope:group'
				},
				{
					policy_id: 9402, name: 'Report block', priority: 10, scope: 'global',
					outcome: 'would_block'
				}
			]
		});
		expect(evidence).toMatchObject({
			matchedPolicyId: null,
			decision: 'applied',
			matchedPolicyFound: false,
			reportOnly: {
				outcome: 'would_block', decision: 'block', policyId: 9402, policyName: 'Report block'
			}
		});
		expect(evidence?.trace[0].matched).toBeUndefined();
		expect(evidence?.trace[1].matched).toBe(true);

		// would_allow alone (or first) is the service's would_decision=allow -> no finding.
		const allowOnly = readSimulateEvidence({
			matched_policy: null, decision: 'applied',
			evaluated: [
				{ policy_id: 1, name: 'Report allow', priority: 1, scope: 'global', outcome: 'would_allow' }
			]
		});
		expect(allowOnly?.reportOnly).toBeNull();
		expect(allowOnly?.trace[0].matched).toBe(true);

		// An enforced match stays authoritative even if a report-only row precedes it.
		const enforced = readSimulateEvidence({
			matched_policy: 9402, decision: 'block',
			evaluated: [
				{ policy_id: 9400, name: 'Report block', priority: 20, scope: 'global', outcome: 'would_block' },
				{ policy_id: 9402, name: 'Enforced block', priority: 10, scope: 'global', outcome: 'applied' }
			]
		});
		expect(enforced?.reportOnly).toBeNull();
		expect(enforced?.trace[0].matched).toBe(false);
		expect(enforced?.trace[1].matched).toBe(true);
	});

	it('distinguishes an unknown first report-only decision from an explicit would_allow', () => {
		const simulate = (outcome: string) => readSimulateEvidence({
			matched_policy: null, decision: 'applied',
			evaluated: [
				{ policy_id: 1, name: 'First', priority: 1, outcome },
				{ policy_id: 2, name: 'Later', priority: 2, outcome: 'would_block' }
			]
		});
		expect(simulate('would_')).toBeNull();
		expect(simulate('would_throttle')).toBeNull();
		expect(simulate('would_allow')).toMatchObject({ reportOnly: null });
	});

	it('never derives a simulation from a truncated trace', () => {
		const result = { matched_policy: null, decision: 'applied' };
		const later = { policy_id: 2, name: 'Later', priority: 2, outcome: 'would_block' };
		for (const policy_id of ['bad', 0, -1]) {
			const first = { policy_id, name: 'First', priority: 1, outcome: 'would_allow' };
			expect(readSimulateEvidence({ ...result, evaluated: [first] })).toBeNull();
			expect(readSimulateEvidence({ ...result, evaluated: [first, later] })).toBeNull();
		}
		expect(readSimulateEvidence({ ...result, evaluated: [{ ...later, outcome: ' ' }] })).toBeNull();
	});

	it.each([' would_allow', 'would_block ', 'applied\t'])('rejects padded simulation outcome %j before selecting a finding', (outcome) => {
		expect(readSimulateEvidence({
			matched_policy: null, decision: 'applied',
			evaluated: [
				{ policy_id: 1, name: 'First', priority: 1, outcome },
				{ policy_id: 2, name: 'Later', priority: 2, outcome: 'would_block' }
			]
		})).toBeNull();
	});

	it('rejects a padded applied decision on an enforced match', () => {
		expect(readSimulateEvidence({
			matched_policy: 1, decision: 'applied ',
			evaluated: [{ policy_id: 1, name: 'Policy', priority: 1, outcome: 'applied' }]
		})).toBeNull();
	});

	it('rejects explicit match flags that contradict the enforced policy ID', () => {
		const result = { matched_policy: 2, decision: 'block' };
		const skipped = { policy_id: 1, name: 'Skipped', priority: 1, outcome: 'skipped', matched: false };
		const applied = { policy_id: 2, name: 'Enforced', priority: 2, outcome: 'applied', matched: true };
		expect(readSimulateEvidence({ ...result, evaluated: [skipped, { ...applied, matched: false }] })).toBeNull();
		expect(readSimulateEvidence({ ...result, evaluated: [{ ...skipped, matched: true }, applied] })).toBeNull();
		expect(readSimulateEvidence({ ...result, evaluated: [skipped, applied] })?.trace).toMatchObject([
			{ policy_id: 1, matched: false },
			{ policy_id: 2, matched: true }
		]);
	});

	it('rejects legacy highlights that contradict the first report-only decision', () => {
		const result = { matched_policy: null, decision: 'applied' };
		const skipped = { policy_id: 1, name: 'Skipped', priority: 1, outcome: 'skipped', matched: true };
		const first = { policy_id: 2, name: 'First', priority: 2, outcome: 'would_block' };
		const later = { policy_id: 3, name: 'Later', priority: 3, outcome: 'would_notify', matched: true };
		expect(readSimulateEvidence({ ...result, evaluated: [{ ...first, matched: false }] })).toBeNull();
		expect(readSimulateEvidence({ ...result, evaluated: [first, { ...later, matched: false }] })?.reportOnly?.policyId).toBe(2);
		expect(readSimulateEvidence({ ...result, evaluated: [skipped, first] })).toBeNull();
		expect(readSimulateEvidence({ ...result, evaluated: [first, later] })).toBeNull();
		expect(readSimulateEvidence({ ...result, evaluated: [{ ...first, matched: true }, later] })).toBeNull();
		expect(readSimulateEvidence({ ...result, evaluated: [later] })?.reportOnly?.policyId).toBe(3);
	});

	it('rejects conflicting report-only outcomes for the same policy before choosing the first', () => {
		const first = { policy_id: 2, name: 'Policy', priority: 1, outcome: 'would_allow' };
		expect(readSimulateEvidence({
			matched_policy: null, decision: 'applied',
			evaluated: [first, { ...first, outcome: 'would_block' }]
		})).toBeNull();
	});

	it.each([1.5, Number.MAX_SAFE_INTEGER + 1])('rejects a simulation with priority %s', (priority) => {
		expect(readSimulateEvidence({
			matched_policy: null, decision: 'applied',
			evaluated: [{ policy_id: 2, name: 'Policy', priority, outcome: 'would_block' }]
		})).toBeNull();
	});

	it.each([
		{ matched: 'false' }, { matched: 0 }, { first_failed: ['country_in'] },
		{ first_failed_key: true }, { first_failed_detail: { scope: 'group' } },
		{ first_failed_detail: 'RU ∉ {US, CA}' }
	])('rejects simulation hits with malformed or contradictory evidence %j', (fields) => {
		const row = { policy_id: 2, name: 'Policy', priority: 1, ...fields };
		expect(readSimulateEvidence({
			matched_policy: null, decision: 'applied', evaluated: [{ ...row, outcome: 'would_block' }]
		})).toBeNull();
		expect(readSimulateEvidence({
			matched_policy: 2, decision: 'block', evaluated: [{ ...row, outcome: 'applied' }]
		})).toBeNull();
	});

	it('rejects enforced and report-only hits that failed a scope or condition check', () => {
		const row = { policy_id: 2, name: 'Policy', priority: 1 };
		expect(readSimulateEvidence({
			matched_policy: 2, decision: 'block',
			evaluated: [{ ...row, outcome: 'applied', first_failed: 'scope:group' }]
		})).toBeNull();
		expect(readSimulateEvidence({
			matched_policy: null, decision: 'applied',
			evaluated: [
				{ ...row, outcome: 'would_block', first_failed_key: 'country_in' },
				{ policy_id: 3, name: 'Later', priority: 2, outcome: 'would_notify' }
			]
		})).toBeNull();
	});

	it('rejects an enforced match that contradicts the evaluated outcome', () => {
		const row = { policy_id: 2, name: 'Policy', priority: 1, outcome: 'applied' };
		expect(readSimulateEvidence({
			matched_policy: null, decision: 'applied', evaluated: [row]
		})).toBeNull();
		for (const outcome of ['skipped', 'excluded', 'would_block']) {
			expect(readSimulateEvidence({
				matched_policy: 2, decision: 'block', evaluated: [{ ...row, outcome }]
			})).toBeNull();
			expect(readSimulateEvidence({
				matched_policy: 2, decision: 'block', evaluated: [row, { ...row, outcome }]
			})).toBeNull();
		}
	});

	it.each(['allow', 'block', 'step_up', 'notify', 'allowed', 'blocked'])('rejects decision verb %s as a trace outcome', (outcome) => {
		const evaluated = [{ policy_id: 1, name: 'Policy', priority: 1, outcome }];
		expect(readSimulateEvidence({ matched_policy: null, decision: 'applied', evaluated })).toBeNull();
		expect(readSimulateEvidence({ matched_policy: 1, decision: 'allow', evaluated })).toBeNull();
	});

	it.each(['would_block', 'would_allow', 'skipped', 'excluded'])('rejects trace outcome %s as an enforced decision', (decision) => {
		expect(readSimulateEvidence({
			matched_policy: 1, decision,
			evaluated: [{ policy_id: 1, name: 'Enforced', priority: 1, outcome: 'applied' }]
		})).toBeNull();
	});

	it('treats contradictory matched_policy/decision evidence as incomplete', () => {
		// A null matched_policy must carry "applied"; a matched policy never does.
		expect(readSimulateEvidence({
			matched_policy: null, decision: 'block', evaluated: []
		})).toBeNull();
		expect(readSimulateEvidence({
			matched_policy: 1, decision: 'applied', evaluated: []
		})).toBeNull();
		// Unknown decisions on a real matched policy stay raw for the caller.
		expect(readSimulateEvidence({
			matched_policy: 1, decision: 'throttle', evaluated: []
		})).toMatchObject({ matchedPolicyId: 1, decision: 'throttle' });
	});
});
