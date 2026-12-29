import { describe, expect, it } from 'vitest';
import {
	reconcileLtsc2024FunctionCatalog as reconcile,
	type ApprovedFunction, type FunctionCatalogBinding, type FunctionCatalogInput,
	type FunctionObservation, type FunctionReview
} from './ltsc2024FunctionCatalog';

// All classifications, IDs, digests and observations below are synthetic fixtures.
const binding: FunctionCatalogBinding = {
	edition: 'LTSC 2024', platform: 'Windows', referenceBuild: '16.0.12345.1000',
	candidateBuild: 'candidate-42', language: 'ja-JP', region: 'JP', role: 'editor',
	configurationId: 'profile-1', environmentId: 'isolated-lab', authorizationId: 'approval-1',
	reviewerId: 'reviewer-1', alphabeticalSha256: 'a'.repeat(64), byCategorySha256: 'b'.repeat(64),
	baselineSha256: 'c'.repeat(64)
};
const sample = { sampleId: 'book-1', sampleSha256: 'd'.repeat(64), stepsSha256: 'e'.repeat(64) };
const sum: ApprovedFunction = {
	name: 'SUM', category: 'Math', kind: 'built-in', versionSource: 'fixture-inventory', sample
};
const observed = { available: true, value: '3' };
function match(steps: string): FunctionObservation {
	return { steps, reference: observed, actual: observed, conclusion: 'match' };
}
const observations = {
	input: match('Enter the formula'), wizard: match('Insert from wizard'), reopen: match('Reopen original')
};
const review: FunctionReview = {
	name: 'SUM', binding, evidenceId: 'review-1', basis: 'isolated-original', syntheticInput: true,
	redacted: true, reference: { ...sample, copyId: 'original-copy', build: binding.referenceBuild },
	candidate: { ...sample, copyId: 'candidate-copy', build: binding.candidateBuild }, observations
};
const plan = {
	alphabetical: { sha256: binding.alphabeticalSha256, entries: [{ name: 'sum' }] },
	byCategory: { sha256: binding.byCategorySha256, entries: [{ name: 'SUM', category: 'Math' }] },
	approval: { binding, entries: [sum] }, workPackages: { SUM: 'math' }, reviews: [review]
} satisfies FunctionCatalogInput;

function row(overrides: Partial<FunctionCatalogInput>, name = 'SUM') {
	const found = reconcile({ ...plan, ...overrides }).rows.find(item => item.name === name);
	if (!found) throw new Error(`Missing fixture row ${name}`);
	return found;
}

function reviewed(changes: Partial<FunctionReview>) {
	return row({ reviews: [{ ...review, ...changes }] });
}

describe('C10 LTSC 2024 function catalog', () => {
	it('locks only the named build and never grants sign-off or rollout', () => {
		const report = reconcile(plan);
		expect(report).toMatchObject({ enabled: false, signOff: 'pending', binding, gaps: [] });
		expect(report.rows).toHaveLength(1);
		expect(report.rows[0]).toMatchObject({
			name: 'SUM', alphabetical: true, byCategory: true, indexDifference: false,
			category: 'Math', kind: 'built-in', workPackage: 'math', versionSource: 'fixture-inventory',
			status: 'version-locked', sample, evidenceId: 'review-1', gaps: []
		});
		expect(report.rows[0].checks.map(check => [check.operation, check.finding])).toEqual([
			['input', 'matched'], ['wizard', 'matched'], ['reopen', 'matched']
		]);
		expect(reconcile({})).toMatchObject({ signOff: 'pending', binding: null, rows: [] });
	});

	it('preserves the union, routes new spellings and requires an explicit JIS resolution', () => {
		const jis = { ...sum, name: 'JIS', category: 'Text' };
		const jisReview = { ...review, name: 'jis' };
		const input = {
			...plan, alphabetical: { ...plan.alphabetical, entries: [{ name: 'JIS' }, { name: 'NEW' }] },
			byCategory: { ...plan.byCategory, entries: [{ name: 'OTHER', category: 'Text' }] },
			approval: { binding, entries: [jis, sum] }, reviews: [jisReview, { ...review, name: 'SIGHTING' }],
			workPackages: { JIS: 'text', NEW: 'discovery' }
		};
		expect(reconcile(input).rows.map(item => item.name)).toEqual(['JIS', 'NEW', 'OTHER', 'SIGHTING', 'SUM']);
		expect(row(input, 'NEW')).toMatchObject({ kind: 'unknown', workPackage: 'discovery', status: 'pending' });
		expect(row(input, 'OTHER').gaps).toContain('missing-work-package');
		expect(row(input, 'SIGHTING').gaps).toContain('unclassified');
		expect(row(input, 'JIS')).toMatchObject({
			alphabetical: true, byCategory: false, status: 'pending', gaps: ['unresolved-index']
		});
		const resolved = { ...jisReview, indexResolution: 'Reviewed single-index spelling' };
		expect(row({ ...input, reviews: [resolved] }, 'JIS')).toMatchObject({
			status: 'version-locked', indexDifference: true, indexResolution: resolved.indexResolution
		});
		expect(row({ byCategory: { ...plan.byCategory, entries: [{ name: 'SUM', category: 'Text' }] } })
			.gaps).toContain('unresolved-index');
	});

	it('keeps alias input, wizard visibility and reopen behavior independent of the canonical name', () => {
		const alias: ApprovedFunction = { ...sum, name: 'OLD.SUM', kind: 'legacy-alias', aliasOf: 'sum' };
		const input = {
			alphabetical: { ...plan.alphabetical, entries: [alias, sum] },
			byCategory: { ...plan.byCategory, entries: [sum, alias] },
			approval: { binding, entries: [sum, alias] }, workPackages: { SUM: 'math', 'OLD.SUM': 'legacy' }
		};
		expect(row(input, alias.name).gaps).toContain('missing-review');
		const rejected = { available: false, value: 'unrecognized' };
		const aliasReview = {
			...review, name: alias.name, observations: {
				...observations, input: { ...observations.input, reference: rejected, actual: rejected }
			}
		};
		const result = row({ ...input, reviews: [aliasReview] }, alias.name);
		expect(result).toMatchObject({ aliasOf: 'SUM', kind: 'legacy-alias', status: 'version-locked' });
		expect(result.checks.map(check => check.reference?.available)).toEqual([false, true, true]);
		const malformedTarget = { binding, entries: [{ ...sum, name: ' SUM ' }, alias] };
		const invalid = { ...input, approval: malformedTarget, reviews: [aliasReview] };
		expect(row(invalid).gaps).toContain('invalid-name');
		expect(row(invalid, alias.name)).toMatchObject({ status: 'pending', gaps: ['invalid-alias'] });
		for (const aliasOf of ['OLD.SUM', 'NOT.FOUND', '']) {
			const approval = { binding, entries: [sum, { ...alias, aliasOf }] };
			expect(row({ ...input, approval }, alias.name).gaps).toContain('invalid-alias');
		}
	});

	it('separates dotted built-ins, dot methods and services without inferring kind from punctuation', () => {
		const entries: readonly ApprovedFunction[] = [
			{ ...sum, name: 'NORM.DIST' }, { ...sum, name: 'ITEM.GET', kind: 'dot-method' },
			{ ...sum, name: 'ONLINE', kind: 'proprietary-service' }
		];
		const report = reconcile({ approval: { binding, entries } });
		expect(report.rows.map(item => [item.name, item.kind])).toEqual([
			['ITEM.GET', 'dot-method'], ['NORM.DIST', 'built-in'], ['ONLINE', 'proprietary-service']
		]);
		expect(report.rows.every(item => item.status === 'pending')).toBe(true);
	});

	it('excludes M365 and previews even when both indexes list them or a review claims a match', () => {
		for (const kind of ['m365-only', 'preview'] as const) {
			const excluded = row({ approval: { binding, entries: [{ ...sum, kind }] } });
			expect(excluded).toMatchObject({ status: 'excluded', excludedBy: kind, evidenceId: null });
			const conflict = row({
				alphabetical: { ...plan.alphabetical, entries: [{ name: 'SUM', restriction: kind }] }
			});
			expect(conflict.gaps).toContain('conflicting-restriction');
			expect(conflict.status).toBe('excluded');
		}
	});

	it('rejects incomplete approvals, stale indexes and duplicate records after case folding', () => {
		const invalid: readonly Partial<FunctionCatalogBinding>[] = [
			{ edition: 'Microsoft 365' }, { platform: 'Mac' }, { referenceBuild: 'latest' },
			{ language: '' }, { region: ' ' }, { environmentId: '' }, { authorizationId: '' },
			{ reviewerId: '' }, { configurationId: '' }, { baselineSha256: 'z'.repeat(64) }
		];
		for (const change of invalid) {
			const approval = { binding: { ...binding, ...change }, entries: [sum] };
			expect(row({ approval }).gaps).toContain('unapproved-baseline');
		}
		const sha256 = 'f'.repeat(64);
		expect(row({ alphabetical: { ...plan.alphabetical, sha256 } }).gaps).toContain('unbound-indexes');
		expect(row({ byCategory: { ...plan.byCategory, sha256 } }).gaps).toContain('unbound-indexes');
		expect(row({ reviews: [review, review] }).gaps).toContain('duplicate-name');
		expect(row({ approval: { binding, entries: [sum, sum] } }).gaps).toContain('duplicate-name');
		expect(row({ alphabetical: { ...plan.alphabetical, entries: [sum, { name: 'sum' }] } })
			.gaps).toContain('duplicate-name');
	});

	it('binds evidence to approval, both catalogs, version and locale', () => {
		const changes: readonly Partial<FunctionCatalogBinding>[] = [
			{ referenceBuild: '16.0.12345.1001' }, { candidateBuild: 'later' }, { language: 'en' },
			{ region: 'GB' }, { role: 'viewer' }, { configurationId: 'other' }, { reviewerId: 'other' },
			{ authorizationId: 'other' }, { baselineSha256: sample.sampleSha256 },
			{ alphabeticalSha256: binding.byCategorySha256 }, { byCategorySha256: binding.alphabeticalSha256 }
		];
		for (const change of changes) {
			expect(reviewed({ binding: { ...binding, ...change } }).gaps).toContain('unbound-review');
		}
		expect(reviewed({ basis: 'simulation' }).gaps).toContain('unbound-review');
		expect(reviewed({ syntheticInput: false }).gaps).toContain('unbound-review');
		expect(reviewed({ redacted: false }).evidenceId).toBeNull();
	});

	it('requires an approved sample and independent copies of the same input and steps', () => {
		const { name, category, kind, versionSource } = sum;
		const approval = { binding, entries: [{ name, category, kind, versionSource }] };
		expect(row({ approval }).gaps).toContain('missing-sample');
		const changes: readonly Partial<FunctionReview['candidate']>[] = [
			{ copyId: review.reference.copyId }, { sampleId: 'another-book' }, { sampleSha256: 'f'.repeat(64) },
			{ stepsSha256: 'short' }, { build: binding.referenceBuild }
		];
		for (const change of changes) {
			const result = reviewed({ candidate: { ...review.candidate, ...change } });
			expect(result).toMatchObject({ status: 'pending', gaps: ['invalid-copies'], evidenceId: null });
		}
		expect(reviewed({ reference: { ...review.reference, sampleSha256: '' } }).gaps).toContain('invalid-copies');
	});

	it('keeps missing, failed and unexplained results open and preserves approved differences', () => {
		expect(reviewed({ observations: { input: observations.input } }).gaps).toContain('incomplete-check');
		const actual = { available: false, value: 'hidden' };
		const wizard = { ...observations.wizard, actual, difference: 'No wizard entry' };
		function assess(change: Partial<FunctionObservation>) {
			return reviewed({ observations: { ...observations, wizard: { ...wizard, ...change } } });
		}
		expect(assess({}).gaps).toContain('unexplained-difference');
		expect(assess({ conclusion: 'failed' }).gaps).toContain('failed-check');
		expect(assess({ conclusion: 'intentional' }).gaps).toContain('unexplained-difference');
		const result = assess({ conclusion: 'intentional', approvedDecisionId: 'decision-1' });
		expect(result.checks[1]).toMatchObject({
			operation: 'wizard', reference: observed, actual, finding: 'approved-difference',
			difference: wizard.difference, approvedDecisionId: 'decision-1'
		});
		expect(result.gaps).toEqual([]);
	});

	it('keeps an unexplained reopen value change pending when availability matches', () => {
		const saved = structuredClone(plan);
		const initial = reconcile(plan);
		expect(initial).toMatchObject({
			gaps: [],
			rows: [{
				name: 'SUM', status: 'version-locked', gaps: [],
				checks: ['input', 'wizard', 'reopen'].map(operation => ({
					operation, finding: 'matched', reference: observed, actual: observed
				}))
			}]
		});

		function withReopenValue(value: string) {
			const reopen = { ...observations.reopen, actual: { available: true, value } };
			return structuredClone({ ...plan, reviews: [{ ...review, observations: { ...observations, reopen } }] });
		}
		const rejected = reconcile(withReopenValue('4'));
		const [pending] = rejected.rows;
		expect(pending).toMatchObject({ name: 'SUM', status: 'pending', gaps: ['unexplained-difference'] });
		for (const operation of ['input', 'wizard']) {
			expect(pending.checks.find(check => check.operation === operation)?.finding).toBe('matched');
		}
		expect(pending.checks.find(check => check.operation === 'reopen')).toMatchObject({
			steps: observations.reopen.steps, finding: 'unexplained',
			reference: { available: true, value: '3' }, actual: { available: true, value: '4' },
			difference: null, approvedDecisionId: null
		});

		const restored = reconcile(withReopenValue('3'));
		expect(restored).toEqual(initial);
		expect(plan).toEqual(saved);
		expect(initial.rows[0].checks.find(check => check.operation === 'reopen')?.actual?.value).toBe('3');
		expect(pending.checks.find(check => check.operation === 'reopen')?.actual?.value).toBe('4');
		expect(pending.status).toBe('pending');
		for (const report of [initial, rejected, restored]) {
			expect(Object.isFrozen(report)).toBe(true);
			expect(report).toMatchObject({ enabled: false, signOff: 'pending' });
		}
	});

	it('freezes detached snapshots without freezing caller data', () => {
		const original = { ...observed };
		const input = { ...observations.input, reference: original };
		const report = reconcile({ ...plan, reviews: [{ ...review, observations: { ...observations, input } }] });
		original.value = 'changed';
		const first = report.rows[0];
		expect(first.checks[0].reference?.value).toBe('3');
		expect(first.sample).not.toBe(sample);
		expect(report.binding).not.toBe(binding);
		for (const value of [report, report.binding, report.gaps, report.rows, first, first.sample, first.gaps,
			first.checks, first.checks[0], first.checks[0].reference, first.checks[0].actual]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});
