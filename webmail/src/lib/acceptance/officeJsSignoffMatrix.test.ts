import { describe, expect, it } from 'vitest';
import {
	buildOfficeJsSignoffMatrix,
	type OfficeJsEvidence, type OfficeJsObservation, type OfficeJsSignoffTarget
} from './officeJsSignoffMatrix';

// Synthetic records exercise the review rules. No host or original package runs here.
const context = {
	host: 'Excel', scope: 'local', addInId: 'fixture.totals', packageVersion: '1.2.0',
	packageSha256: 'a'.repeat(64), hostRequirements: 'ExcelApi 1.3',
	sampleId: 'fixture-01', sampleSha256: 'b'.repeat(64), operationsId: 'sum-selection-v1',
	environmentId: 'isolated-lab', role: 'editor', language: 'en', region: 'GB', configuration: 'profile-1'
} as const;
const target = { ...context, referenceBuild: '16.0.1', candidateBuild: 'candidate-42' };
const reference = { ...context, build: target.referenceBuild, copyId: 'copy-A' };
const candidate = { ...context, build: target.candidateBuild, copyId: 'copy-B' };

function match(steps: string, value: string): OfficeJsObservation {
	return { steps, reference: value, actual: value, conclusion: 'match' };
}

const observations = {
	load: match('Open the workbook', 'Pane ready'),
	commands: match('Inspect the ribbon', 'Sum enabled'),
	events: match('Select two cells', 'SelectionChanged once'),
	data: match('Reopen the saved workbook', 'C1 = 5'),
	taskResult: match('Run Sum', 'Total 5'),
	rollback: match('Undo Sum', 'C1 empty'),
	offline: match('Disconnect and retry', 'Offline warning'),
	revocation: match('Revoke and retry', 'Access denied'),
	uninstallRollback: match('Uninstall and reopen', 'Ribbon restored')
};
const evidence: OfficeJsEvidence = {
	basis: 'isolated-original', approvalRef: 'fixture-approval', reviewer: 'reviewer-1',
	reference, candidate, missingCalls: [], observations
};

function review(overrides: Partial<OfficeJsEvidence>, plan: OfficeJsSignoffTarget = target) {
	return buildOfficeJsSignoffMatrix([{ target: plan, evidence: { ...evidence, ...overrides } }]).rows[0];
}

describe('Office.js original add-in sign-off', () => {
	it('keeps empty plans, absent samples and incomplete approvals pending', () => {
		expect(buildOfficeJsSignoffMatrix([])).toEqual({ status: 'pending', rows: [] });
		const [empty] = buildOfficeJsSignoffMatrix([{ target: { host: 'Word', scope: 'local' } }]).rows;
		expect(empty.gaps).toEqual(['incomplete-target', 'no-evidence']);
		expect(empty.evidence).toBeNull();
		for (const plan of [
			{ ...target, sampleId: '' }, { ...target, sampleSha256: 'short' },
			{ ...target, packageSha256: 'z'.repeat(64) }, { ...target, environmentId: ' ' },
			{ ...target, packageVersion: '' }, { ...target, referenceBuild: '' }
		]) {
			const row = review({}, plan);
			expect(row.gaps).toContain('incomplete-target');
			expect(row.checks.every(check => check.finding === 'pending')).toBe(true);
		}
		expect(review({ approvalRef: ' ', reviewer: '' }).gaps).toEqual(['approval', 'reviewer']);
		expect(review({ candidate: undefined }).gaps).toContain('candidate-mismatch');
		expect(review({ reference: undefined }).gaps).toContain('reference-mismatch');
	});

	it('treats matching all-zero package or sample digests as missing evidence', () => {
		// office_js_sample::Run rejects the empty digest even when both copies agree.
		for (const key of ['packageSha256', 'sampleSha256'] as const) {
			const compare = (hash: string) => review({
				reference: { ...reference, [key]: hash },
				candidate: { ...candidate, [key]: hash }
			}, { ...target, [key]: hash });
			const missing = compare('0'.repeat(64));
			expect(missing.gaps).toEqual(['incomplete-target']);
			expect(missing.checks).toHaveLength(9);
			expect(missing.checks.every(check => check.finding === 'pending')).toBe(true);

			const valid = compare('0'.repeat(63) + 'A');
			expect(valid.gaps).toEqual([]);
			expect(valid.checks).toHaveLength(9);
			expect(valid.checks.every(check => check.finding === 'matched')).toBe(true);
			expect(valid.status).toBe('pending');
		}
	});

	it('keeps synthetic checks, rewrites and retained environments distinct from original runs', () => {
		for (const basis of ['synthetic', 'rewritten-equivalent', 'retain-original-environment'] as const) {
			const row = review({ basis });
			expect(row.evidence?.basis).toBe(basis);
			expect(row.gaps).toEqual(['not-original']);
			expect(row.checks.every(check => check.finding === 'pending')).toBe(true);
			expect(row.status).toBe('pending');
		}
	});

	it('never extends an Excel comparison to other hosts, scopes or unmeasured versions', () => {
		const hosts = ['Word', 'PowerPoint', 'Outlook'] as const;
		const scopes = ['server', 'second-device', 'peripheral', 'license'] as const;
		const matrix = buildOfficeJsSignoffMatrix([
			{ target, evidence },
			...hosts.map(host => ({ target: { ...target, host }, evidence })),
			...scopes.map(scope => ({ target: { ...target, scope }, evidence })),
			{ target: { ...target, packageVersion: '1.2.1' } }
		]);
		const [local, ...others] = matrix.rows;
		expect(local.gaps).toEqual([]);
		expect(local.checks.map(check => check.criterion)).toEqual([
			'load', 'commands', 'events', 'data', 'taskResult', 'rollback', 'offline', 'revocation', 'uninstallRollback'
		]);
		expect(local.checks.every(check => check.finding === 'matched')).toBe(true);
		for (const row of others) {
			expect(row.gaps).toEqual(row.evidence ? ['reference-mismatch', 'candidate-mismatch'] : ['no-evidence']);
			expect(row.checks.every(check => check.finding === 'pending')).toBe(true);
		}
		expect(matrix.rows.every(row => row.status === 'pending')).toBe(true);
		expect(matrix.status).toBe('pending');
	});

	it('withholds credit when both copies repeat an unknown host or scope', () => {
		for (const change of [{ host: 'Unknown' }, { scope: 'other' }]) {
			const invalid = change as unknown as Partial<typeof context>;
			const row = review({
				reference: { ...reference, ...invalid }, candidate: { ...candidate, ...invalid }
			}, { ...target, ...invalid });
			expect(row.gaps).toEqual(['incomplete-target']);
			expect(row.checks.every(check => check.finding === 'pending')).toBe(true);
		}
	});

	it('pins both runs to the exact package, context, builds, operations and independent input copies', () => {
		for (const change of [
			{ host: 'Word' }, { addInId: 'another' }, { packageVersion: '1.2.1' }, { packageSha256: 'c'.repeat(64) },
			{ hostRequirements: 'ExcelApi 1.4' }, { sampleId: 'another' }, { sampleSha256: 'd'.repeat(64) },
			{ operationsId: 'other' }, { build: '16.0.2' }, { environmentId: 'other-lab' }, { role: 'viewer' },
			{ language: 'de' }, { region: 'US' }, { configuration: 'profile-2' }
		] as const) {
			expect(review({ reference: { ...reference, ...change } }).gaps).toEqual(['reference-mismatch']);
			expect(review({ candidate: { ...candidate, ...change } }).gaps).toEqual(['candidate-mismatch']);
		}
		for (const copyId of ['', ' copy-A ']) {
			expect(review({ candidate: { ...candidate, copyId } }).gaps).toEqual(['independent-copies']);
		}
	});

	it('preserves missing calls and failures without filling omitted checks from a second row', () => {
		const failure = { ...observations.taskResult, actual: 'No total', conclusion: 'failed' } as const;
		const [partial, complete] = buildOfficeJsSignoffMatrix([
			{ target, evidence: { ...evidence, missingCalls: ['Range.load'], observations: { taskResult: failure } } },
			{ target, evidence }
		]).rows;
		expect(partial.gaps).toEqual(['missing-calls']);
		expect(partial.evidence?.missingCalls).toEqual(['Range.load']);
		expect(partial.checks.filter(check => check.finding !== 'pending')).toEqual([
			{ criterion: 'taskResult', finding: 'failed' }
		]);
		expect(complete.gaps).toEqual([]);
		expect(review({ missingCalls: undefined }).gaps).toEqual(['unknown-calls']);
		expect(review({ missingCalls: [' '] }).gaps).toEqual(['unknown-calls']);
		for (const value of ['Range.load', {}]) {
			const row = review({ missingCalls: value as unknown as readonly string[] });
			expect(row.gaps).toEqual(['unknown-calls']);
			expect(row.checks.every(check => check.finding === 'pending')).toBe(true);
		}
	});

	it('does not erase a reported difference containing a control character', () => {
		const rollback = { ...observations.rollback, difference: 'Stale\nvalue' };
		const row = review({ observations: { rollback } });
		expect(row.checks.find(check => check.criterion === 'rollback')?.finding).toBe('unexplained-difference');
	});

	it('requires a described intentional difference and its own approved decision', () => {
		const drift = { ...observations.data, actual: 'C1 = 6' };
		const intentional = { ...drift, conclusion: 'intentional', difference: 'Rounded up' } as const;
		const row = review({ observations: {
			commands: { ...drift, approvedDecisionRef: 'decision-1' },
			events: { ...intentional, approvedDecisionRef: ' ' },
			data: { ...intentional, approvedDecisionRef: 'decision-2' },
			offline: { ...observations.offline, steps: ' ' },
			revocation: { ...intentional, difference: '', approvedDecisionRef: 'decision-3' },
			uninstallRollback: { ...observations.uninstallRollback, difference: 'Stale button' }
		} });
		expect(row.checks.filter(check => check.finding !== 'pending')).toEqual([
			{ criterion: 'commands', finding: 'unexplained-difference' },
			{ criterion: 'events', finding: 'unexplained-difference' },
			{ criterion: 'data', finding: 'approved-difference' },
			{ criterion: 'revocation', finding: 'unexplained-difference' },
			{ criterion: 'uninstallRollback', finding: 'unexplained-difference' }
		]);
		expect(row.evidence?.observations?.data?.approvedDecisionRef).toBe('decision-2');
		expect(row.status).toBe('pending');
	});

	it.each(['decision-1', ' decision-1 '])('keeps conflicting offline and rollback decisions unresolved (%s)', ref => {
		const rollback: OfficeJsObservation = {
			...observations.rollback, actual: 'C1 = 0', conclusion: 'intentional',
			difference: 'Undo writes zero', approvedDecisionRef: 'decision-1'
		};
		const offline: OfficeJsObservation = {
			...observations.offline, actual: 'Retry queued', conclusion: 'intentional',
			difference: 'Retry waits for reconnect', approvedDecisionRef: ref
		};
		const data: OfficeJsObservation = {
			...observations.data, actual: 'C1 = 6', conclusion: 'failed', approvedDecisionRef: 'decision-1'
		};
		const [conflict, corrected] = buildOfficeJsSignoffMatrix([
			{ target, evidence: { ...evidence, observations: { data, rollback, offline } } },
			{ target, evidence: { ...evidence, observations: {
				data, rollback, offline: { ...offline, approvedDecisionRef: 'decision-2' }
			} } }
		]).rows;
		expect(conflict.checks.filter(check => check.finding !== 'pending')).toEqual([
			{ criterion: 'data', finding: 'failed' },
			{ criterion: 'rollback', finding: 'unexplained-difference' },
			{ criterion: 'offline', finding: 'unexplained-difference' }
		]);
		expect(conflict.evidence?.observations?.offline?.approvedDecisionRef).toBe(ref);
		expect(corrected.checks.filter(check => check.finding !== 'pending')).toEqual([
			{ criterion: 'data', finding: 'failed' },
			{ criterion: 'rollback', finding: 'approved-difference' },
			{ criterion: 'offline', finding: 'approved-difference' }
		]);
		expect(corrected.status).toBe('pending');
	});

	it('freezes detached snapshots and excludes unrelated input fields', () => {
		const missingCalls: string[] = [];
		const data = { ...observations.data, extra: { debug: true } };
		const run = { ...candidate };
		const matrix = buildOfficeJsSignoffMatrix([
			{ target, evidence: { ...evidence, candidate: run, missingCalls, observations: { data } } }
		]);
		const [row] = matrix.rows;
		const saved = row.evidence;
		for (const value of [
			matrix, matrix.rows, row, row.target, row.gaps, row.checks, ...row.checks, saved,
			saved?.reference, saved?.candidate, saved?.missingCalls, saved?.observations, saved?.observations?.data
		]) expect(Object.isFrozen(value)).toBe(true);
		missingCalls.push('Range.load');
		run.copyId = 'other';
		data.actual = 'changed';
		expect(saved?.missingCalls).toEqual([]);
		expect(saved?.candidate?.copyId).toBe('copy-B');
		expect(saved?.observations?.data).toEqual(observations.data);
	});
});
