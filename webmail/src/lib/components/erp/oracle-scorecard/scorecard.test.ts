import { describe, expect, it } from 'vitest';
import { validateScorecard, waveOne, type Check, type Evidence } from './scorecard';

const checks = Object.keys(waveOne) as Check[];
const completed = checks.map((check, index) => ({
	check,
	source: waveOne[check],
	status: 'pass',
	runId: index + 1,
	checkedAt: '2026-12-28T00:05:00Z'
} as const satisfies Evidence));
const ledger = completed[0];
const pending = { check: 'ledger', source: 'oracle-20.0-offline', status: 'pending' } as const;

describe('Wave 1 acceptance', () => {
	it('starts with the entire checklist pending, including native checks', () => {
		const score = validateScorecard([]);
		expect(score).toMatchObject({ status: 'pending', counts: { pass: 0, fail: 0, pending: 15 } });
		expect(score.rows.map((row) => row.check)).toEqual(checks);
		expect(score.rows).toContainEqual(pending);
		expect(score.rows).toContainEqual({ check: 'isolation', source: 'setjoin', status: 'pending' });
	});

	it('requires an explicit pass for every check, including the last missing or pending one', () => {
		for (const entry of completed) {
			const others = completed.filter((row) => row.check !== entry.check);
			const open = { check: entry.check, source: entry.source, status: 'pending' };
			const partial = validateScorecard(others);
			expect(partial).toMatchObject({ status: 'pending', counts: { pass: 14, pending: 1 } });
			expect(partial.rows).toContainEqual(open);
			expect(validateScorecard([...others, open])).toEqual(partial);
		}
	});

	it('reports failure without dropping pending checks or mutating the input', () => {
		const failed = Object.freeze({ ...ledger, status: 'fail', checkedAt: '2024-02-29T23:59:59.999Z' });
		const evidence = Object.freeze([failed]);
		const score = validateScorecard(evidence);
		expect(score).toMatchObject({ status: 'fail', counts: { fail: 1, pass: 0, pending: 14 } });
		expect(score.rows[0]).toEqual(failed);
		expect(validateScorecard(evidence)).toEqual(score);
	});

	it('accepts a complete, explicit set of passes in stable checklist order', () => {
		const evidence = Object.freeze([...completed].reverse());
		expect(validateScorecard(evidence)).toEqual({
			status: 'pass', counts: { pass: 15, pending: 0, fail: 0 }, rows: completed
		});
	});

	it('keeps the reviewed rows consistent with the verdict when the caller edits its records', () => {
		const evidence = completed.map((row) => ({ ...row }));
		const score = validateScorecard(evidence);
		Object.assign(evidence[0], { status: 'fail', runId: 99, company_id: 1 });
		expect(score).toStrictEqual({
			status: 'pass', counts: { pass: 15, pending: 0, fail: 0 }, rows: completed
		});
		expect(validateScorecard(evidence)).toStrictEqual({ status: 'invalid', rows: [] });
	});

	it('rejects hidden metadata and computed evidence without invoking accessors', () => {
		const hidden = Object.defineProperty({ ...ledger }, 'tenant_id', { value: 1 });
		const tagged = { ...pending, [Symbol('company_id')]: 1 };
		const computed = {
			...ledger,
			get status() {
				throw new Error('Evidence must be data');
			}
		};
		for (const row of [hidden, tagged, computed]) {
			expect(validateScorecard([row])).toStrictEqual({ status: 'invalid', rows: [] });
		}
	});

	it('rejects array metadata and an iterator that omits a conflicting result', () => {
		const rows = [ledger, { ...ledger, status: 'fail' }];
		Object.defineProperty(rows, Symbol.iterator, { value: () => [ledger].values() });
		expect(validateScorecard(rows)).toStrictEqual({ status: 'invalid', rows: [] });
		expect(validateScorecard(Object.assign([...completed], { company_id: 1 })))
			.toStrictEqual({ status: 'invalid', rows: [] });
	});

	it('rejects conflicting results in either order instead of selecting a winner', () => {
		for (const rows of [[pending, ledger], [ledger, pending], [ledger, ledger]]) {
			expect(validateScorecard(rows)).toEqual({ status: 'invalid', rows: [] });
		}
	});

	it('rejects unsourced, malformed or out-of-scope evidence without echoing it', () => {
		const invalid: unknown[] = [
			null, {}, [null], [false], [ledger, ...completed],
			[{ ...pending, status: 'pass' }],
			[{ ...ledger, check: 'unknown' }],
			[{ ...ledger, source: 'oracle-19.0-offline' }],
			[{ ...ledger, source: 'setjoin' }],
			[{ ...ledger, check: 'isolation' }],
			[{ ...ledger, status: 'skipped' }],
			[{ ...ledger, status: 'pending' }],
			[{ ...ledger, runId: 0 }],
			[{ ...ledger, runId: 1.5 }],
			[{ ...ledger, runId: Number.MAX_SAFE_INTEGER + 1 }],
			[{ ...ledger, checkedAt: '0000-01-01T00:00:00Z' }],
			[{ ...ledger, checkedAt: '2026-02-29T01:00:00Z' }],
			[{ ...ledger, checkedAt: '2026-12-28T00:05:00' }],
			[{ ...ledger, checkedAt: '2026-12-28T00:05:00+08:00' }],
			[{ ...ledger, checkedAt: 'invalid' }],
			[{ ...ledger, company_id: 1 }],
			[{ ...ledger, tenant_id: 1 }],
			[{ ...ledger, payload: {} }]
		];
		for (const input of invalid) {
			expect(validateScorecard(input)).toEqual({ status: 'invalid', rows: [] });
		}
	});
});
