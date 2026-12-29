import { describe, expect, it } from 'vitest';
import { exampleDraft, validateAccounting, type AccountingDraft } from './accounting';

function calculate(overrides: Partial<AccountingDraft>) {
	return validateAccounting(Object.freeze({ ...exampleDraft(), ...overrides }));
}

function schedule(overrides: Partial<AccountingDraft>) {
	const result = calculate(overrides);
	if (result.kind === 'invalid' || result.kind === 'budget') throw new Error('Expected a schedule');
	return result;
}

describe('monthly recognition', () => {
	it.each(['revenue', 'expense'] as const)('allocates %s exactly across year end and leap day', (kind) => {
		expect(calculate({ kind, amount: '10,01', start: '2023-12', months: '3' })).toEqual({
			kind, total: 1001n, rows: [
				{ end: '2023-12-31', charge: 334n, accumulated: 334n, balance: 667n },
				{ end: '2024-01-31', charge: 334n, accumulated: 668n, balance: 333n },
				{ end: '2024-02-29', charge: 333n, accumulated: 1001n, balance: 0n }
			]
		});
	});

	it.each(['revenue', 'expense'] as const)('reconciles every month of the maximum %s schedule', (kind) => {
		const { rows, total } = schedule({ kind, amount: '9999999999.99', start: '2000-01', months: '600' });
		const original = 999_999_999_999n;
		expect(total).toBe(original);
		expect(rows).toHaveLength(600);
		expect(rows.slice(0, 4).map(row => row.end)).toEqual([
			'2000-01-31', '2000-02-29', '2000-03-31', '2000-04-30'
		]);
		expect(rows[13].end).toBe('2001-02-28');
		expect(rows[599].end).toBe('2049-12-31');

		let recognized = 0n;
		for (const [index, row] of rows.entries()) {
			const extra = BigInt(index) < original % 600n ? 1n : 0n;
			expect(row.charge).toBe(original / 600n + extra);
			recognized += row.charge;
			expect(row.accumulated).toBe(recognized);
			expect(row.balance).toBe(original - recognized);
		}
		expect(recognized).toBe(original);
	});

	it('never creates a negative final installment when there are fewer cents than months', () => {
		const { rows } = schedule({ amount: '0.01', months: '3' });
		expect(rows.map((row) => row.charge)).toEqual([1n, 0n, 0n]);
	});

	it.each(['', '0', '-1', '0.001', '1e3', '1,000.00', 'NaN', 'Infinity', '10000000000'])(
		'rejects an invalid amount "%s"', (amount) => {
			expect(calculate({ amount })).toEqual({ kind: 'invalid', field: 'amount' });
		}
	);

	it.each([
		['0001-01', '0001-01-31'],
		['0004-02', '0004-02-29'],
		['0999-12', '0999-12-31'],
		['9999-12', '9999-12-31']
	])('keeps the exact UTC month end for %s', (start, end) => {
		expect(schedule({ start, months: '1' }).rows.map(row => row.end)).toEqual([end]);
	});

	it.each(['0000-01', '2025-00', '2025-13', '2025-02-28', '2025-2', '9999-12', ''])(
		'rejects invalid or overflowing periods starting in "%s"', (start) => {
			expect(calculate({ start })).toEqual({ kind: 'invalid', field: 'start' });
		}
	);

	it.each(['0', '1.5', '601', '1e2', ''])('bounds the schedule length "%s"', (months) => {
		expect(calculate({ months })).toEqual({ kind: 'invalid', field: 'months' });
	});
});

describe('fixed assets', () => {
	it('depreciates cost less residual over full years and ignores the unused rate', () => {
		const result = schedule({
			kind: 'asset', start: '2023-03', years: '2', cost: '50.01', residual: '10', rate: ''
		});
		expect(result.rows).toEqual([
			{ end: '2024-02-29', charge: 2001n, accumulated: 2001n, balance: 3000n },
			{ end: '2025-02-28', charge: 2000n, accumulated: 4001n, balance: 1000n }
		]);
	});

	it('applies the rate to opening book value until straight-line becomes higher', () => {
		const result = schedule({ kind: 'asset', method: 'declining', cost: '10000', residual: '0' });
		expect(result.rows.map((row) => row.charge)).toEqual([400000n, 240000n, 144000n, 108000n, 108000n]);
		expect(result.rows[4].balance).toBe(0n);
	});

	it('rounds half cents up and caps the charge at the residual floor', () => {
		const result = schedule({
			kind: 'asset', method: 'declining', cost: '10.01', residual: '4', rate: '50', years: '3'
		});
		expect(result.rows.map((row) => row.charge)).toEqual([501n, 100n, 0n]);
		expect(result.rows[2].balance).toBe(400n);
	});

	it('preserves cents at the maximum amount and rate', () => {
		const result = schedule({
			kind: 'asset', method: 'declining', cost: '9999999999.99', residual: '0.01', rate: '99,99'
		});
		expect(result.rows[0].charge).toBe(999_899_999_999n);
		expect(result.rows.reduce((sum, row) => sum + row.charge, 0n)).toBe(999_999_999_998n);
	});

	it.each(['0', '100', '1.234', '-2', ''])('rejects invalid declining rate "%s"', (rate) => {
		expect(calculate({ kind: 'asset', method: 'declining', rate }))
			.toEqual({ kind: 'invalid', field: 'rate' });
	});

	it.each([
		['cost', '0'], ['years', '0'], ['years', '101'], ['residual', '-1'],
		['residual', '20000'], ['residual', '21000']
	])('rejects invalid %s of %s', (field, value) => {
		expect(calculate({ kind: 'asset', [field]: value })).toEqual({ kind: 'invalid', field });
	});
});

describe('analytic budget', () => {
	it.each([['0', 1000n], ['10', 0n], ['10.01', -1n]] as const)(
		'includes open commitments of %s and retains signed variance', (committed, remaining) => {
			expect(calculate({
				kind: 'budget', account: '  R-1 ', planned: '30', actual: '20', committed
			})).toEqual({ kind: 'budget', account: 'R-1', end: '2026-06-30', used: 3000n - remaining, remaining });
		}
	);

	it.each([
		['account', '  '], ['account', 'x'.repeat(81)], ['planned', '0'],
		['actual', '-1'], ['committed', '0.001']
	])('rejects invalid %s', (field, value) => {
		expect(calculate({ kind: 'budget', [field]: value })).toEqual({ kind: 'invalid', field });
	});
});
