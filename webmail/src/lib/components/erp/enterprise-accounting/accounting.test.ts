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
			kind, total: 1001, rows: [
				{ end: '2023-12-31', charge: 334, accumulated: 334, balance: 667 },
				{ end: '2024-01-31', charge: 334, accumulated: 668, balance: 333 },
				{ end: '2024-02-29', charge: 333, accumulated: 1001, balance: 0 }
			]
		});
	});

	it('never creates a negative final installment when there are fewer cents than months', () => {
		const { rows } = schedule({ amount: '0.01', months: '3' });
		expect(rows.map((row) => row.charge)).toEqual([1, 0, 0]);
	});

	it.each(['', '0', '-1', '0.001', '1e3', '1,000.00', 'NaN', 'Infinity', '10000000000'])(
		'rejects an invalid amount "%s"', (amount) => {
			expect(calculate({ amount })).toEqual({ kind: 'invalid', field: 'amount' });
		}
	);

	it.each(['2025-00', '2025-13', '2025-02-28', '2025-2', '9999-12', ''])(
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
			{ end: '2024-02-29', charge: 2001, accumulated: 2001, balance: 3000 },
			{ end: '2025-02-28', charge: 2000, accumulated: 4001, balance: 1000 }
		]);
	});

	it('applies the rate to opening book value until straight-line becomes higher', () => {
		const result = schedule({ kind: 'asset', method: 'declining', cost: '10000', residual: '0' });
		expect(result.rows.map((row) => row.charge)).toEqual([400000, 240000, 144000, 108000, 108000]);
		expect(result.rows[4].balance).toBe(0);
	});

	it('rounds half cents up and caps the charge at the residual floor', () => {
		const result = schedule({
			kind: 'asset', method: 'declining', cost: '10.01', residual: '4', rate: '50', years: '3'
		});
		expect(result.rows.map((row) => row.charge)).toEqual([501, 100, 0]);
		expect(result.rows[2].balance).toBe(400);
	});

	it('preserves cents at the maximum amount and rate', () => {
		const result = schedule({
			kind: 'asset', method: 'declining', cost: '9999999999.99', residual: '0.01', rate: '99,99'
		});
		expect(result.rows[0].charge).toBe(999899999999);
		expect(result.rows.reduce((sum, row) => sum + row.charge, 0)).toBe(999999999998);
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
	it.each([['0', 1000], ['10', 0], ['10.01', -1]] as const)(
		'includes open commitments of %s and retains signed variance', (committed, remaining) => {
			expect(calculate({
				kind: 'budget', account: '  R-1 ', planned: '30', actual: '20', committed
			})).toEqual({ kind: 'budget', account: 'R-1', end: '2026-06-30', used: 3000 - remaining, remaining });
		}
	);

	it.each([
		['account', '  '], ['account', 'x'.repeat(81)], ['planned', '0'],
		['actual', '-1'], ['committed', '0.001']
	])('rejects invalid %s', (field, value) => {
		expect(calculate({ kind: 'budget', [field]: value })).toEqual({ kind: 'invalid', field });
	});
});
