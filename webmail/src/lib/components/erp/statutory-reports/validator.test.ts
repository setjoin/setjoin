import { describe, expect, it } from 'vitest';
import { previewReports } from './preview';
import { validateBalanceSheet } from './validator';

describe('validateBalanceSheet', () => {
	it.each([
		{ assets: 0n, liabilities: 0n, equity: 0n },
		{ assets: 30n, liabilities: 10n, equity: 20n },
		{ assets: 100n, liabilities: 180n, equity: -80n },
		{ assets: 9_007_199_254_740_993n, liabilities: 9_007_199_254_740_992n, equity: 1n }
	])('accepts exact equality for %o', (totals) => {
		expect(validateBalanceSheet(Object.freeze(totals))).toEqual({ balanced: true, difference: 0n });
	});

	it.each([-1n, 1n])('preserves a signed difference of %s fen above the safe integer range', (difference) => {
		const liabilities = 9_007_199_254_740_992n;
		const assets = liabilities + 1n + difference;
		expect(validateBalanceSheet({ assets, liabilities, equity: 1n }))
			.toEqual({ balanced: false, difference });
	});

	it.each([
		{ assets: 1, liabilities: 0, equity: 1 },
		{ assets: NaN, liabilities: 0n, equity: 0n },
		{ assets: 1n, liabilities: 0.5, equity: 0n },
		{ assets: 1n, liabilities: 0n, equity: Infinity }
	])('rejects non-bigint totals for %o', (totals) => {
		// @ts-expect-error Exercise the runtime guard for untyped callers.
		expect(() => validateBalanceSheet(totals)).toThrow(TypeError);
	});
});

describe('single-company preview', () => {
	it('ties closing cash, earnings and both aging totals to the balance sheet', () => {
		const { reports, balance, check } = previewReports(false);
		expect(check).toEqual({ balanced: true, difference: 0n });
		expect(balance).toEqual({ assets: 7_000_000n, liabilities: 1_700_000n, equity: 5_300_000n });
		const sheet = Object.fromEntries(reports.balanceSheet);
		expect(reports.cashFlow).toContainEqual(['closingCash', sheet.cash]);
		expect(reports.profitLoss).toContainEqual(['profit', sheet.profit]);
		expect(reports.aging).toContainEqual(['total', sheet.receivables, sheet.payables]);
	});

	it.each([false, true])('reconciles the trial balance with omitCredit=%s', (omitCredit) => {
		const { reports, check } = previewReports(omitCredit);
		const accounts = reports.trialBalance.slice(0, -1);
		const debit = accounts.reduce((sum, row) => sum + row[1], 0n);
		const credit = accounts.reduce((sum, row) => sum + row[2], 0n);

		expect(reports.trialBalance).toContainEqual(['total', debit, credit]);
		expect(debit - credit).toBe(omitCredit ? 1n : 0n);
		expect(check).toEqual({ balanced: !omitCredit, difference: debit - credit });
	});
});
