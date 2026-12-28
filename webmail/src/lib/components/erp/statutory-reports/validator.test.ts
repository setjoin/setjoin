import { describe, expect, it } from 'vitest';
import { previewReports } from './preview';
import { validateBalanceSheet } from './validator';

describe('validateBalanceSheet', () => {
	it.each([
		{ assets: 0, liabilities: 0, equity: 0 },
		{ assets: -0, liabilities: 0, equity: 0 },
		{ assets: 30, liabilities: 10, equity: 20 },
		{ assets: 100, liabilities: 180, equity: -80 },
		{ assets: Number.MAX_SAFE_INTEGER, liabilities: Number.MAX_SAFE_INTEGER - 1, equity: 1 }
	])('accepts exact equality for %o', (totals) => {
		expect(validateBalanceSheet(Object.freeze(totals))).toEqual({ balanced: true, difference: 0 });
	});

	it.each([-1, 1])('reports a signed discrepancy of %i minor unit', (difference) => {
		expect(validateBalanceSheet({ assets: 30 + difference, liabilities: 10, equity: 20 }))
			.toEqual({ balanced: false, difference });
	});

	it.each([
		{ assets: NaN, liabilities: 0, equity: 0 },
		{ assets: 1, liabilities: 0.5, equity: 0.5 },
		{ assets: 1, liabilities: 0, equity: Infinity },
		{ assets: Number.MAX_SAFE_INTEGER + 1, liabilities: 0, equity: 0 },
		{ assets: 0, liabilities: Number.MAX_SAFE_INTEGER, equity: 1 },
		{ assets: Number.MAX_SAFE_INTEGER, liabilities: 0, equity: -1 }
	])('rejects inexact inputs or arithmetic for %o', (totals) => {
		expect(() => validateBalanceSheet(totals)).toThrow(RangeError);
	});
});

describe('single-company preview', () => {
	it('ties closing cash, earnings and both aging totals to the balance sheet', () => {
		const { reports, balance, check } = previewReports(false);
		expect(check).toEqual({ balanced: true, difference: 0 });
		expect(balance).toEqual({ assets: 7_000_000, liabilities: 1_700_000, equity: 5_300_000 });
		const sheet = Object.fromEntries(reports.balanceSheet);
		expect(reports.cashFlow).toContainEqual(['closingCash', sheet.cash]);
		expect(reports.profitLoss).toContainEqual(['profit', sheet.profit]);
		expect(reports.aging).toContainEqual(['total', sheet.receivables, sheet.payables]);
	});

	it.each([false, true])('reconciles the trial balance with omitCredit=%s', (omitCredit) => {
		const { reports, check } = previewReports(omitCredit);
		const accounts = reports.trialBalance.slice(0, -1);
		const debit = accounts.reduce((sum, row) => sum + row[1], 0);
		const credit = accounts.reduce((sum, row) => sum + row[2], 0);

		expect(reports.trialBalance).toContainEqual(['total', debit, credit]);
		expect(debit - credit).toBe(omitCredit ? 1 : 0);
		expect(check).toEqual({ balanced: !omitCredit, difference: debit - credit });
	});
});
