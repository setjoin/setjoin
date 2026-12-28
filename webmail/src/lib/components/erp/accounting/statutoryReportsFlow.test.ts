import { describe, expect, it } from 'vitest';
import { previewReports, reportIds } from '../statutory-reports/preview';

describe('statutory reports for one company (#1964)', () => {
	it('exposes all five reports in the selector', () => {
		expect(reportIds).toEqual(['balanceSheet', 'profitLoss', 'cashFlow', 'trialBalance', 'aging']);
	});

	it('carries net income from signed P&L rows into equity', () => {
		const { reports } = previewReports(false);
		const income = Object.fromEntries<bigint>(reports.profitLoss);
		const sheet = Object.fromEntries<bigint>(reports.balanceSheet);

		expect(income.revenue).toBe(8_000_000n);
		expect(income.expenses).toBe(-5_200_000n);
		expect(income.profit).toBe(income.revenue + income.expenses);
		expect(sheet.profit).toBe(income.profit);
		expect(sheet.equity).toBe(sheet.capital + income.profit);
	});

	it('reconciles AR and AP separately across all five aging buckets', () => {
		const { reports } = previewReports(false);
		const buckets = reports.aging.slice(0, -1);
		expect(buckets).toEqual([
			['current', 600_000n, 400_000n],
			['days1to30', 300_000n, 150_000n],
			['days31to60', 150_000n, 100_000n],
			['days61to90', 100_000n, 30_000n],
			['over90', 50_000n, 20_000n]
		]);

		const receivables = buckets.reduce((sum, row) => sum + row[1], 0n);
		const payables = buckets.reduce((sum, row) => sum + row[2], 0n);
		expect(reports.aging.at(-1)).toEqual(['total', receivables, payables]);
		const sheet = Object.fromEntries<bigint>(reports.balanceSheet);
		expect(sheet.receivables).toBe(receivables);
		expect(sheet.payables).toBe(payables);
	});

	it('adjusts profit for working capital and rolls all cash flows into closing cash', () => {
		const { reports } = previewReports(false);
		const sheet = Object.fromEntries<bigint>(reports.balanceSheet);
		const income = Object.fromEntries<bigint>(reports.profitLoss);
		const flow = Object.fromEntries<bigint>(reports.cashFlow);

		expect(flow.openingCash).toBe(2_500_000n);
		expect(flow.openingCash).toBe(sheet.capital);
		expect(flow.operating).toBe(income.profit - sheet.receivables + sheet.payables);
		expect(flow.investing).toBe(-sheet.equipment);
		expect(flow.financing).toBe(sheet.loan);
		expect(flow.closingCash).toBe(flow.openingCash + flow.operating + flow.investing + flow.financing);
		expect(flow.closingCash).toBe(sheet.cash);
		expect(sheet.cash).toBe(4_300_000n);
	});

	it.each([false, true])('reconciles trial balance accounts, omitCredit=%s', (omitCredit) => {
		const { reports, balance, check } = previewReports(omitCredit);
		const sheet = Object.fromEntries<bigint>(reports.balanceSheet);
		const income = Object.fromEntries<bigint>(reports.profitLoss);
		const accounts = reports.trialBalance.slice(0, -1);
		expect(accounts).toEqual([
			['cash', sheet.cash, 0n],
			['receivables', sheet.receivables, 0n],
			['equipment', sheet.equipment, 0n],
			['expenses', -income.expenses, 0n],
			['payables', 0n, sheet.payables],
			['loan', 0n, sheet.loan],
			['capital', 0n, sheet.capital],
			['revenue', 0n, income.revenue]
		]);
		const debit = accounts.reduce((sum, row) => sum + row[1], 0n);
		const credit = accounts.reduce((sum, row) => sum + row[2], 0n);
		expect(debit).toBe(12_200_000n);
		expect(reports.trialBalance.at(-1)).toEqual(['total', debit, credit]);

		expect(sheet.assets).toBe(sheet.cash + sheet.receivables + sheet.equipment);
		expect(sheet.liabilities).toBe(sheet.payables + sheet.loan);
		expect(sheet.claims).toBe(sheet.liabilities + sheet.equity);
		expect(balance).toEqual({
			assets: sheet.assets, liabilities: sheet.liabilities, equity: sheet.equity
		});
		expect(sheet.assets - sheet.claims).toBe(debit - credit);
		expect(debit - credit).toBe(omitCredit ? 1n : 0n);
		expect(check).toEqual({ balanced: !omitCredit, difference: debit - credit });
	});

	it('isolates the missing fen to the capital credit and its dependent totals', () => {
		const complete = previewReports(false).reports;
		const missing = previewReports(true).reports;
		expect(missing.profitLoss).toEqual(complete.profitLoss);
		expect(missing.cashFlow).toEqual(complete.cashFlow);
		expect(missing.aging).toEqual(complete.aging);

		const sheet = Object.fromEntries<bigint>(complete.balanceSheet);
		expect(Object.fromEntries(missing.balanceSheet)).toEqual({
			...sheet,
			capital: sheet.capital - 1n,
			equity: sheet.equity - 1n,
			claims: sheet.claims - 1n
		});
	});
});
