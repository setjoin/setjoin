import { validateBalanceSheet } from './validator';

export const reportIds = ['balanceSheet', 'profitLoss', 'cashFlow', 'trialBalance', 'aging'] as const;
export type ReportId = (typeof reportIds)[number];

// ARCH-049: synthetic figures for one company, in CNY fen. No client-selected
// identity or consolidation. Live reports would require a server-side CompanyTx.
export function previewReports(omitCredit: boolean) {
	const aging = [
		['current', 600_000n, 400_000n],
		['days1to30', 300_000n, 150_000n],
		['days31to60', 150_000n, 100_000n],
		['days61to90', 100_000n, 30_000n],
		['over90', 50_000n, 20_000n]
	] as const;
	const receivables = aging.reduce((total, row) => total + row[1], 0n);
	const payables = aging.reduce((total, row) => total + row[2], 0n);
	const revenue = 8_000_000n;
	const expenses = 5_200_000n;
	const profit = revenue - expenses;
	const equipment = 1_500_000n;
	const loan = 1_000_000n;
	const openingCash = 2_500_000n;
	const operating = profit - receivables + payables;
	const cash = openingCash + operating - equipment + loan;

	// Removing only the credit leaves the cash debit intact.
	const capital = openingCash - (omitCredit ? 1n : 0n);
	const assets = cash + receivables + equipment;
	const liabilities = payables + loan;
	const equity = capital + profit;
	const balance = { assets, liabilities, equity };

	const reports = {
		balanceSheet: [
			['cash', cash],
			['receivables', receivables],
			['equipment', equipment],
			['assets', assets],
			['payables', payables],
			['loan', loan],
			['liabilities', liabilities],
			['capital', capital],
			['profit', profit],
			['equity', equity],
			['claims', liabilities + equity]
		],
		profitLoss: [
			['revenue', revenue],
			['expenses', -expenses],
			['profit', profit]
		],
		cashFlow: [
			['openingCash', openingCash],
			['operating', operating],
			['investing', -equipment],
			['financing', loan],
			['closingCash', cash]
		],
		trialBalance: [
			['cash', cash, 0n],
			['receivables', receivables, 0n],
			['equipment', equipment, 0n],
			['expenses', expenses, 0n],
			['payables', 0n, payables],
			['loan', 0n, loan],
			['capital', 0n, capital],
			['revenue', 0n, revenue],
			['total', assets + expenses, liabilities + capital + revenue]
		],
		aging: [...aging, ['total', receivables, payables]]
	} as const;

	return { reports, balance, check: validateBalanceSheet(balance) };
}
