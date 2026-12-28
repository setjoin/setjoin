import { validateBalanceSheet } from './validator';

export const reportIds = ['balanceSheet', 'profitLoss', 'cashFlow', 'trialBalance', 'aging'] as const;
export type ReportId = (typeof reportIds)[number];

// ARCH-049: synthetic figures for one company, in CNY fen. No client-selected
// identity or consolidation. Live reports would require a server-side CompanyTx.
export function previewReports(omitCredit: boolean) {
	const aging = [
		['current', 600_000, 400_000],
		['days1to30', 300_000, 150_000],
		['days31to60', 150_000, 100_000],
		['days61to90', 100_000, 30_000],
		['over90', 50_000, 20_000]
	] as const;
	const receivables = aging.reduce((total, row) => total + row[1], 0);
	const payables = aging.reduce((total, row) => total + row[2], 0);
	const revenue = 8_000_000;
	const expenses = 5_200_000;
	const profit = revenue - expenses;
	const equipment = 1_500_000;
	const loan = 1_000_000;
	const openingCash = 2_500_000;
	const operating = profit - receivables + payables;
	const cash = openingCash + operating - equipment + loan;

	// Removing only the credit leaves the cash debit intact.
	const capital = openingCash - (omitCredit ? 1 : 0);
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
			['cash', cash, 0],
			['receivables', receivables, 0],
			['equipment', equipment, 0],
			['expenses', expenses, 0],
			['payables', 0, payables],
			['loan', 0, loan],
			['capital', 0, capital],
			['revenue', 0, revenue],
			['total', assets + expenses, liabilities + capital + revenue]
		],
		aging: [...aging, ['total', receivables, payables]]
	} as const;

	return { reports, balance, check: validateBalanceSheet(balance) };
}
