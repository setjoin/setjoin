/** Signed minor units from a single company, reporting date and currency. */
export interface BalanceSheetTotals {
	readonly assets: bigint;
	readonly liabilities: bigint;
	readonly equity: bigint;
}

/** A positive difference means assets exceed liabilities plus equity. */
export function validateBalanceSheet({ assets, liabilities, equity }: BalanceSheetTotals) {
	if (typeof assets !== 'bigint' || typeof liabilities !== 'bigint' || typeof equity !== 'bigint') {
		throw new TypeError('Balance sheet totals must be bigint values in minor units.');
	}

	const difference = assets - (liabilities + equity);
	return { balanced: difference === 0n, difference };
}
