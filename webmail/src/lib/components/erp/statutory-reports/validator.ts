/** Signed minor units from a single company, reporting date and currency. */
export interface BalanceSheetTotals {
	readonly assets: number;
	readonly liabilities: number;
	readonly equity: number;
}

/** A positive difference means assets exceed liabilities plus equity. */
export function validateBalanceSheet({ assets, liabilities, equity }: BalanceSheetTotals) {
	if (![assets, liabilities, equity].every(Number.isSafeInteger)) {
		throw new RangeError('Balance sheet totals must be safe integers in minor units.');
	}

	const liabilitiesAndEquity = liabilities + equity;
	const balanced = assets === liabilitiesAndEquity;
	const difference = balanced ? 0 : assets - liabilitiesAndEquity;
	if (!Number.isSafeInteger(liabilitiesAndEquity) || !Number.isSafeInteger(difference)) {
		throw new RangeError('Balance sheet calculation exceeds the safe integer range.');
	}
	return { balanced, difference };
}
