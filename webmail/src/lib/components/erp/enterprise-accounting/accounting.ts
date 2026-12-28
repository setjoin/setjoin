// Illustrative amounts only. No ledger records, company identifiers or posting instructions.
export type AccountingDraft = {
	kind: 'revenue' | 'expense' | 'asset' | 'budget';
	start: string;
	months: string;
	amount: string;
	cost: string;
	residual: string;
	years: string;
	method: 'straight' | 'declining';
	rate: string;
	account: string;
	planned: string;
	actual: string;
	committed: string;
};

export function exampleDraft(): AccountingDraft {
	return {
		kind: 'revenue', start: '2026-01', months: '6', amount: '12000',
		cost: '20000', residual: '2000', years: '5', method: 'straight', rate: '40',
		account: 'A-100', planned: '30000', actual: '18000', committed: '4500'
	};
}

type ScheduleRow = {
	end: string;
	charge: number;
	accumulated: number;
	balance: number;
};

export type AccountingPreview =
	| { kind: 'invalid'; field: keyof AccountingDraft }
	| { kind: 'budget'; account: string; end: string; used: number; remaining: number }
	| { kind: 'revenue' | 'expense' | 'asset'; rows: ScheduleRow[]; total: number };

// Ten whole digits keep cent amounts and their sums safely within integer precision.
// Accept ungrouped decimal input in all three languages, without floating-point parsing.
function hundredths(value: string): number | null {
	const parts = /^(\d{1,10})(?:[.,](\d{1,2}))?$/.exec(value.trim());
	if (!parts) return null;
	return Number(parts[1]) * 100 + Number((parts[2] ?? '').padEnd(2, '0'));
}

function periodCount(value: string, limit: number): number | null {
	const count = Number(value);
	return /^[1-9]\d{0,2}$/.test(value) && count <= limit ? count : null;
}

function invalid(field: keyof AccountingDraft): AccountingPreview {
	return { kind: 'invalid', field };
}

/** All amounts are integer cents. Periods begin on the first day of the selected month. */
export function validateAccounting(draft: AccountingDraft): AccountingPreview {
	const { kind, start, method } = draft;
	if (kind !== 'revenue' && kind !== 'expense' && kind !== 'asset' && kind !== 'budget') {
		return invalid('kind');
	}
	const asset = kind === 'asset';
	const count = asset ? periodCount(draft.years, 100) : periodCount(draft.months, 600);
	if (count === null) return invalid(asset ? 'years' : 'months');
	if (!/^[1-9]\d{3}-(0[1-9]|1[0-2])$/.test(start)) return invalid('start');
	const year = Number(start.slice(0, 4));
	const month = Number(start.slice(5));
	const stride = asset ? 12 : 1;
	// Day zero of the following month avoids month-end rollover, including leap days.
	const endOf = (period: number) => new Date(Date.UTC(year, month - 1 + period * stride, 0));
	if (endOf(count).getUTCFullYear() > 9999) return invalid('start');
	const endDate = (period: number) => endOf(period).toISOString().slice(0, 10);

	if (kind === 'budget') {
		const account = draft.account.trim();
		if (!account || account.length > 80) return invalid('account');
		const planned = hundredths(draft.planned);
		const actual = hundredths(draft.actual);
		const committed = hundredths(draft.committed);
		if (planned === null || planned === 0) return invalid('planned');
		if (actual === null) return invalid('actual');
		if (committed === null) return invalid('committed');
		const used = actual + committed;
		return { kind, account, end: endDate(count), used, remaining: planned - used };
	}

	const opening = hundredths(asset ? draft.cost : draft.amount);
	if (opening === null || opening === 0) return invalid(asset ? 'cost' : 'amount');
	const floor = asset ? hundredths(draft.residual) : 0;
	if (floor === null || floor >= opening) return invalid('residual');
	if (asset && method !== 'straight' && method !== 'declining') return invalid('method');
	const declining = asset && method === 'declining';
	const basisPoints = declining ? hundredths(draft.rate) : 0;
	if (basisPoints === null || (declining && (basisPoints === 0 || basisPoints >= 10000))) {
		return invalid('rate');
	}

	const rows: ScheduleRow[] = [];
	let balance = opening;
	for (let i = 0; i < count; i++) {
		const remaining = balance - floor;
		// Allocate spare cents earliest. Switch to straight-line when it recovers more.
		const straight = Math.ceil(remaining / (count - i));
		// Split before multiplying so the intermediate stays exact, even at the input limit.
		const reducing = Math.floor(balance / 10000) * basisPoints
			+ Math.round((balance % 10000) * basisPoints / 10000);
		const charge = Math.min(remaining, Math.max(straight, reducing));
		balance -= charge;
		rows.push({ end: endDate(i + 1), charge, accumulated: opening - balance, balance });
	}
	return { kind, rows, total: opening - floor };
}
