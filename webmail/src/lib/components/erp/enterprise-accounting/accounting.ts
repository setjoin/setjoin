import { SvelteDate } from 'svelte/reactivity';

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
	charge: bigint;
	accumulated: bigint;
	balance: bigint;
};

export type AccountingPreview =
	| { kind: 'invalid'; field: keyof AccountingDraft }
	| { kind: 'budget'; account: string; end: string; used: bigint; remaining: bigint }
	| { kind: 'revenue' | 'expense' | 'asset'; rows: ScheduleRow[]; total: bigint };

// Parse ungrouped decimal amounts and percentages directly into cents and basis points.
function hundredths(value: string): bigint | null {
	const parts = /^(\d{1,10})(?:[.,](\d{1,2}))?$/.exec(value.trim());
	if (!parts) return null;
	return BigInt(parts[1] + (parts[2] ?? '').padEnd(2, '0'));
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
	if (!/^(?!0000)\d{4}-(0[1-9]|1[0-2])$/.test(start)) return invalid('start');
	const year = Number(start.slice(0, 4));
	const month = Number(start.slice(5));
	const stride = asset ? 12 : 1;
	// Anchor month offsets at the epoch so UTC does not map years 1–99 to 1901–1999.
	const startMonth = (year - 1970) * 12 + month - 1;
	// Day zero of the following month avoids month-end rollover, including leap days.
	const endOf = (period: number) => new SvelteDate(SvelteDate.UTC(1970, startMonth + period * stride, 0));
	if (endOf(count).getUTCFullYear() > 9999) return invalid('start');
	const endDate = (period: number) => endOf(period).toISOString().slice(0, 10);

	if (kind === 'budget') {
		const account = draft.account.trim();
		if (!account || account.length > 80) return invalid('account');
		const planned = hundredths(draft.planned);
		const actual = hundredths(draft.actual);
		const committed = hundredths(draft.committed);
		if (planned === null || planned === 0n) return invalid('planned');
		if (actual === null) return invalid('actual');
		if (committed === null) return invalid('committed');
		const used = actual + committed;
		return { kind, account, end: endDate(count), used, remaining: planned - used };
	}

	const opening = hundredths(asset ? draft.cost : draft.amount);
	if (opening === null || opening === 0n) return invalid(asset ? 'cost' : 'amount');
	const floor = asset ? hundredths(draft.residual) : 0n;
	if (floor === null || floor >= opening) return invalid('residual');
	if (asset && method !== 'straight' && method !== 'declining') return invalid('method');
	const declining = asset && method === 'declining';
	const basisPoints = declining ? hundredths(draft.rate) : 0n;
	if (basisPoints === null || (declining && (basisPoints === 0n || basisPoints >= 10_000n))) {
		return invalid('rate');
	}

	const rows: ScheduleRow[] = [];
	let balance = opening;
	for (let i = 0; i < count; i++) {
		const remaining = balance - floor;
		// Allocate spare cents earliest. Switch to straight-line when it recovers more.
		const periods = BigInt(count - i);
		const straight = (remaining + periods - 1n) / periods;
		// Round half cents up before applying the residual floor.
		const reducing = (balance * basisPoints + 5_000n) / 10_000n;
		const preferred = straight > reducing ? straight : reducing;
		const charge = preferred > remaining ? remaining : preferred;
		balance -= charge;
		rows.push({ end: endDate(i + 1), charge, accumulated: opening - balance, balance });
	}
	return { kind, rows, total: opening - floor };
}
