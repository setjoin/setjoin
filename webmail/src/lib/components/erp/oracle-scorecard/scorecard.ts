import { SvelteDate, SvelteMap } from 'svelte/reactivity';

// ARCH-049, ERP-36. Only behavioral checks use the offline black-box oracle.
// Isolation, licensing and rollout are Setjoin guarantees, even at full parity.
export const offlineSource = 'oracle-20.0-offline';
export const waveOne = Object.freeze({
	ledger: offlineSource,
	sales: offlineSource,
	purchasing: offlineSource,
	inventory: offlineSource,
	production: offlineSource,
	workforce: offlineSource,
	us: offlineSource,
	eu: offlineSource,
	banking: offlineSource,
	china: 'setjoin',
	consolidation: 'setjoin',
	isolation: 'setjoin',
	revocation: 'setjoin',
	licensing: 'setjoin',
	rollout: 'setjoin'
} as const);

export type Check = keyof typeof waveOne;
export type Source = (typeof waveOne)[Check];
export type Outcome = 'pending' | 'pass' | 'fail';

// A result refers to a reviewed run. No oracle payload, identity or location
// is needed in the preview. Only the server establishes CompanyTx.
export type Evidence = { readonly check: Check; readonly source: Source } & (
	| { readonly status: 'pending' }
	| { readonly status: 'pass' | 'fail'; readonly runId: number; readonly checkedAt: string }
);

export type Scorecard =
	| { status: 'invalid'; rows: [] }
	| { status: Outcome; rows: Evidence[]; counts: Record<Outcome, number> };

const checks = Object.keys(waveOne) as Check[];

function isUtcInstant(value: unknown): value is string {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/.test(value)) {
		return false;
	}
	// HTML time elements require a positive year.
	if (value.startsWith('0000-')) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new SvelteDate(time).toISOString() === value.replace(/(:\d{2})Z$/, '$1.000Z');
}

function hasDataField(value: object, key: string): boolean {
	const field = Object.getOwnPropertyDescriptor(value, key);
	return field?.enumerable === true && 'value' in field;
}

function readEvidence(value: unknown): Evidence | null {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
	const row = value as Record<string, unknown>;
	const fieldCount = Reflect.ownKeys(row).length;
	if (!['check', 'source', 'status'].every((key) => hasDataField(row, key))) return null;
	const { check: id, status } = row;
	const check = checks.find((key) => key === id);
	if (!check || row.source !== waveOne[check]) return null;
	const source = waveOne[check];

	if (status === 'pending') return fieldCount === 3 ? { check, source, status } : null;
	if (status !== 'pass' && status !== 'fail') return null;
	if (fieldCount !== 5 || !hasDataField(row, 'runId') || !hasDataField(row, 'checkedAt')) return null;
	const { runId, checkedAt } = row;
	if (typeof runId !== 'number' || !Number.isSafeInteger(runId) || runId <= 0) return null;
	if (!isUtcInstant(checkedAt)) return null;
	return { check, source, status, runId, checkedAt };
}

/** Validate one snapshot. Missing checks stay pending and duplicates never overwrite a verdict. */
export function validateScorecard(input: unknown): Scorecard {
	if (!Array.isArray(input) || input.length > checks.length) return { status: 'invalid', rows: [] };

	// Only the array length and its own dense indices belong to the snapshot.
	if (Reflect.ownKeys(input).length !== input.length + 1) return { status: 'invalid', rows: [] };
	const entries: [Check, Evidence][] = [];
	for (let i = 0; i < input.length; i++) {
		if (!hasDataField(input, String(i))) return { status: 'invalid', rows: [] };
		const entry = readEvidence(input[i]);
		if (!entry) return { status: 'invalid', rows: [] };
		entries.push([entry.check, entry]);
	}
	const results = new SvelteMap(entries);
	if (results.size !== entries.length) return { status: 'invalid', rows: [] };

	const counts = { pending: 0, pass: 0, fail: 0 };
	const rows = checks.map((check): Evidence => {
		const row: Evidence = results.get(check) ?? { check, source: waveOne[check], status: 'pending' };
		counts[row.status]++;
		return row;
	});
	const status = counts.fail > 0 ? 'fail' : counts.pending > 0 ? 'pending' : 'pass';
	return { status, rows, counts };
}
