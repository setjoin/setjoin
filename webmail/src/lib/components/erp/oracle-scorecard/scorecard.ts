// ARCH-049, ERP-36. Only behavioral checks use the offline black-box oracle.
// Isolation, licensing and rollout are Setjoin guarantees, even at full parity.
export const waveOne = Object.freeze({
	ledger: 'odoo-20.0-offline',
	sales: 'odoo-20.0-offline',
	purchasing: 'odoo-20.0-offline',
	inventory: 'odoo-20.0-offline',
	production: 'odoo-20.0-offline',
	workforce: 'odoo-20.0-offline',
	us: 'odoo-20.0-offline',
	eu: 'odoo-20.0-offline',
	banking: 'odoo-20.0-offline',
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
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString() === value.replace(/(:\d{2})Z$/, '$1.000Z');
}

function isEvidence(value: unknown): value is Evidence {
	if (!value || typeof value !== 'object' || Array.isArray(value)) return false;
	const row = value as Record<string, unknown>;
	const fields = Object.keys(row);
	if (!['check', 'source', 'status'].every((key) => fields.includes(key))) return false;
	const check = checks.find((id) => id === row.check);
	if (!check || row.source !== waveOne[check]) return false;

	if (row.status === 'pending') return fields.length === 3;
	return (row.status === 'pass' || row.status === 'fail')
		&& fields.length === 5 && fields.includes('runId') && fields.includes('checkedAt')
		&& typeof row.runId === 'number' && Number.isSafeInteger(row.runId) && row.runId > 0
		&& isUtcInstant(row.checkedAt);
}

/** Validate one snapshot. Missing checks stay pending and duplicates never overwrite a verdict. */
export function validateScorecard(input: unknown): Scorecard {
	if (!Array.isArray(input) || input.length > checks.length) return { status: 'invalid', rows: [] };

	const results = new Map<Check, Evidence>();
	for (const entry of input) {
		if (!isEvidence(entry) || results.has(entry.check)) return { status: 'invalid', rows: [] };
		results.set(entry.check, entry);
	}

	const counts = { pending: 0, pass: 0, fail: 0 };
	const rows = checks.map((check): Evidence => {
		const row: Evidence = results.get(check) ?? { check, source: waveOne[check], status: 'pending' };
		counts[row.status]++;
		return row;
	});
	const status = counts.fail > 0 ? 'fail' : counts.pending > 0 ? 'pending' : 'pass';
	return { status, rows, counts };
}
