// ERP-W4-03 (#1988), ARCH-049. Local checks only. CompanyTx owns the complete
// scoped snapshot and must recheck permissions, duplicates and card use atomically.
import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

export interface Scope {
	tenantId: string;
	companyId: string;
	identityId: string;
}

export interface CardCharge {
	id: string;
	reference: string;
	transactionDate: string;
	currency: string;
	amountFen: number;
	status: 'posted' | 'pending' | 'reconciled';
}

export interface ExpenseSnapshot extends Scope {
	kind: 'available';
	dailyLimitFen: number;
	usedFapiao: readonly string[];
	charges: readonly CardCharge[];
}

export type Snapshot = ExpenseSnapshot | { kind: 'revoked' };

function validPolicy(snapshot: Snapshot | null | undefined): snapshot is ExpenseSnapshot {
	return snapshot?.kind === 'available' &&
		Number.isSafeInteger(snapshot.dailyLimitFen) && snapshot.dailyLimitFen >= 0 &&
		Array.isArray(snapshot.usedFapiao) && Array.isArray(snapshot.charges);
}

export function visibleSnapshot(
	enabled: boolean,
	canPreview: boolean,
	scope?: Scope,
	snapshot?: Snapshot
): ExpenseSnapshot | null {
	if (enabled !== true || canPreview !== true || !scope || !validPolicy(snapshot)) {
		return null;
	}
	for (const key of ['tenantId', 'companyId', 'identityId'] as const) {
		const id = scope[key];
		if (typeof id !== 'string' || !id.trim() || id !== snapshot[key]) return null;
	}
	return snapshot;
}

export interface ExpenseLine {
	fapiao: string;
	amount: string;
	/** Empty for a personally paid receipt. */
	chargeId: string;
}

export interface TravelDraft {
	start: string;
	end: string;
	dailyRate: string;
	lines: readonly ExpenseLine[];
}

export interface ClaimPreview {
	start: string;
	end: string;
	days: number;
	dailyFen: bigint;
	allowanceFen: bigint;
	expensesFen: bigint;
	cardFen: bigint;
	reimbursementFen: bigint;
	lines: { fapiao: string; amountFen: bigint; chargeId: string | null }[];
}

export type Issue =
	| 'unavailable' | 'dates' | 'rate' | 'limit' | 'empty' | 'overflow'
	| 'amount' | 'fapiao' | 'duplicate' | 'charge' | 'reused' | 'mismatch' | 'outside';

export type Validation =
	| { ok: false; issue: Issue; line?: number }
	| { ok: true; preview: ClaimPreview };

// Keep the snapshot's safe-integer range for individual amounts and gross totals.
const maxFen = BigInt(Number.MAX_SAFE_INTEGER);

function parseFen(value: string): bigint | null {
	const match = /^([0-9]+)(?:[.,]([0-9]{1,2}))?$/.exec(value.trim());
	if (!match) return null;
	const digits = match[1].replace(/^0+/, '') + (match[2] ?? '').padEnd(2, '0');
	if (digits.length > maxFen.toString().length) return null;
	const fen = BigInt(digits);
	return fen <= maxFen ? fen : null;
}

const dayMs = 86_400_000;

function utcDay(value: string): number | null {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) return null;
	const time = Date.parse(value + 'T00:00:00Z');
	if (!Number.isFinite(time) || new SvelteDate(time).toISOString().slice(0, 10) !== value) return null;
	return time / dayMs;
}

// Digital number, or legacy code followed by the number. Keep leading zeros.
// Treat formatting variants conservatively as the same receipt.
function fapiaoKey(value: string): string | null {
	if (typeof value !== 'string') return null;
	const digits = value.normalize('NFKC').replace(/[\s-]/g, '');
	return /^(?:\d{18}|\d{20})$/.test(digits) ? digits : null;
}

export function eligibleCharges(charges: readonly CardCharge[]): CardCharge[] {
	// Count before filtering so a padded, foreign or reconciled row cannot hide a conflict.
	const counts = new SvelteMap<string, number>();
	for (const charge of charges) {
		if (typeof charge?.id !== 'string') return [];
		const key = charge.id.trim();
		counts.set(key, (counts.get(key) ?? 0) + 1);
	}
	return charges.filter((charge) =>
		charge.id !== '' && charge.id === charge.id.trim() && counts.get(charge.id) === 1 &&
		charge.status === 'posted' && charge.currency === 'CNY' && typeof charge.reference === 'string' &&
		Number.isSafeInteger(charge.amountFen) && charge.amountFen > 0 &&
		utcDay(charge.transactionDate) !== null
	);
}

export function validateTravel(draft: TravelDraft, snapshot: Snapshot | null): Validation {
	if (!validPolicy(snapshot)) return { ok: false, issue: 'unavailable' };

	const start = utcDay(draft.start);
	const end = utcDay(draft.end);
	if (start === null || end === null || end < start) return { ok: false, issue: 'dates' };
	const days = end - start + 1;
	const dailyFen = parseFen(draft.dailyRate);
	if (dailyFen === null) return { ok: false, issue: 'rate' };
	if (dailyFen > BigInt(snapshot.dailyLimitFen)) return { ok: false, issue: 'limit' };
	const allowanceFen = dailyFen * BigInt(days);
	if (allowanceFen > maxFen) return { ok: false, issue: 'overflow' };
	if (!draft.lines.length && allowanceFen === 0n) return { ok: false, issue: 'empty' };

	const seen = new SvelteSet<string>();
	for (const prior of snapshot.usedFapiao) {
		const key = fapiaoKey(prior);
		if (!key) return { ok: false, issue: 'unavailable' };
		seen.add(key);
	}

	const charges = new SvelteMap(eligibleCharges(snapshot.charges).map((charge) => [charge.id, charge] as const));
	const matched = new SvelteSet<string>();
	const lines: ClaimPreview['lines'] = [];
	let expensesFen = 0n;
	let cardFen = 0n;
	for (const [line, receipt] of draft.lines.entries()) {
		const amountFen = parseFen(receipt.amount);
		if (amountFen === null || amountFen === 0n) return { ok: false, issue: 'amount', line };
		const fapiao = fapiaoKey(receipt.fapiao);
		if (!fapiao) return { ok: false, issue: 'fapiao', line };
		if (seen.has(fapiao)) return { ok: false, issue: 'duplicate', line };
		seen.add(fapiao);

		const { chargeId } = receipt;
		if (chargeId !== '') {
			const charge = charges.get(chargeId);
			if (!charge) return { ok: false, issue: 'charge', line };
			if (matched.has(chargeId)) return { ok: false, issue: 'reused', line };
			if (charge.transactionDate < draft.start || charge.transactionDate > draft.end) {
				return { ok: false, issue: 'outside', line };
			}
			if (amountFen !== BigInt(charge.amountFen)) return { ok: false, issue: 'mismatch', line };
			matched.add(chargeId);
			cardFen += amountFen;
		}
		expensesFen += amountFen;
		if (expensesFen + allowanceFen > maxFen) return { ok: false, issue: 'overflow' };
		lines.push({ fapiao, amountFen, chargeId: chargeId || null });
	}

	return {
		ok: true,
		preview: {
			start: draft.start, end: draft.end, days, dailyFen, allowanceFen, expensesFen, cardFen,
			reimbursementFen: expensesFen + allowanceFen - cardFen, lines
		}
	};
}
