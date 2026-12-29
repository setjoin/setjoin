import { SvelteDate, SvelteSet } from 'svelte/reactivity';

/** The company and signed-in identity for which the host obtained this stock. */
export interface StockScope {
	readonly companyId: string;
	readonly identityId: string;
}

/** One product's readable stock. A serial identifies one unit. */
export interface TrackedStock extends StockScope {
	readonly revoked: false;
	readonly tracking: 'lot' | 'serial';
	readonly number: string;
	readonly available: number;
	/** Inclusive UTC calendar date, YYYY-MM-DD. */
	readonly expiresOn: string;
}

// A revoked record may still carry cached fields. Only its scope and flag are safe to read.
export type StockRecord = TrackedStock | (StockScope & { readonly revoked: true });

export function stockScope(
	enabled: boolean, companyId?: string | null, identityId?: string | null,
): StockScope | null {
	if (enabled !== true || typeof companyId !== 'string' || !companyId || companyId.trim() !== companyId ||
		typeof identityId !== 'string' || !identityId || identityId.trim() !== identityId) return null;
	return { companyId, identityId };
}

export function scopedLots(stock: readonly StockRecord[], scope: StockScope, todayUtc: string) {
	if (!Array.isArray(stock)) return null;
	const readable: TrackedStock[] = [];
	let revokedCount = 0;
	for (const item of stock) {
		if (item?.companyId !== scope.companyId || item.identityId !== scope.identityId) continue;
		if (item.revoked === false) readable.push(item);
		else revokedCount++;
	}
	return { choices: validateLots(readable, todayUtc), revokedCount };
}

export interface LotChoice {
	/** Snapshot the validated identity even if the host reuses the stock object. */
	readonly key: string;
	readonly stock: TrackedStock;
	readonly expiry: number | null;
	readonly blocked: 'invalidExpiry' | 'expired' | 'invalidQuantity' | 'unavailable' | null;
}

function utcMidnight(day: string): number | null {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) {
		return null;
	}
	const time = Date.parse(day + 'T00:00:00Z');
	// Date.parse can silently roll February 30 into March.
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === day ? time : null;
}

function blockReason(stock: TrackedStock, expiry: number | null, today: number): LotChoice['blocked'] {
	if (expiry === null) return 'invalidExpiry';
	if (expiry < today) return 'expired';
	const { available, tracking } = stock;
	if (!Number.isFinite(available) || available < 0 ||
		(tracking === 'serial' && available !== 0 && available !== 1)) return 'invalidQuantity';
	return available === 0 ? 'unavailable' : null;
}

/** Eligible first, then blocked. Ambiguous identities or an invalid clock invalidate the list. */
export function validateLots(stock: readonly TrackedStock[], todayUtc: string): LotChoice[] | null {
	const today = utcMidnight(todayUtc);
	if (today === null || !Array.isArray(stock)) return null;

	const choices: LotChoice[] = [];
	for (const item of stock) {
		if (!item || item.revoked !== false || (item.tracking !== 'lot' && item.tracking !== 'serial') ||
			typeof item.number !== 'string' || !item.number || item.number.trim() !== item.number) {
			return null;
		}
		const key = item.tracking + ':' + item.number;
		const expiry = utcMidnight(item.expiresOn);
		choices.push({ key, stock: item, expiry, blocked: blockReason(item, expiry, today) });
	}
	if (new SvelteSet(choices.map(row => row.key)).size !== choices.length) return null;

	return choices.sort((a, b) => {
		if ((a.blocked === null) !== (b.blocked === null)) return a.blocked === null ? -1 : 1;
		if (a.expiry !== b.expiry) {
			return (a.expiry ?? Infinity) - (b.expiry ?? Infinity);
		}
		// Code-unit order keeps ties deterministic across locale switches.
		if (a.stock.number !== b.stock.number) return a.stock.number < b.stock.number ? -1 : 1;
		return a.stock.tracking === b.stock.tracking ? 0 : a.stock.tracking === 'lot' ? -1 : 1;
	});
}
