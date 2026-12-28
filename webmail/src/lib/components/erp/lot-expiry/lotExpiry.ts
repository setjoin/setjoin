/** One product's stock in the active company. A serial identifies one unit. */
export interface TrackedStock {
	readonly tracking: 'lot' | 'serial';
	readonly number: string;
	readonly available: number;
	/** Inclusive UTC calendar date, YYYY-MM-DD. */
	readonly expiresOn: string;
}

export interface LotChoice {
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
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === day ? time : null;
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

	const seen = new Set<string>();
	const choices: LotChoice[] = [];
	for (const item of stock) {
		if (!item || (item.tracking !== 'lot' && item.tracking !== 'serial') ||
			typeof item.number !== 'string' || !item.number || item.number.trim() !== item.number) {
			return null;
		}
		const key = item.tracking + ':' + item.number;
		if (seen.has(key)) return null;
		seen.add(key);
		const expiry = utcMidnight(item.expiresOn);
		choices.push({ stock: item, expiry, blocked: blockReason(item, expiry, today) });
	}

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
