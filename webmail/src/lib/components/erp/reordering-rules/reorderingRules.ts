import { SvelteDate } from 'svelte/reactivity';

export const bounds = ['minimum', 'maximum', 'safetyStock'] as const;
export const stock = ['onHand', 'reserved', 'demand'] as const;
const quantities = [...bounds, ...stock];
type Quantity = (typeof quantities)[number];

export type RuleDraft = Record<Quantity | 'planningDate', string>;

type Issue = 'quantity' | 'tooLarge' | 'inverted' | 'safety' | 'overReserved' | 'date' | 'overflow';

type Result =
	| { ok: false; field: keyof RuleDraft; issue: Issue }
	| {
			ok: true;
			dateUtc: number;
			reserveNow: number;
			unfilled: number;
			projected: number;
			reorder: number;
	  };

/** Local whole-unit preview only. No inventory is reserved or ordered. */
export function validateReorderingRule(draft: Readonly<RuleDraft>): Result {
	const values = {} as Record<Quantity, number>;
	for (const field of quantities) {
		const raw = draft[field];
		if (typeof raw !== 'string' || !/^\d+$/.test(raw)) {
			return { ok: false, field, issue: 'quantity' };
		}
		const value = Number(raw);
		if (!Number.isSafeInteger(value)) return { ok: false, field, issue: 'tooLarge' };
		values[field] = value;
	}

	const { minimum, maximum, safetyStock, onHand, reserved, demand } = values;
	if (maximum < minimum) return { ok: false, field: 'maximum', issue: 'inverted' };
	if (safetyStock > minimum) return { ok: false, field: 'safetyStock', issue: 'safety' };
	if (reserved > onHand) return { ok: false, field: 'reserved', issue: 'overReserved' };

	const day = draft.planningDate;
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000-')) {
		return { ok: false, field: 'planningDate', issue: 'date' };
	}
	const dateUtc = Date.parse(day + 'T00:00:00Z');
	if (!Number.isFinite(dateUtc) || new SvelteDate(dateUtc).toISOString().slice(0, 10) !== day) {
		return { ok: false, field: 'planningDate', issue: 'date' };
	}

	// Protect the buffer from new reservations. Forecast all new demand once,
	// including the part we cannot reserve yet, so a shortage survives in the order.
	const free = onHand - reserved;
	const reserveNow = Math.min(demand, Math.max(0, free - safetyStock));
	const projected = free - demand;
	const reorder = projected < minimum ? maximum - projected : 0;
	if (!Number.isSafeInteger(reorder)) {
		return { ok: false, field: 'demand', issue: 'overflow' };
	}
	return { ok: true, dateUtc, reserveNow, unfilled: demand - reserveNow, projected, reorder };
}
