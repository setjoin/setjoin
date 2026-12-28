// ERP-04 preview only. A server must independently authorize and record real changes.
export type PeriodState = 'open' | 'closing' | 'closed';

export interface FiscalPeriod {
	readonly id: string;
	/** Inclusive UTC calendar dates, YYYY-MM-DD. */
	readonly start: string;
	readonly end: string;
	readonly state: PeriodState;
}

export interface FxRate {
	readonly currency: string;
	/** Units of the base currency per unit of this foreign currency. */
	readonly rate: string | number;
	readonly quotedAt: string;
}

export interface FxSnapshot {
	readonly baseCurrency: string;
	readonly requiredCurrencies: readonly string[];
	readonly rates: readonly FxRate[];
	/** Valuation instant, independent of the browser clock. */
	readonly asOf: string;
	readonly maxAgeMs: number;
}

export interface AuditEntry {
	readonly periodId: string;
	readonly from: PeriodState;
	readonly to: PeriodState;
	readonly actorId: string;
	readonly at: string;
	readonly reason: string | null;
}

type FxError =
	| 'invalidSnapshot' | 'invalidCurrency' | 'duplicateRate' | 'missingRate'
	| 'invalidRate' | 'invalidQuoteTime' | 'futureRate' | 'staleRate';

export type Issue = {
	code: FxError | 'disabled' | 'invalidPeriod' | 'invalidTransition' | 'missingActor'
		| 'invalidAuditTime' | 'reopenDenied' | 'reasonRequired';
	currency?: string;
};

const dayMs = 86_400_000;

function utcDay(value: string): number {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value) || value.startsWith('0000')) {
		return NaN;
	}
	const ms = Date.parse(value + 'T00:00:00Z');
	// Date.parse normalizes some impossible dates (e.g. February 30).
	return Number.isFinite(ms) && new Date(ms).toISOString().slice(0, 10) === value ? ms : NaN;
}

/** Require an explicit UTC instant, with seconds and optional millisecond precision. */
export function utcInstant(value: string): number {
	if (typeof value !== 'string' ||
		!/^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{1,3})?Z$/.test(value) ||
		!Number.isFinite(utcDay(value.slice(0, 10)))) {
		return NaN;
	}
	return Date.parse(value);
}

export function validPeriod(period?: FiscalPeriod): period is FiscalPeriod {
	return !!period && typeof period.id === 'string' && !!period.id.trim() &&
		['open', 'closing', 'closed'].includes(period.state) && utcDay(period.start) <= utcDay(period.end);
}

export function canPost(period: FiscalPeriod, postedAt: string, enabled = false): boolean {
	if (enabled !== true || !validPeriod(period) || period.state !== 'open') return false;
	const ms = utcInstant(postedAt);
	return ms >= utcDay(period.start) && ms < utcDay(period.end) + dayMs;
}

function positiveRate(rate: FxRate['rate']): boolean {
	if (typeof rate === 'number') return Number.isFinite(rate) && rate > 0;
	if (typeof rate !== 'string' || !/^\d+(?:\.\d+)?$/.test(rate)) return false;
	const value = Number(rate);
	return Number.isFinite(value) && value > 0;
}

function currencyCode(code: string): boolean {
	return typeof code === 'string' && /^[A-Z]{3}$/.test(code);
}

// Keep readonly element types when checking the shape of a supplied snapshot.
export function hasRateLists(snapshot?: FxSnapshot): snapshot is FxSnapshot {
	return !!snapshot && Array.isArray(snapshot.rates) && Array.isArray(snapshot.requiredCurrencies);
}

/** Check every supplied quote, then check coverage. Base currency needs no quote. */
export function validateFxRates(snapshot?: FxSnapshot): Issue | null {
	if (!hasRateLists(snapshot) ||
		!Number.isSafeInteger(snapshot.maxAgeMs) || snapshot.maxAgeMs < 0) {
		return { code: 'invalidSnapshot' };
	}
	const asOf = utcInstant(snapshot.asOf);
	if (!Number.isFinite(asOf)) return { code: 'invalidSnapshot' };
	if (!currencyCode(snapshot.baseCurrency)) return { code: 'invalidCurrency' };

	const seen = new Set<string>();
	for (const quote of snapshot.rates) {
		if (!quote || !currencyCode(quote.currency) || quote.currency === snapshot.baseCurrency) {
			return { code: 'invalidCurrency' };
		}
		const { currency, rate, quotedAt } = quote;
		if (seen.has(currency)) return { code: 'duplicateRate', currency };
		if (!positiveRate(rate)) return { code: 'invalidRate', currency };
		const at = utcInstant(quotedAt);
		if (!Number.isFinite(at)) return { code: 'invalidQuoteTime', currency };
		if (at > asOf) return { code: 'futureRate', currency };
		if (asOf - at > snapshot.maxAgeMs) return { code: 'staleRate', currency };
		seen.add(currency);
	}
	for (const currency of snapshot.requiredCurrencies) {
		if (!currencyCode(currency)) return { code: 'invalidCurrency' };
		if (currency !== snapshot.baseCurrency && !seen.has(currency)) {
			return { code: 'missingRate', currency };
		}
	}
	return null;
}

export interface Transition {
	enabled?: boolean;
	period: FiscalPeriod;
	to: PeriodState;
	actorId: string;
	at: string;
	fx?: FxSnapshot;
	canReopen?: boolean;
	reason?: string;
}

type Result =
	| { ok: true; period: FiscalPeriod; audit: AuditEntry }
	| { ok: false; issue: Issue };

export const nextState = Object.freeze({ open: 'closing', closing: 'closed', closed: 'open' } as const);

export function validateTransition(change: Omit<Transition, 'at'>): Issue | null {
	const { period, to, actorId } = change;
	if (change.enabled !== true) return { code: 'disabled' };
	if (!validPeriod(period)) return { code: 'invalidPeriod' };
	if (nextState[period.state] !== to) return { code: 'invalidTransition' };
	if (typeof actorId !== 'string' || !actorId.trim()) return { code: 'missingActor' };
	if (to === 'open') {
		if (change.canReopen !== true) return { code: 'reopenDenied' };
		if (typeof change.reason !== 'string' || !change.reason.trim()) return { code: 'reasonRequired' };
	}
	return to === 'closed' ? validateFxRates(change.fx) : null;
}

/** A successful preview always returns the new period and its audit event together. */
export function transitionPeriod(change: Transition): Result {
	const { period, to, actorId, at } = change;
	const issue = validateTransition(change);
	if (issue) return { ok: false, issue };
	if (!Number.isFinite(utcInstant(at))) return { ok: false, issue: { code: 'invalidAuditTime' } };

	const reason = to === 'open' ? change.reason?.trim() ?? null : null;
	return {
		ok: true,
		period: { ...period, state: to },
		audit: Object.freeze({ periodId: period.id, from: period.state, to, actorId: actorId.trim(), at, reason })
	};
}
