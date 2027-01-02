// ERP-04 preview only. A server must independently authorize and record real changes.
import { SvelteDate, SvelteSet } from 'svelte/reactivity';

export type PeriodState = 'open' | 'closing' | 'closed';

/** The caller supplies the current session's membership for the selected company. */
export interface CompanyScope {
	readonly activeCompanyId?: string;
	readonly actorId?: string;
	readonly membership?: {
		readonly companyId: string;
		readonly actorId: string;
		readonly revoked: boolean;
	};
}

export interface FiscalPeriod {
	readonly companyId: string;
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
	readonly companyId: string;
	readonly baseCurrency: string;
	readonly requiredCurrencies: readonly string[];
	readonly rates: readonly FxRate[];
	/** Valuation instant, independent of the browser clock. */
	readonly asOf: string;
	readonly maxAgeMs: number;
}

export interface AuditEntry {
	readonly companyId: string;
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
	code: FxError | 'disabled' | 'unavailable' | 'invalidPeriod' | 'invalidTransition'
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
	return Number.isFinite(ms) && new SvelteDate(ms).toISOString().slice(0, 10) === value ? ms : NaN;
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

function hasText(value?: string): value is string {
	return typeof value === 'string' && /[^\s\p{Cc}\p{Default_Ignorable_Code_Point}]/u.test(value);
}

function validId(value?: string): value is string {
	return hasText(value) && value.trim() === value;
}

/** Check scope before exposing any period or rate diagnostics. */
export function canAccessPeriod(scope?: CompanyScope, period?: FiscalPeriod, fx?: FxSnapshot): boolean {
	const { activeCompanyId, actorId, membership } = scope ?? {};
	return validId(activeCompanyId) && validId(actorId) &&
		membership?.revoked === false && membership.actorId === actorId &&
		membership.companyId === activeCompanyId && period?.companyId === activeCompanyId &&
		(fx === undefined || fx?.companyId === activeCompanyId);
}

export function validPeriod(period?: FiscalPeriod): period is FiscalPeriod {
	return !!period && validId(period.companyId) && hasText(period.id) &&
		['open', 'closing', 'closed'].includes(period.state) && utcDay(period.start) <= utcDay(period.end);
}

function readPeriod(period: FiscalPeriod, companyId: string): FiscalPeriod {
	const { id, start, end, state } = period;
	return { companyId, id, start, end, state };
}

export function snapshotPeriod(period: FiscalPeriod): FiscalPeriod {
	return readPeriod(period, period.companyId);
}

export function scopedPeriod(scope?: CompanyScope, source?: FiscalPeriod, fx?: FxSnapshot): FiscalPeriod | undefined {
	const { activeCompanyId, actorId, membership } = scope ?? {};
	if (!source || !activeCompanyId || !canAccessPeriod({ activeCompanyId, actorId, membership }, source, fx)) {
		return undefined;
	}
	return readPeriod(source, activeCompanyId);
}

export function canPost(source: FiscalPeriod, postedAt: string, enabled = false, scope?: CompanyScope): boolean {
	if (enabled !== true) return false;
	const period = scopedPeriod(scope, source);
	if (!validPeriod(period) || period.state !== 'open') {
		return false;
	}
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
export function hasRateLists<T extends Pick<FxSnapshot, 'rates' | 'requiredCurrencies'>>(snapshot?: T): snapshot is T {
	return !!snapshot && Array.isArray(snapshot.rates) && Array.isArray(snapshot.requiredCurrencies);
}

/** Check every supplied quote, then check coverage. Base currency needs no quote. */
export function validateFxRates(snapshot?: FxSnapshot, expectedCompanyId?: string): Issue | null {
	if (!snapshot) return { code: 'invalidSnapshot' };
	const companyId = snapshot.companyId;
	if (expectedCompanyId !== undefined && companyId !== expectedCompanyId) return { code: 'unavailable' };
	if (!validId(companyId)) return { code: 'invalidSnapshot' };
	const { rates, requiredCurrencies, maxAgeMs, baseCurrency } = snapshot;
	if (!hasRateLists({ rates, requiredCurrencies }) ||
		!Number.isSafeInteger(maxAgeMs) || maxAgeMs < 0) {
		return { code: 'invalidSnapshot' };
	}
	const asOf = utcInstant(snapshot.asOf);
	if (!Number.isFinite(asOf)) return { code: 'invalidSnapshot' };
	if (!currencyCode(baseCurrency)) return { code: 'invalidCurrency' };

	const seen = new SvelteSet<string>();
	for (const quote of rates) {
		const currency = quote?.currency;
		if (!currencyCode(currency) || currency === baseCurrency) {
			return { code: 'invalidCurrency' };
		}
		const { rate, quotedAt } = quote;
		if (seen.has(currency)) return { code: 'duplicateRate', currency };
		if (!positiveRate(rate)) return { code: 'invalidRate', currency };
		const at = utcInstant(quotedAt);
		if (!Number.isFinite(at)) return { code: 'invalidQuoteTime', currency };
		if (at > asOf) return { code: 'futureRate', currency };
		if (asOf - at > maxAgeMs) return { code: 'staleRate', currency };
		seen.add(currency);
	}
	for (const currency of requiredCurrencies) {
		if (!currencyCode(currency)) return { code: 'invalidCurrency' };
		if (currency !== baseCurrency && !seen.has(currency)) {
			return { code: 'missingRate', currency };
		}
	}
	return null;
}

export interface Transition extends CompanyScope {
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

function checkTransition(change: Omit<Transition, 'at'>): Issue | {
	period: FiscalPeriod; to: PeriodState; actorId: string; reason: string | null;
} {
	if (change.enabled !== true) return { code: 'disabled' };
	const { activeCompanyId, actorId, membership, fx } = change;
	const period = scopedPeriod({ activeCompanyId, actorId, membership }, change.period, fx);
	if (!period) return { code: 'unavailable' };
	if (!validPeriod(period)) return { code: 'invalidPeriod' };
	const { to } = change;
	if (nextState[period.state] !== to) return { code: 'invalidTransition' };
	let reason: string | null = null;
	if (to === 'open') {
		if (change.canReopen !== true) return { code: 'reopenDenied' };
		const draft = change.reason;
		if (!hasText(draft)) return { code: 'reasonRequired' };
		reason = draft.trim();
	}
	if (to === 'closed') {
		const issue = validateFxRates(fx, period.companyId);
		if (issue) return issue;
	}
	return { period, to, actorId, reason };
}

export function validateTransition(change: Omit<Transition, 'at'>): Issue | null {
	const result = checkTransition(change);
	return 'code' in result ? result : null;
}

/** A successful preview always returns the new period and its audit event together. */
export function transitionPeriod(change: Transition): Result {
	const result = checkTransition(change);
	if ('code' in result) return { ok: false, issue: result };
	const { at } = change;
	if (!Number.isFinite(utcInstant(at))) return { ok: false, issue: { code: 'invalidAuditTime' } };

	const { period, to, actorId, reason } = result;
	return {
		ok: true,
		period: { ...period, state: to },
		audit: Object.freeze({
			companyId: period.companyId, periodId: period.id, from: period.state, to, actorId, at, reason
		})
	};
}
