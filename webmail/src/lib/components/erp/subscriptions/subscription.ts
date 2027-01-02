// ARCH-049. This is a local projection only. CompanyTx and reducers own authorization and billing.
import { SvelteDate } from 'svelte/reactivity';

interface SubscriptionIdentity {
	readonly tenantId: string;
	readonly companyId: string;
	readonly identityId: string;
}

/** The active session supplies the effective capability independently of the row. */
export interface CompanyScope extends SubscriptionIdentity {
	readonly canPreview: boolean;
	readonly revoked: boolean;
}

export interface SubscriptionTombstone extends SubscriptionIdentity {
	readonly revoked: true;
}

export interface SubscriptionSnapshot extends SubscriptionIdentity {
	readonly revoked: false;
	readonly status: 'draft' | 'active' | 'paused' | 'cancelled';
	readonly cadence: 'monthly' | 'yearly';
	/** Original UTC billing day (YYYY-MM-DD) and zero-based billing period. */
	readonly anchor: string;
	readonly periodIndex: number;
	readonly currency: string;
	readonly priceMinor: bigint;
	readonly failedPayments: number;
	readonly pauseAfter: number;
}

type BillingTerms = Omit<SubscriptionSnapshot, keyof SubscriptionIdentity | 'revoked'>;

export interface Subscription extends BillingTerms {
	readonly periodStart: string;
	readonly periodEnd: string;
	readonly priceSince: string;
}

export type LifecycleAction = 'activate' | 'renew' | 'pause' | 'resume' | 'cancel' | 'fail' | 'settle';

export interface Proration {
	readonly priceMinor: bigint;
	readonly effectiveOn: string;
	readonly remainingDays: number;
	readonly totalDays: number;
	readonly adjustmentMinor: bigint;
}

type PriceChange = { action: 'changePrice'; next: Subscription; proration: Proration };
export type PreviewEvent = { action: LifecycleAction; next: Subscription } | PriceChange;

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	const time = Date.parse(day);
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === day;
}

// Clamp each boundary independently. A February renewal must not move the March anchor.
function period(anchor: string, cadence: Subscription['cadence'], index: number) {
	const date = new SvelteDate(anchor);
	const day = date.getUTCDate();
	const month = date.getUTCMonth();
	const step = cadence === 'monthly' ? 1 : 12;
	function boundary(i: number) {
		const offset = month + i * step;
		const year = date.getUTCFullYear() + Math.floor(offset / 12);
		if (year > 9999) return null;
		const billingMonth = offset % 12 + 1;
		// Date.UTC maps years 1–99 into the 1900s. Month lengths repeat every 400 years.
		const lastDay = new SvelteDate(Date.UTC(year + 400, billingMonth, 0)).getUTCDate();
		return [
			String(year).padStart(4, '0'),
			String(billingMonth).padStart(2, '0'),
			String(Math.min(day, lastDay)).padStart(2, '0')
		].join('-');
	}
	const periodStart = boundary(index);
	const periodEnd = boundary(index + 1);
	return periodStart && periodEnd
		? { periodIndex: index, periodStart, periodEnd, priceSince: periodStart }
		: null;
}

/** Project just the display fields. Never forward session identity or extra row data. */
export function validateSubscription(
	scope: CompanyScope | null | undefined,
	row: SubscriptionSnapshot | SubscriptionTombstone | null | undefined
): Subscription | 'revoked' | null {
	if (!scope || scope.canPreview !== true || !row ||
		typeof scope.tenantId !== 'string' || !scope.tenantId.trim() || scope.tenantId !== row.tenantId ||
		typeof scope.companyId !== 'string' || !scope.companyId.trim() || scope.companyId !== row.companyId ||
		typeof scope.identityId !== 'string' || !scope.identityId.trim() || scope.identityId !== row.identityId
	) return null;
	// A revocation can arrive while the previous billing snapshot is still in memory.
	if (scope.revoked === true || row.revoked === true) return 'revoked';
	if (scope.revoked !== false || row.revoked !== false) return null;
	return projectBilling(row);
}

function projectBilling(row: BillingTerms): Subscription | null {
	const { status, cadence, anchor, periodIndex, currency, priceMinor, failedPayments, pauseAfter } = row;
	if (!['draft', 'active', 'paused', 'cancelled'].includes(status) ||
		(cadence !== 'monthly' && cadence !== 'yearly') || !validDay(anchor) ||
		!Number.isSafeInteger(periodIndex) || periodIndex < 0 ||
		typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency) ||
		typeof priceMinor !== 'bigint' || priceMinor < 0n ||
		!Number.isSafeInteger(failedPayments) || failedPayments < 0 ||
		!Number.isSafeInteger(pauseAfter) || pauseAfter < 1 ||
		(status === 'draft' && (periodIndex !== 0 || failedPayments !== 0))
	) return null;

	const dates = period(anchor, cadence, periodIndex);
	if (!dates) return null;
	return {
		...dates, cadence, anchor, currency, priceMinor, failedPayments, pauseAfter,
		status: status === 'active' && failedPayments >= pauseAfter ? 'paused' : status
	};
}

// A preview can change the price date, but never the boundaries derived from the anchor.
function validCurrentPeriod(state: Subscription): boolean {
	const expected = projectBilling(state);
	return expected !== null && state.status === expected.status &&
		state.periodStart === expected.periodStart && state.periodEnd === expected.periodEnd &&
		(state.status !== 'draft' || state.priceSince === state.periodStart) &&
		validDay(state.priceSince) && state.priceSince >= state.periodStart && state.priceSince <= state.periodEnd;
}

export function dunningHold(state: Subscription): boolean {
	return state.failedPayments >= state.pauseAfter;
}

/** Payment recovery clears the hold. Resumption always takes a separate explicit action. */
export function transition(state: Subscription, action: LifecycleAction): Subscription | null {
	const { status, anchor, cadence, periodIndex, failedPayments, pauseAfter } = state;
	if (status === 'cancelled' || !validCurrentPeriod(state)) return null;
	if (action === 'cancel') return { ...state, status: 'cancelled' };
	if (status === 'draft') return action === 'activate' ? { ...state, status: 'active' } : null;
	if (action === 'settle' && failedPayments > 0) return { ...state, failedPayments: 0 };
	if (dunningHold(state)) return null;
	if (status === 'paused') return action === 'resume' ? { ...state, status: 'active' } : null;

	switch (action) {
		case 'pause':
			return { ...state, status: 'paused' };
		case 'fail':
			return {
				...state, failedPayments: failedPayments + 1,
				status: failedPayments + 1 >= pauseAfter ? 'paused' : 'active'
			};
		case 'renew': {
			const next = period(anchor, cadence, periodIndex + 1);
			return next ? { ...state, ...next } : null;
		}
		default:
			return null;
	}
}

export function validPrice(price: string): boolean {
	return typeof price === 'string' && /^(0|[1-9]\d*)$/.test(price);
}

/**
 * Price difference for [effectiveOn, periodEnd). The renewal boundary costs zero
 * this period. Round once to the nearest minor unit, ties away from zero.
 */
export function prorate(state: Subscription, price: string, effectiveOn: string): Proration | null {
	if (state.status !== 'active' || !validCurrentPeriod(state) || !validPrice(price) ||
		!validDay(effectiveOn) || effectiveOn < state.priceSince || effectiveOn > state.periodEnd
	) return null;

	const priceMinor = BigInt(price);
	const end = Date.parse(state.periodEnd);
	const totalDays = (end - Date.parse(state.periodStart)) / 86_400_000;
	const remainingDays = (end - Date.parse(effectiveOn)) / 86_400_000;
	const numerator = (priceMinor - state.priceMinor) * BigInt(remainingDays);
	const denominator = BigInt(totalDays);
	const sign = numerator < 0n ? -1n : 1n;
	const adjustmentMinor = (numerator + sign * (denominator / 2n)) / denominator;
	return { priceMinor, effectiveOn, remainingDays, totalDays, adjustmentMinor };
}

export function previewPriceChange(
	state: Subscription, price: string, effectiveOn: string
): PriceChange | null {
	const proration = prorate(state, price, effectiveOn);
	if (!proration) return null;
	return {
		action: 'changePrice',
		next: {
			...state, priceMinor: proration.priceMinor,
			priceSince: proration.priceMinor === state.priceMinor ? state.priceSince : effectiveOn
		},
		proration
	};
}
