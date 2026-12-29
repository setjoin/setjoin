import { SvelteDate, SvelteSet } from 'svelte/reactivity';

interface CompanyScope {
	readonly tenantId: string;
	readonly companyId: string;
	readonly revoked: boolean;
}

/** Session-derived capabilities for the active company. Never read these from a draft. */
export interface SalesAccess extends CompanyScope {
	/** Supply authIdentity and authGeneration from the same session as the grant. */
	readonly identityKey: string;
	readonly sessionGeneration: number;
	readonly canConfirm: boolean;
	readonly canConfirmBelowCost?: boolean;
}

export interface SalesOrderLine {
	readonly lineId: string;
	readonly quantity: number;
	/** Net of discounts, excluding tax. Both amounts use the order currency's minor units. */
	readonly unitPriceMinor: number;
	readonly unitCostMinor: number;
}

export interface SalesOrder extends CompanyScope {
	readonly orderId: string;
	readonly status: 'draft' | 'confirmed' | 'cancelled';
	readonly currency: string;
	readonly lines: readonly SalesOrderLine[];
}

export interface FulfillmentLink extends CompanyScope {
	readonly orderId: string;
	readonly deliveryId: string;
	readonly deliveryDate: string;
	readonly invoiceId?: string;
}

export interface SalesOrderInput {
	enabled?: boolean;
	access?: SalesAccess;
	order?: SalesOrder;
	fulfillment?: FulfillmentLink;
}

/** Local intent only. The reducer must recheck scope, prices, links and authority. */
export type ConfirmationRequest = Pick<FulfillmentLink, 'orderId' | 'deliveryId' | 'invoiceId'>;

function validId(value: string): boolean {
	return typeof value === 'string' && value.trim() === value &&
		/[^\s\p{Default_Ignorable_Code_Point}]/u.test(value) &&
		!/[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}]/u.test(value);
}

function inScope(access: SalesAccess, record: CompanyScope): boolean {
	return record.tenantId === access.tenantId && record.companyId === access.companyId;
}

function validDate(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	const date = new SvelteDate(day + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function blocked(state: 'off' | 'unavailable' | 'notDraft' | 'unlinked' | 'invalid') {
	return { state, review: null, request: null };
}

/** A profitable line cannot offset a loss on another line for the cost-floor check. */
export function validateSalesOrder({ enabled, access, order, fulfillment }: SalesOrderInput) {
	if (enabled !== true) return blocked('off');
	if (
		access?.canConfirm !== true || access.revoked !== false ||
		!validId(access.tenantId) || !validId(access.companyId) || !validId(access.identityKey) ||
		!Number.isSafeInteger(access.sessionGeneration) || access.sessionGeneration < 0 ||
		!order || order.revoked !== false || !inScope(access, order) || !validId(order.orderId)
	) return blocked('unavailable');
	const linked = !!fulfillment && inScope(access, fulfillment) && fulfillment.orderId === order.orderId;
	if (linked && fulfillment.revoked !== false) return blocked('unavailable');
	if (order.status !== 'draft') return blocked('notDraft');
	if (
		!linked || !validId(fulfillment.deliveryId) || !validDate(fulfillment.deliveryDate) ||
		(fulfillment.invoiceId !== undefined && !validId(fulfillment.invoiceId))
	) return blocked('unlinked');

	if (
		typeof order.currency !== 'string' || !/^[A-Z]{3}$/.test(order.currency) ||
		!Array.isArray(order.lines) || order.lines.length === 0
	) return blocked('invalid');

	const seen = new SvelteSet<string>();
	const belowCostLines: string[] = [];
	let revenueMinor = 0n;
	let costMinor = 0n;
	for (const line of order.lines) {
		if (
			!line || !validId(line.lineId) || seen.has(line.lineId) ||
			!Number.isSafeInteger(line.quantity) || line.quantity <= 0 ||
			!Number.isSafeInteger(line.unitPriceMinor) || line.unitPriceMinor < 0 ||
			!Number.isSafeInteger(line.unitCostMinor) || line.unitCostMinor < 0
		) return blocked('invalid');

		seen.add(line.lineId);
		const quantity = BigInt(line.quantity);
		const price = BigInt(line.unitPriceMinor);
		const cost = BigInt(line.unitCostMinor);
		revenueMinor += quantity * price;
		costMinor += quantity * cost;
		if (price < cost) belowCostLines.push(line.lineId);
	}

	const { orderId, deliveryId, deliveryDate, invoiceId } = fulfillment;
	const review = {
		orderId, deliveryId, deliveryDate, invoiceId, currency: order.currency,
		revenueMinor, costMinor, marginMinor: revenueMinor - costMinor, belowCostLines
	};
	if (belowCostLines.length && access.canConfirmBelowCost !== true) {
		return { state: 'belowCost', review, request: null } as const;
	}
	const request: ConfirmationRequest = invoiceId
		? { orderId, deliveryId, invoiceId }
		: { orderId, deliveryId };
	return { state: belowCostLines.length ? 'override' : 'ready', review, request } as const;
}
