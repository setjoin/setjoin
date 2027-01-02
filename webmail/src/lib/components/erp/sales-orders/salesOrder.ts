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

function inScope(tenantId: string, companyId: string, record: CompanyScope): boolean {
	return record.tenantId === tenantId && record.companyId === companyId;
}

function validDate(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000')) return false;
	const date = new SvelteDate(day + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === day;
}

function blocked(state: 'off' | 'unavailable' | 'notDraft' | 'unlinked' | 'invalid') {
	return { result: { state, review: null, request: null }, confirmationKey: null };
}

export function validateSalesOrder(input: SalesOrderInput) {
	return reviewSalesOrder(input).result;
}

/** A profitable line cannot offset a loss on another line for the cost-floor check. */
export function reviewSalesOrder({ enabled, access, order, fulfillment }: SalesOrderInput) {
	if (enabled !== true) return blocked('off');
	if (access?.canConfirm !== true || access.revoked !== false) return blocked('unavailable');
	const { tenantId, companyId, identityKey, sessionGeneration } = access;
	if (
		!validId(tenantId) || !validId(companyId) || !validId(identityKey) ||
		!Number.isSafeInteger(sessionGeneration) || sessionGeneration < 0 ||
		!order || order.revoked !== false || !inScope(tenantId, companyId, order)
	) return blocked('unavailable');
	const { orderId } = order;
	if (!validId(orderId)) return blocked('unavailable');
	const linked = !!fulfillment && inScope(tenantId, companyId, fulfillment) && fulfillment.orderId === orderId;
	if (linked && fulfillment.revoked !== false) return blocked('unavailable');
	if (order.status !== 'draft') return blocked('notDraft');
	if (!linked) return blocked('unlinked');
	const { deliveryId, deliveryDate, invoiceId } = fulfillment;
	if (
		!validId(deliveryId) || !validDate(deliveryDate) ||
		(invoiceId !== undefined && !validId(invoiceId))
	) return blocked('unlinked');

	const { currency, lines } = order;
	const lineCount = Array.isArray(lines) ? lines.length : 0;
	if (
		typeof currency !== 'string' || !/^[A-Z]{3}$/.test(currency) ||
		!Number.isSafeInteger(lineCount) || lineCount <= 0
	) return blocked('invalid');

	const seen = new SvelteSet<string>();
	const lineRefs: SalesOrderLine[] = [];
	const checkedLines: [string, number, number, number][] = [];
	const belowCostLines: string[] = [];
	let revenueMinor = 0n;
	let costMinor = 0n;
	for (let index = 0; index < lineCount; index++) {
		const line = lines[index];
		if (!line) return blocked('invalid');
		const { lineId, quantity, unitPriceMinor, unitCostMinor } = line;
		if (
			!validId(lineId) || seen.has(lineId) ||
			!Number.isSafeInteger(quantity) || quantity <= 0 ||
			!Number.isSafeInteger(unitPriceMinor) || unitPriceMinor < 0 ||
			!Number.isSafeInteger(unitCostMinor) || unitCostMinor < 0
		) return blocked('invalid');

		seen.add(lineId);
		lineRefs.push(line);
		checkedLines.push([lineId, quantity, unitPriceMinor, unitCostMinor]);
		const units = BigInt(quantity);
		revenueMinor += units * BigInt(unitPriceMinor);
		costMinor += units * BigInt(unitCostMinor);
		if (unitPriceMinor < unitCostMinor) belowCostLines.push(lineId);
	}
	const canConfirmBelowCost = access.canConfirmBelowCost === true;
	if (lineRefs.some((line, index) => lines[index] !== line) || lines.length !== lineCount) {
		return blocked('invalid');
	}

	const review = {
		orderId, deliveryId, deliveryDate, invoiceId, currency,
		revenueMinor, costMinor, marginMinor: revenueMinor - costMinor, belowCostLines
	};
	if (belowCostLines.length && !canConfirmBelowCost) {
		return { result: { state: 'belowCost', review, request: null }, confirmationKey: null } as const;
	}
	const request: ConfirmationRequest = invoiceId
		? { orderId, deliveryId, invoiceId }
		: { orderId, deliveryId };
	// Bind the submission to the exact values reviewed, independent of presentation order.
	checkedLines.sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0);
	const confirmationKey = JSON.stringify([
		tenantId, companyId, identityKey, sessionGeneration, canConfirmBelowCost,
		orderId, deliveryId, deliveryDate, invoiceId, currency, checkedLines
	]);
	return { result: { state: belowCostLines.length ? 'override' : 'ready', review, request }, confirmationKey } as const;
}
