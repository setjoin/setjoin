import { SvelteDate, SvelteMap } from 'svelte/reactivity';

/** One consolidated quantity per PO line, in the same base unit on all documents. */
type Line = Readonly<{ lineId: string; quantity: number }>;
type PricedLine = Line & Readonly<{ unitPriceMinor: number }>;

type Document<T extends Line> = Readonly<{
	id: string;
	vendorId: string;
	lines: readonly T[];
}>;

/** A revoked snapshot needs no company or document metadata. */
export type ThreeWayMatchInput = Readonly<{ revoked: true }> | Readonly<{
	revoked: false;
	companyId: string;
	purchaseOrder: Document<PricedLine> & { readonly currency: string };
	receipt: Document<Line> & { readonly orderId: string };
	vendorBill: Document<PricedLine> & {
		readonly orderId: string;
		readonly currency: string;
		/** ISO calendar date (YYYY-MM-DD). */
		readonly issuedOn: string;
	};
	/** Symmetric unit-price limit in basis points of the PO price. */
	toleranceBps: number;
}>;

export type LineResult = 'matched' | 'quantity' | 'price' | 'both';
export type MatchResult = LineResult | 'unavailable' | 'invalid' | 'documents' | 'lines' | 'tolerance';

type Comparison = {
	lineId: string;
	ordered: number;
	received: number;
	billed: number;
	orderPrice: number;
	billPrice: number;
	result: LineResult;
};

export interface ThreeWayMatchResult {
	result: MatchResult;
	canRelease: boolean;
	rows: Comparison[];
}

function blocked(result: Exclude<MatchResult, LineResult>): ThreeWayMatchResult {
	return { result, canRelease: false, rows: [] };
}

function identifier(value: string): boolean {
	if (typeof value !== 'string' ||
		/[\p{Cc}\p{Cs}\p{Zl}\p{Zp}\p{Bidi_Control}\u2800]/u.test(value) ||
		/^\p{Cf}|\p{Cf}$/u.test(value)) return false;
	const visible = value.replace(/[\p{Cf}\p{Default_Ignorable_Code_Point}]/gu, '');
	return visible.length > 0 && visible.trim() === visible;
}

function calendarDate(value: string): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new SvelteDate(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function hasOwnFields<T extends object>(value: T, ...fields: (keyof T)[]): boolean {
	return fields.every(field => Object.hasOwn(value, field));
}

function indexLines<T extends Line>(lines: readonly T[]): SvelteMap<string, T> | null {
	if (!Array.isArray(lines) || !lines.length) return null;
	const index = new SvelteMap<string, T>();
	for (let i = 0; i < lines.length; i++) {
		if (!Object.hasOwn(lines, i)) return null;
		const line = lines[i];
		if (!line || !hasOwnFields(line, 'lineId', 'quantity') ||
			!identifier(line.lineId) || index.has(line.lineId) || !positive(line.quantity)) {
			return null;
		}
		index.set(line.lineId, line);
	}
	return index;
}

function outcome(quantityMismatch: boolean, priceMismatch: boolean): LineResult {
	if (quantityMismatch) return priceMismatch ? 'both' : 'quantity';
	return priceMismatch ? 'price' : 'matched';
}

/** Local eligibility only. The payment authority must independently verify the current documents. */
export function validateThreeWayMatch(
	input?: ThreeWayMatchInput | null,
	activeCompanyId?: string | null
): ThreeWayMatchResult {
	if (!activeCompanyId || !identifier(activeCompanyId) ||
		!input || !Object.hasOwn(input, 'revoked') || input.revoked !== false ||
		!Object.hasOwn(input, 'companyId') || input.companyId !== activeCompanyId) return blocked('unavailable');

	if (!hasOwnFields(input, 'purchaseOrder', 'receipt', 'vendorBill')) return blocked('invalid');
	const { purchaseOrder: order, receipt, vendorBill: bill } = input;
	if (!order || !receipt || !bill ||
		!hasOwnFields(order, 'id', 'vendorId', 'currency') || !Object.hasOwn(receipt, 'id') ||
		!hasOwnFields(bill, 'id', 'issuedOn') ||
		![order.id, receipt.id, bill.id, order.vendorId].every(identifier) ||
		typeof order.currency !== 'string' || !/^[A-Z]{3}$/.test(order.currency) ||
		// ISO 4217 reserves these for no currency and testing, respectively.
		order.currency === 'XXX' || order.currency === 'XTS' ||
		!calendarDate(bill.issuedOn)) return blocked('invalid');

	if (!hasOwnFields(receipt, 'orderId', 'vendorId') || !hasOwnFields(bill, 'orderId', 'vendorId', 'currency') ||
		receipt.orderId !== order.id || bill.orderId !== order.id ||
		receipt.vendorId !== order.vendorId || bill.vendorId !== order.vendorId ||
		bill.currency !== order.currency) return blocked('documents');

	if (!Object.hasOwn(input, 'toleranceBps')) return blocked('tolerance');
	const { toleranceBps } = input;
	if (!Number.isSafeInteger(toleranceBps) || toleranceBps < 0 || toleranceBps > 10_000) {
		return blocked('tolerance');
	}

	if (![order, receipt, bill].every(doc => Object.hasOwn(doc, 'lines'))) return blocked('lines');
	const ordered = indexLines(order.lines);
	const received = indexLines(receipt.lines);
	const billed = indexLines(bill.lines);
	if (!ordered || !received || !billed ||
		ordered.size !== received.size || ordered.size !== billed.size) return blocked('lines');

	const rows: Comparison[] = [];
	let quantityMismatch = false;
	let priceMismatch = false;
	for (const [lineId, po] of ordered) {
		const goods = received.get(lineId);
		const invoice = billed.get(lineId);
		if (!goods || !invoice) return blocked('lines');

		if (!Object.hasOwn(po, 'unitPriceMinor') || !Object.hasOwn(invoice, 'unitPriceMinor')) return blocked('invalid');
		const orderPrice = po.unitPriceMinor;
		const billPrice = invoice.unitPriceMinor;
		if (!positive(orderPrice) || !positive(billPrice)) return blocked('invalid');

		const wrongQuantity = po.quantity !== goods.quantity || po.quantity !== invoice.quantity;
		// Compare before rounding. Even safe minor-unit prices can overflow Number when scaled.
		const difference = BigInt(Math.abs(billPrice - orderPrice));
		const wrongPrice = difference * 10_000n > BigInt(orderPrice) * BigInt(toleranceBps);
		quantityMismatch ||= wrongQuantity;
		priceMismatch ||= wrongPrice;
		rows.push({
			lineId, ordered: po.quantity, received: goods.quantity, billed: invoice.quantity,
			orderPrice, billPrice, result: outcome(wrongQuantity, wrongPrice)
		});
	}

	const result = outcome(quantityMismatch, priceMismatch);
	return { result, canRelease: result === 'matched', rows };
}
