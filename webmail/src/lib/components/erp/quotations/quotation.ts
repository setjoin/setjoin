import { SvelteDate, SvelteSet } from 'svelte/reactivity';
import type { ApprovalRequest } from '$lib/types/approvals';

export interface PriceList {
	readonly id: string;
	readonly name: string;
	readonly companyId: string;
	readonly currency: string;
	readonly validFrom: string;
	readonly validUntil: string;
	readonly taxMode: 'inclusive' | 'exclusive';
	readonly products: readonly {
		readonly sku: string;
		readonly name: string;
		readonly taxBps: number;
		/** Ascending breaks, starting with a single unit. */
		readonly prices: readonly { minQuantity: bigint; unitMinor: bigint }[];
	}[];
}

/** Live session context supplied independently of the quotation snapshot. */
export interface QuotationAccess {
	readonly activeCompanyId: string;
	readonly actorUserId: number;
	readonly canQuote: boolean;
	readonly revoked: boolean;
}

/** Prices and the discount limit belong to this company and salesperson. */
export interface Quotation {
	readonly companyId: string;
	readonly actorUserId: number;
	readonly quotationId: string;
	readonly revision: number;
	readonly customerId: string;
	readonly currency: string;
	readonly asOf: string;
	readonly validUntil: string;
	readonly maxDiscountBps: number;
	readonly priceLists: readonly PriceList[];
}

export interface DraftLine {
	sku: string;
	quantity: string;
	discountPercent: string;
}

/** Host projection of the current native Approvals request for these exact terms.
 * The comparison key is neither a credential nor proof of authorization. */
export type DiscountApproval = Pick<ApprovalRequest,
	'id' | 'status' | 'requesterUserId' | 'approverKind' | 'approverRef' | 'decidedByUserId'
> & { termsKey: string };

interface Amounts {
	listMinor: bigint;
	discountMinor: bigint;
	netMinor: bigint;
	taxMinor: bigint;
	grossMinor: bigint;
}

export interface PricedLine extends Amounts {
	sku: string;
	quantity: bigint;
	unitMinor: bigint;
	discountBps: number;
	taxBps: number;
}

export interface DiscountRequest {
	quotationId: string;
	revision: number;
	priceListId: string;
	currency: string;
	termsKey: string;
	lines: readonly PricedLine[];
	totals: Amounts;
}

type Issue = 'disabled' | 'unavailable' | 'quotation' | 'priceList' | 'empty' | 'product' | 'quantity' | 'discount';
type Gate = 'withinLimit' | 'required' | 'pending' | 'applied' | 'denied';

export type QuotationResult =
	| { ok: false; canProceed: false; issue: Issue; line?: number }
	| { ok: true; canProceed: boolean; gate: Gate; calculation: DiscountRequest };

function invalid(issue: Issue, line?: number): QuotationResult {
	return { ok: false, canProceed: false, issue, line };
}

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function validId(value: number | undefined): value is number {
	return typeof value === 'number' && Number.isSafeInteger(value) && value > 0;
}

export function hasQuotationAccess(quote: Quotation, access?: QuotationAccess): access is QuotationAccess {
	return access?.canQuote === true && access.revoked === false
		&& present(access.activeCompanyId) && access.activeCompanyId === quote?.companyId
		&& validId(access.actorUserId) && access.actorUserId === quote.actorUserId;
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === value;
}

function rate(bps: number): boolean {
	return Number.isInteger(bps) && bps >= 0 && bps <= 10_000;
}

export function validQuote(quote: Quotation): boolean {
	return present(quote.quotationId) && present(quote.customerId)
		&& Number.isSafeInteger(quote.revision) && quote.revision > 0
		&& typeof quote.currency === 'string' && /^[A-Z]{3}$/.test(quote.currency)
		&& day(quote.asOf) && day(quote.validUntil) && quote.asOf <= quote.validUntil
		&& rate(quote.maxDiscountBps) && Array.isArray(quote.priceLists);
}

function validProducts(products: PriceList['products']): boolean {
	if (!Array.isArray(products) || !products.length) return false;
	for (const product of products) {
		if (!validProduct(product)) return false;
	}
	return new SvelteSet(products.map(product => product.sku)).size === products.length;
}

function validProduct(product: PriceList['products'][number]): boolean {
	if (!product || !present(product.sku) || !present(product.name) || !rate(product.taxBps)
		|| !Array.isArray(product.prices) || product.prices[0]?.minQuantity !== 1n) return false;
	let previous = 0n;
	for (const tier of product.prices) {
		if (!tier || typeof tier.minQuantity !== 'bigint' || tier.minQuantity <= previous
			|| typeof tier.unitMinor !== 'bigint' || tier.unitMinor < 0n) return false;
		previous = tier.minQuantity;
	}
	return true;
}

/** Never offer prices from another company, currency or effective period. */
export function availableLists(quote: Quotation, access?: QuotationAccess): readonly PriceList[] {
	if (!hasQuotationAccess(quote, access) || !validQuote(quote)) return [];
	const lists = quote.priceLists.filter(list => list && list.companyId === access.activeCompanyId
		&& list.currency === quote.currency && present(list.id) && present(list.name)
		&& day(list.validFrom) && day(list.validUntil)
		&& list.validFrom <= quote.asOf && quote.asOf <= list.validUntil
		&& (list.taxMode === 'exclusive' || list.taxMode === 'inclusive')
		&& validProducts(list.products));
	return new SvelteSet(lists.map(list => list.id)).size === lists.length ? lists : [];
}

function parseDiscount(value: string): number | null {
	const parts = typeof value === 'string' && /^(\d{1,3})(?:[.,](\d{1,2}))?$/.exec(value);
	if (!parts) return null;
	const bps = Number(parts[1]) * 100 + Number((parts[2] ?? '').padEnd(2, '0'));
	return rate(bps) ? bps : null;
}

function halfUp(numerator: bigint, denominator: bigint): bigint {
	return (numerator + denominator / 2n) / denominator;
}

function priceLine(product: PriceList['products'][number], quantity: bigint,
	discountBps: number, mode: PriceList['taxMode']): PricedLine {
	let unitMinor = product.prices[0].unitMinor;
	for (const tier of product.prices) {
		if (tier.minQuantity > quantity) break;
		unitMinor = tier.unitMinor;
	}

	// Round the discount once per extended line, then tax. For included tax
	// the net is the remainder so the discounted list amount is always preserved.
	const listMinor = quantity * unitMinor;
	const discountMinor = halfUp(listMinor * BigInt(discountBps), 10_000n);
	const discounted = listMinor - discountMinor;
	const tax = BigInt(product.taxBps);
	const taxMinor = halfUp(discounted * tax, mode === 'inclusive' ? 10_000n + tax : 10_000n);
	const netMinor = mode === 'inclusive' ? discounted - taxMinor : discounted;
	return {
		sku: product.sku, quantity, unitMinor, discountBps, taxBps: product.taxBps,
		listMinor, discountMinor, netMinor, taxMinor, grossMinor: netMinor + taxMinor
	};
}

export function discountGate(approval: DiscountApproval | undefined, termsKey: string, actorUserId: number): Gate {
	if (!approval || approval.termsKey !== termsKey || !validId(approval.id)
		|| approval.requesterUserId !== actorUserId || !validId(approval.approverRef)
		|| (approval.approverKind !== 'user' && approval.approverKind !== 'role_group')
		|| (approval.approverKind === 'user' && approval.approverRef === actorUserId)) return 'required';

	// Native Approvals verifies group membership. A group reference is not a user ID.
	if (approval.status !== 'pending' && (!validId(approval.decidedByUserId)
		|| approval.decidedByUserId === actorUserId
		|| (approval.approverKind === 'user' && approval.decidedByUserId !== approval.approverRef))) {
		return 'required';
	}
	switch (approval.status) {
		case 'applied': return 'applied';
		case 'approved':
		case 'pending': return 'pending';
		case 'denied': return 'denied';
		default: return 'required';
	}
}

/** Preview only. The native reducer must reprice and check live authority on use. */
export function validateQuotation(input: {
	enabled?: boolean;
	access?: QuotationAccess;
	quote: Quotation;
	priceListId: string;
	lines: readonly DraftLine[];
	approval?: DiscountApproval;
}): QuotationResult {
	if (input.enabled !== true) return invalid('disabled');
	const { access, quote, priceListId, lines, approval } = input;
	if (!hasQuotationAccess(quote, access)) return invalid('unavailable');
	if (!validQuote(quote)) return invalid('quotation');
	const list = availableLists(quote, access).find(item => item.id === priceListId);
	if (!list) return invalid('priceList');
	if (!Array.isArray(lines) || !lines.length) return invalid('empty');

	const priced: PricedLine[] = [];
	const totals: Amounts = { listMinor: 0n, discountMinor: 0n, netMinor: 0n, taxMinor: 0n, grossMinor: 0n };
	for (const [index, line] of lines.entries()) {
		const product = list.products.find(item => item.sku === line?.sku);
		if (!product) return invalid('product', index);
		if (typeof line.quantity !== 'string' || !/^[1-9]\d{0,17}$/.test(line.quantity)) {
			return invalid('quantity', index);
		}
		const discount = parseDiscount(line.discountPercent);
		if (discount === null) return invalid('discount', index);
		const amounts = priceLine(product, BigInt(line.quantity), discount, list.taxMode);
		priced.push(amounts);
		totals.listMinor += amounts.listMinor;
		totals.discountMinor += amounts.discountMinor;
		totals.netMinor += amounts.netMinor;
		totals.taxMinor += amounts.taxMinor;
		totals.grossMinor += amounts.grossMinor;
	}

	const { companyId, quotationId, revision, customerId, currency, asOf, validUntil, maxDiscountBps } = quote;
	const termsKey = JSON.stringify([
		companyId, access.actorUserId, quotationId, revision, customerId, currency, asOf, validUntil, maxDiscountBps,
		priceListId, list.taxMode, priced.map(line => [
			line.sku, String(line.quantity), String(line.unitMinor), line.taxBps, line.discountBps
		])
	]);
	const gate = priced.some(line => line.discountBps > maxDiscountBps)
		? discountGate(approval, termsKey, access.actorUserId) : 'withinLimit';
	return {
		ok: true, gate, canProceed: gate === 'withinLimit' || gate === 'applied',
		calculation: { quotationId, revision, priceListId, currency, termsKey, lines: priced, totals }
	};
}
