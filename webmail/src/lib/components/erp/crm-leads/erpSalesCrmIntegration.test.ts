import { assert, describe, expect, it } from 'vitest';
import { assertErpEnabled, buildCompanyHeaders, validateTenantId } from '$lib/api/erp/shared-types';
import {
	validateRefund, type CreditNote, type OriginalInvoice, type RefundSession
} from '../credit-notes/reconciliation';
import { validateCustomerInvoice, type CustomerInvoice } from '../customer-invoicing/customerInvoice';
import {
	validateQuotation, type DiscountApproval, type DiscountRequest, type QuotationAccess
} from '../quotations/quotation';
import { quote, standard } from '../quotations/quotation.fixture';
import {
	validateSalesOrder, type FulfillmentLink, type SalesAccess, type SalesOrder
} from '../sales-orders/salesOrder';
import { validatePipeline, validateStageChange, type CompanyScope, type PipelineRecord } from './pipeline';

const scope: CompanyScope = {
	tenantId: String(validateTenantId('9223372036854775807')),
	companyId: buildCompanyHeaders('9007199254740993')['X-Company-Id'],
	userId: 17, authGeneration: 3, capabilityGeneration: 2
};
const { tenantId, companyId, userId } = scope;
const lead = {
	...scope, access: 'active', id: 'lead-7', title: 'Paper supply', kind: 'lead', stage: 'new'
} satisfies PipelineRecord;
const quoteAccess: QuotationAccess = {
	activeCompanyId: companyId, actorUserId: userId, canQuote: true, revoked: false
};
const line = { sku: 'A', quantity: '11', discountPercent: '10' };
const proposal = {
	enabled: true, access: quoteAccess, priceListId: standard.id, lines: [line],
	quote: { ...quote, companyId, priceLists: [{ ...standard, companyId }] }
};
const salesAccess: SalesAccess = {
	tenantId, companyId, identityKey: String(userId), sessionGeneration: scope.authGeneration,
	canConfirm: true, revoked: false
};
const fulfillment: FulfillmentLink = {
	tenantId, companyId, revoked: false, orderId: 'SO-7', deliveryId: 'D-7',
	deliveryDate: '2026-12-15', invoiceId: 'INV-7'
};
const session: RefundSession = { tenantId, activeCompanyId: companyId, identityId: salesAccess.identityKey };
const billing = {
	terms: [{ days: 0, shareBps: 5000 }, { days: 30, shareBps: 5000 }],
	recipient: 'billing@example.test', taxId: 'TEST-7'
};

// These single-line fixtures have an exact discounted unit price excluding tax.
function draftOrder({ lines, currency }: DiscountRequest): SalesOrder {
	assert(lines.length === 1);
	const [priced] = lines;
	assert(priced.netMinor % priced.quantity === 0n);
	return {
		tenantId, companyId, revoked: false, orderId: fulfillment.orderId, status: 'draft', currency,
		lines: [{
			lineId: priced.sku, quantity: Number(priced.quantity),
			unitPriceMinor: Number(priced.netMinor / priced.quantity), unitCostMinor: 8_000
		}]
	};
}

describe('CRM and sales previews', () => {
	it('keeps a populated pipeline, quotation and order off without explicit enablement', () => {
		const priced = validateQuotation(proposal);
		assert(priced.ok && priced.canProceed);
		const order = draftOrder(priced.calculation);
		expect(() => assertErpEnabled()).toThrow('ERP is disabled');
		expect(validatePipeline({ scope, record: lead })).toEqual({ state: 'disabled' });
		expect(validateQuotation({ ...proposal, enabled: undefined })).toMatchObject({
			issue: 'disabled', canProceed: false
		});
		expect(validateSalesOrder({ access: salesAccess, order, fulfillment })).toEqual({
			state: 'off', review: null, request: null
		});
	});

	it('prices a qualified opportunity on the day of its linked Calendar follow-up', () => {
		const qualified = validateStageChange(lead.stage, 'qualified');
		assert(qualified.state === 'valid');
		const opportunity = { ...lead, kind: 'opportunity', stage: qualified.target } satisfies PipelineRecord;
		const preview = validatePipeline({
			enabled: true, scope, record: opportunity,
			followUp: {
				...scope, access: 'active', recordId: opportunity.id, calendarId: 'sales', eventId: 'call-7',
				title: 'Review terms', startsAt: '2026-12-31T23:30:00Z'
			}
		});
		assert(preview.state === 'ready' && preview.followUp.state === 'linked');
		expect(validateStageChange(preview.stage, 'proposal')).toEqual({ state: 'valid', target: 'proposal' });

		const asOf = preview.followUp.startsAt.slice(0, 10);
		const priced = validateQuotation({ ...proposal, quote: { ...proposal.quote, asOf } });
		expect(priced).toMatchObject({
			gate: 'withinLimit', canProceed: true,
			calculation: { lines: [{ unitMinor: 9_000n, quantity: 11n, discountBps: 1000 }] }
		});
	});

	it('uses net revenue for margin and reconciles every gross cent through installments and refunds', () => {
		const priced = validateQuotation(proposal);
		assert(priced.ok && priced.canProceed);
		const { totals } = priced.calculation;
		expect(totals).toMatchObject({ netMinor: 89_100n, taxMinor: 11_583n, grossMinor: 100_683n });
		const order = draftOrder(priced.calculation);
		const { state, review, request } = validateSalesOrder({
			enabled: true, access: salesAccess, order, fulfillment
		});
		expect(state).toBe('ready');
		expect(request).toStrictEqual({ orderId: 'SO-7', deliveryId: 'D-7', invoiceId: 'INV-7' });
		assert(review && request?.invoiceId && review.currency === 'CNY');
		expect(review.revenueMinor).toBe(totals.netMinor);
		expect(review.marginMinor).toBe(1_100n);

		const invoice: CustomerInvoice = {
			...billing, companyId: order.companyId, issueDate: review.deliveryDate, currency: review.currency,
			totalMinor: Number(review.revenueMinor + totals.taxMinor)
		};
		const { ready, schedule } = validateCustomerInvoice(invoice);
		assert(ready && schedule);
		expect(schedule).toEqual([
			{ dueDate: '2026-12-15', shareBps: 5000, amountMinor: 50_342 },
			{ dueDate: '2027-01-14', shareBps: 5000, amountMinor: 50_341 }
		]);
		const references = {
			tenantId, companyId: invoice.companyId, identityId: session.identityId, currency: invoice.currency
		};
		const original: OriginalInvoice = {
			...references, id: request.invoiceId, issuedOn: invoice.issueDate,
			totalMinor: BigInt(invoice.totalMinor), appliedMinor: 0n
		};
		const note: CreditNote = {
			...references, id: 'CN-7', originalInvoiceId: 'INV-7', receiptStatus: 'ready',
			amountMinor: schedule.reduce((sum, row) => sum + BigInt(row.amountMinor), 0n), refundedMinor: 0n
		};
		expect(note.amountMinor).toBe(totals.grossMinor);
		expect(validateRefund(session, original, { ...note, originalInvoiceId: request.orderId }, '503.42')).toBeNull();
		const first = validateRefund(session, original, note, '503,42');
		assert(first?.status === 'valid');
		expect(first.amountMinor).toBe(BigInt(schedule[0].amountMinor));
		expect(validateRefund(session, original, note, '503.42', first.nextPreviewMinor)).toMatchObject({
			status: 'overLimit', limitMinor: BigInt(schedule[1].amountMinor)
		});
		const last = validateRefund(session, original, note, '503.41', first.nextPreviewMinor);
		assert(last?.status === 'valid');
		expect(last.nextPreviewMinor).toBe(totals.grossMinor);
		expect(validateRefund(session, original, note, '0.01', last.nextPreviewMinor)?.status).toBe('exhausted');
	});

	it('blocks invoicing when tax pushes an exact order total beyond the invoice number range', () => {
		const priced = validateQuotation({ ...proposal, lines: [{ ...line, quantity: '1000000000001' }] });
		assert(priced.ok && priced.canProceed);
		const order = draftOrder(priced.calculation);
		const { review, request } = validateSalesOrder({ enabled: true, access: salesAccess, order, fulfillment });
		assert(request && review && review.currency === 'CNY');
		const { netMinor, taxMinor, grossMinor } = priced.calculation.totals;
		expect(review.revenueMinor).toBe(netMinor);
		expect(Number.isSafeInteger(Number(netMinor))).toBe(true);
		const totalMinor = Number(review.revenueMinor + taxMinor);
		expect(BigInt(totalMinor)).not.toBe(grossMinor);
		expect(validateCustomerInvoice({
			...billing, companyId, issueDate: review.deliveryDate, currency: review.currency, totalMinor
		})).toEqual({ ready: false, blockers: ['amount'], schedule: null });
	});

	it('requires separate below-cost authority even after the exact discount is applied', () => {
		const discounted = { ...proposal, lines: [{ ...line, discountPercent: '12' }] };
		const initial = validateQuotation(discounted);
		assert(initial.ok && !initial.canProceed && initial.gate === 'required');
		const approval: DiscountApproval = {
			id: 31, requesterUserId: userId, approverKind: 'user', approverRef: 22,
			decidedByUserId: 22, status: 'applied', termsKey: initial.calculation.termsKey
		};
		const applied = validateQuotation({ ...discounted, approval });
		assert(applied.ok && applied.canProceed && applied.gate === 'applied');
		const order = draftOrder(applied.calculation);
		const input = { enabled: true, access: salesAccess, order, fulfillment };
		expect(validateSalesOrder(input)).toMatchObject({
			state: 'belowCost', request: null, review: { belowCostLines: ['A'], marginMinor: -880n }
		});
		expect(validateSalesOrder({ ...input, access: { ...salesAccess, canConfirmBelowCost: true } }))
			.toMatchObject({ state: 'override', request: { invoiceId: fulfillment.invoiceId } });
	});

	it('rejects old snapshots after switching to an adjacent company beyond the safe integer range', () => {
		const activeCompanyId = buildCompanyHeaders('9007199254740992')['X-Company-Id'];
		expect(companyId).toBe('9007199254740993');
		const priced = validateQuotation(proposal);
		assert(priced.ok && priced.canProceed);
		const order = draftOrder(priced.calculation);
		expect(validatePipeline({ enabled: true, scope: { ...scope, companyId: activeCompanyId }, record: lead }))
			.toEqual({ state: 'unavailable' });
		expect(validateQuotation({ ...proposal, access: { ...quoteAccess, activeCompanyId } }))
			.toEqual({ ok: false, issue: 'unavailable', canProceed: false });
		expect(validateSalesOrder({
			enabled: true, access: { ...salesAccess, companyId: activeCompanyId }, order, fulfillment
		})).toEqual({ state: 'unavailable', review: null, request: null });
	});
});
