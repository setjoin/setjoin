import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { createV032TradeClient, type V032TradeRoutes } from '$lib/api/erp/v032Trade';
import { validatePurchaseOrder, type PurchaseOrderInput } from '../purchase-orders/purchaseOrder';
import { validateThreeWayMatch, type ThreeWayMatchInput } from '../three-way-match/threeWayMatch';
import {
	prepareVendorBills, validateVendorBill, type VendorBillContext, type VendorBillDraft
} from '../vendor-bills/vendorBills';
import { validateVendorPaymentRun, type VendorPaymentRun } from '../vendor-payments/vendorPaymentRun';
import { validateVendorRfq } from '../vendor-rfq/vendorRfq';
import { bid, scope, snapshot, vendor } from '../vendor-rfq/vendorRfq.fixtures';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

// The host supplies routes. Only the transport is simulated here.
const routes = {
	erp_warehouse_create: '/api/fixtures/warehouse',
	erp_product_create: '/api/fixtures/product',
	erp_lot_create: '/api/fixtures/lot',
	erp_sales_order_create: '/api/fixtures/sale',
	erp_sales_order_confirm: '/api/fixtures/confirm',
	erp_purchase_order_create: '/api/fixtures/purchase',
	erp_purchase_order_approve: '/api/fixtures/approve',
	erp_stock_move_post: '/api/fixtures/move',
	erp_vendor_bill_three_way_match: '/api/fixtures/match'
} satisfies V032TradeRoutes;
const trade = createV032TradeClient(routes);
const send = vi.mocked(httpRequest);
const company = { tenantId: '17', companyId: '9007199254740993' };
const session = { ...scope, ...company };
const access = { activeCompanyId: company.companyId, identityId: session.identityId, revoked: false };
const options = (idempotencyKey: string) => ({ enabled: true, idempotencyKey, stillCurrent: () => true });

beforeEach(() => {
	send.mockReset();
});

function purchase(amount = '120,00') {
	const request = {
		...snapshot([
			vendor({ ...session, id: '41', bid: { ...bid, revision: 2, unitPriceMinor: 900n } }),
			vendor({ ...session, id: '42', name: 'Foundry', bid: { ...bid, unitPriceMinor: 1200n } })
		]),
		...session
	};
	const quote = validateVendorRfq(session, request);
	if (!quote || quote.revoked) throw new Error('Expected an accessible RFQ');
	const row = quote.rows.find(entry => entry.bidStatus === 'current');
	if (!row || row.bidMinor === null || row.totalMinor === null) throw new Error('Missing current bid');
	const cents = row.totalMinor.toString();
	const order = {
		enabled: true, activeCompanyId: company.companyId, authenticatedUserId: 20, revoked: false,
		total: `${cents.slice(0, -2)}.${cents.slice(-2)}`,
		policy: {
			companyId: company.companyId, requesterUserId: 20, asOfMs: Date.parse(quote.asOf),
			currency: 'EUR', budgetCapMinor: 12_000n,
			tiers: [
				{ upToMinor: 11_999n, approverUserId: 21, approverName: 'Alex' },
				{ upToMinor: 12_000n, approverUserId: 22, approverName: 'Blair' }
			]
		}
	} satisfies PurchaseOrderInput;
	const context: VendorBillContext = {
		companyId: company.companyId, identityId: session.identityId, vendorId: row.id,
		vendorName: row.name, currency: quote.currency, existing: [],
		voucher: { id: 73, sha256: 'Ab09'.repeat(16) }
	};
	const draft: VendorBillDraft = {
		kind: 'bill', invoiceNumber: ' INV-42 ', originalInvoice: '', issueDate: '2026-05-06', amount
	};
	const archive = prepareVendorBills(context, access);
	const bill = validateVendorBill(archive, draft);
	if (!archive || bill.issue !== null) throw new Error('Expected a pinned vendor bill');
	const { reference } = bill;
	const totalMinor = BigInt(reference.amount.replace('.', ''));
	const po = {
		...company, poNumber: 'PO-42', partyId: row.id, currencyCode: quote.currency, totalMinor: row.totalMinor
	};
	const line = { lineId: quote.sku, quantity: quote.quantity, unitPriceMinor: Number(row.bidMinor) };

	function documents(poId: string, receiptId: string, received = line.quantity) {
		const invoice = { ...line, unitPriceMinor: Number(totalMinor) / line.quantity };
		return {
			companyId: reference.companyId, revoked: false, toleranceBps: 25,
			purchaseOrder: { id: poId, vendorId: po.partyId, currency: po.currencyCode, lines: [line] },
			receipt: {
				id: receiptId, orderId: poId, vendorId: po.partyId,
				lines: [{ lineId: line.lineId, quantity: received }]
			},
			vendorBill: {
				id: reference.invoiceNumber, orderId: poId, vendorId: reference.vendorId,
				currency: reference.currency, issuedOn: reference.issueDate, lines: [invoice]
			}
		} satisfies ThreeWayMatchInput;
	}

	const matchRequest = (poId: string) => ({
		...company, poId, invoiceNumber: reference.invoiceNumber, partyId: reference.vendorId,
		currencyCode: reference.currency, totalMinor, qtyMilli: line.quantity * 1000
	});
	return { request, quote, order, po, line, context, archive, draft, reference, documents, matchRequest };
}

function expectPost(index: number, path: string, key: string, fields: object) {
	expect(send).toHaveBeenNthCalledWith(index, path, expect.objectContaining({
		method: 'POST', cache: 'no-store',
		headers: {
			'Content-Type': 'application/json', 'X-Tenant-Id': '17',
			'X-Company-Id': '9007199254740993', 'Idempotency-Key': key
		},
		body: JSON.stringify({ ...company, ...fields })
	}));
}

describe('Purchasing from RFQ to three-way match and DriveSet voucher (#1945-#1949)', () => {
	it('uses the current bid, routes the exact cap and carries the approved PO through receipt and billing', async () => {
		const { quote, order, po, line, documents, context, reference, matchRequest } = purchase();
		expect(quote.rows).toMatchObject([
			{ id: '41', bidStatus: 'superseded', totalMinor: null },
			{ id: '42', bidStatus: 'current', deltaMinor: -50n, totalMinor: 12_000n }
		]);
		expect(validatePurchaseOrder(order)).toMatchObject({
			status: 'approvals', remainingMinor: 0n, target: { approverKind: 'user', approverRef: 22 }
		});
		send.mockResolvedValueOnce(Response.json('9007199254740995'))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(Response.json('81'))
			.mockResolvedValueOnce(Response.json('91'));
		const poId = await trade.purchaseOrderCreate(po, options('create-42'));
		await expect(trade.purchaseOrderApprove({ ...company, poId }, options('approve-42')))
			.resolves.toBeUndefined();
		const receiptId = await trade.stockMovePost({
			...company, productId: '12', warehouseId: '8', lotId: null, moveKind: 'receipt',
			qtyMilli: line.quantity * 1000, unitCostMinor: line.unitPriceMinor, referenceKey: 'GR-42', poId
		}, options('receive-42'));
		expect(receiptId).toBe('81');
		expect(validateThreeWayMatch(documents(poId, receiptId), company.companyId)).toStrictEqual({
			result: 'matched', canRelease: true,
			rows: [{
				lineId: 'P-12', ordered: 10, received: 10, billed: 10,
				orderPrice: 1200, billPrice: 1200, result: 'matched'
			}]
		});
		expect(reference).toMatchObject({
			invoiceNumber: 'INV-42', amount: '120.00', voucher: { id: 73, sha256: 'ab09'.repeat(16) }
		});
		const billId = await trade.vendorBillThreeWayMatch(matchRequest(poId), options('bill-42'));
		expect(billId).toBe('91');
		expect(send).toHaveBeenCalledTimes(4);
		expectPost(1, routes.erp_purchase_order_create, 'create-42', {
			poNumber: 'PO-42', partyId: '42', currencyCode: 'EUR', totalMinor: 12_000
		});
		expectPost(2, routes.erp_purchase_order_approve, 'approve-42', { poId: '9007199254740995' });
		expectPost(3, routes.erp_stock_move_post, 'receive-42', {
			productId: '12', warehouseId: '8', lotId: null, moveKind: 'receipt', qtyMilli: 10_000,
			unitCostMinor: 1200, referenceKey: 'GR-42', poId: '9007199254740995'
		});
		expectPost(4, routes.erp_vendor_bill_three_way_match, 'bill-42', {
			poId: '9007199254740995', invoiceNumber: 'INV-42', partyId: '42',
			currencyCode: 'EUR', totalMinor: 12_000, qtyMilli: 10_000
		});

		const run: VendorPaymentRun = {
			companyId: reference.companyId, identityId: session.identityId, capabilityVersion: 'payments-1',
			revoked: false, runId: 'PAY-42', paymentDate: '2026-05-08', currency: reference.currency,
			preparerId: 'maker', releaserId: 'checker', declaredTotalMinor: po.totalMinor.toString(),
			payments: [{
				invoiceId: billId, vendorName: context.vendorName, currency: reference.currency,
				amountMinor: reference.amount.replace('.', '')
			}]
		};
		expect(validateVendorPaymentRun(run)).toMatchObject({ issues: [], preview: { totalMinor: 12_000n } });
		expect(validateVendorPaymentRun({ ...run, releaserId: run.preparerId }).issues).toEqual(['sameActor']);
	});

	it('rejects self-approval at the selected tier and a one-cent budget overrun', () => {
		const { order } = purchase();
		expect(validatePurchaseOrder({
			...order, authenticatedUserId: 22, policy: { ...order.policy, requesterUserId: 22 }
		})).toEqual({ status: 'selfApproval' });
		expect(validatePurchaseOrder({ ...order, total: '120.01' })).toEqual({ status: 'overBudget', excessMinor: 1n });
	});

	it.each([
		{ received: 9, amount: '120.00', result: 'quantity' },
		{ received: 10, amount: '120.40', result: 'price' },
		{ received: 9, amount: '120.40', result: 'both' }
	])('blocks release for $result discrepancies on a valid voucher', ({ received, amount, result }) => {
		const { documents } = purchase(amount);
		expect(validateThreeWayMatch(documents('51', '81', received), company.companyId)).toMatchObject({
			result, canRelease: false, rows: [{ ordered: 10, received, billed: 10, result }]
		});
	});

	it('surfaces an exact-total conflict even at the inclusive local price tolerance', async () => {
		const { documents, matchRequest } = purchase('120.30');
		expect(validateThreeWayMatch(documents('51', '81'), company.companyId)).toMatchObject({
			result: 'matched', canRelease: true, rows: [{ orderPrice: 1200, billPrice: 1203 }]
		});
		send.mockImplementationOnce(async (_, opts) => {
			if (!opts?.onError) throw new Error('Missing trade error handler');
			throw await opts.onError(Response.json({ code: 'BZ041', retryable: false }, { status: 409 }));
		});
		await expect(trade.vendorBillThreeWayMatch(matchRequest('51'), options('bill-42')))
			.rejects.toMatchObject({ name: 'TradeError', problem: { status: 409, code: 'BZ041', retryable: false } });
		expect(send).toHaveBeenCalledTimes(1);
		expectPost(1, routes.erp_vendor_bill_three_way_match, 'bill-42', {
			poId: '51', invoiceNumber: 'INV-42', partyId: '42', currencyCode: 'EUR', totalMinor: 12_030, qtyMilli: 10_000
		});
	});

	it.each([
		{ change: 'version', voucher: { id: 74, sha256: 'Ab09'.repeat(16) } },
		{ change: 'digest', voucher: { id: 73, sha256: 'cd'.repeat(32) } }
	])('discards an in-flight match when the DriveSet $change changes', async ({ voucher }) => {
		const { context, archive, reference, matchRequest } = purchase();
		const updated = prepareVendorBills({ ...context, voucher }, access);
		if (!updated) throw new Error('Expected a refreshed voucher');
		let current = archive;
		const response = Response.json('91');
		send.mockResolvedValueOnce(response);
		const pending = trade.vendorBillThreeWayMatch(matchRequest('51'), {
			...options('bill-42'), stillCurrent: () => current.key === archive.key
		});
		current = updated;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(send).toHaveBeenCalledTimes(1);
		expect(response.bodyUsed).toBe(false);
		expect(reference.voucher).toEqual({ id: 73, sha256: 'ab09'.repeat(16) });
	});

	it('keeps the invoice unique across versions and pins its debit note separately', () => {
		const { context, draft, reference } = purchase();
		const current = prepareVendorBills({
			...context, voucher: { id: 74, sha256: 'cd'.repeat(32) }, existing: [reference]
		}, access);
		expect(validateVendorBill(current, { ...draft, invoiceNumber: 'inv-42' })).toEqual({ issue: 'duplicate' });
		expect(validateVendorBill(current, {
			...draft, kind: 'debitNote', invoiceNumber: 'DN-42', originalInvoice: reference.invoiceNumber
		})).toMatchObject({
			issue: null, reference: { originalInvoice: 'INV-42', voucher: { id: 74, sha256: 'cd'.repeat(32) } }
		});
		expect(reference.voucher).toEqual({ id: 73, sha256: 'ab09'.repeat(16) });
	});

	it('withholds the RFQ, approval, match and archived bill after a company switch', () => {
		const { request, order, documents, context, draft } = purchase();
		const next = '9007199254740992';
		expect(validateVendorRfq({ ...session, companyId: next }, request)).toBeNull();
		expect(validatePurchaseOrder({ ...order, activeCompanyId: next })).toEqual({ status: 'revoked' });
		expect(validateThreeWayMatch(documents('51', '81'), next)).toEqual({
			result: 'unavailable', canRelease: false, rows: []
		});
		const switched = prepareVendorBills(context, { ...access, activeCompanyId: next });
		expect(validateVendorBill(switched, draft)).toEqual({ issue: 'unavailable' });
	});
});
