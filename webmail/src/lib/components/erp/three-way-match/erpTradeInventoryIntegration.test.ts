import { describe, expect, it } from 'vitest';
import { buildCompanyHeaders, validateTenantId } from '$lib/api/erp/shared-types';
import { validateInventoryValuation, type Movement } from '../inventory-valuation/inventoryValuation';
import { scopedLots, stockScope, type TrackedStock } from '../lot-expiry/lotExpiry';
import { validatePurchaseOrder, type PurchaseOrderInput } from '../purchase-orders/purchaseOrder';
import {
	validateSalesOrder, type ConfirmationRequest, type SalesOrderInput
} from '../sales-orders/salesOrder';
import {
	availableStock, postStockMove, type StockLedger, type StockMoveDraft
} from '../stock-moves/stockMoves';
import { validateThreeWayMatch, type ThreeWayMatchInput } from './threeWayMatch';

const companyId = buildCompanyHeaders('9007199254740993')['X-Company-Id'];
const identityId = 'buyer-20';
const scope = { companyId, tenantId: String(validateTenantId('17')), revoked: false };
const receiptDate = '2026-01-02';
const deliveryDate = '2026-01-03';
const purchase = {
	enabled: true, activeCompanyId: companyId, authenticatedUserId: 20, revoked: false,
	total: '100,00',
	policy: {
		companyId, requesterUserId: 20, asOfMs: Date.UTC(2026, 0, 1), currency: 'EUR',
		budgetCapMinor: 12_000n,
		tiers: [{ upToMinor: 12_000n, approverUserId: 21, approverName: 'Morgan' }]
	}
} satisfies PurchaseOrderInput;

const line = { lineId: 'PO-1-A', quantity: 8, unitPriceMinor: 1250 };
const purchaseOrder = {
	id: 'PO-1', vendorId: 'V-1', currency: purchase.policy.currency, lines: [line]
};
const receipt: StockMoveDraft = {
	reference: 'GR-1', kind: 'receipt', sku: 'P-1', quantity: '8', source: '', destination: 'A'
};

function receive(quantity = receipt.quantity) {
	const empty: StockLedger = { balances: [], moves: [] };
	const posted = postStockMove(empty, { ...receipt, quantity }, Date.parse(receiptDate));
	expect(posted.status).toBe('posted');
	const { ledger } = posted;
	const [move] = ledger.moves;
	const link = { orderId: purchaseOrder.id, vendorId: purchaseOrder.vendorId };
	const documents = {
		companyId, revoked: false, purchaseOrder, toleranceBps: 80,
		receipt: {
			...link, id: move.reference, lines: [{ lineId: line.lineId, quantity: move.quantity }]
		},
		vendorBill: {
			...link, id: 'B-1', currency: purchaseOrder.currency, issuedOn: receiptDate,
			lines: [{ ...line }]
		}
	} satisfies ThreeWayMatchInput;
	const lot: TrackedStock = {
		companyId, identityId, revoked: false, tracking: 'lot', number: 'LOT-1',
		available: availableStock(ledger, move.sku, move.destination), expiresOn: deliveryDate
	};
	const inbound: Movement = {
		date: receiptDate, kind: 'receipt', quantity: String(move.quantity),
		unitCostMinor: String(line.unitPriceMinor)
	};
	return { ledger, documents, lot, inbound };
}

function sale(quantity: number, unitCostMinor: number, unitPriceMinor = 1600) {
	return {
		enabled: true,
		access: { ...scope, identityKey: identityId, sessionGeneration: 1, canConfirm: true },
		order: {
			...scope, orderId: 'SO-1', status: 'draft', currency: purchaseOrder.currency,
			lines: [{ lineId: 'SO-1-A', quantity, unitCostMinor, unitPriceMinor }]
		},
		fulfillment: { ...scope, orderId: 'SO-1', deliveryId: 'DL-1', deliveryDate, invoiceId: 'INV-1' }
	} satisfies SalesOrderInput;
}

function deliveryDraft(request: ConfirmationRequest, quantity: number): StockMoveDraft {
	return {
		reference: request.deliveryId, kind: 'delivery', sku: receipt.sku,
		quantity: String(quantity), source: receipt.destination, destination: ''
	};
}

describe('ERP trade and inventory previews', () => {
	it('reconciles the budget, matched receipt, sales margin and remaining FIFO value', () => {
		const budget = validatePurchaseOrder(purchase);
		expect(budget).toStrictEqual({
			status: 'approvals', tier: purchase.policy.tiers[0], remainingMinor: 2000n,
			target: { approverKind: 'user', approverRef: 21 }
		});
		if (budget.status !== 'approvals') throw new Error(budget.status);
		const { ledger, documents, lot, inbound } = receive();
		const match = validateThreeWayMatch(documents, companyId);
		expect(match).toStrictEqual({
			result: 'matched', canRelease: true,
			rows: [{
				lineId: 'PO-1-A', ordered: 8, received: 8, billed: 8,
				orderPrice: 1250, billPrice: 1250, result: 'matched'
			}]
		});
		const draft = sale(3, match.rows[0].orderPrice);
		const { state, review, request } = validateSalesOrder(draft);
		expect(state).toBe('ready');
		expect(request).toStrictEqual({ orderId: 'SO-1', deliveryId: 'DL-1', invoiceId: 'INV-1' });
		if (!review || !request) throw new Error('Missing sales review or delivery link');
		expect(review).toMatchObject({
			currency: 'EUR', revenueMinor: 4800n, costMinor: 3750n, marginMinor: 1050n, belowCostLines: []
		});

		const delivery = deliveryDraft(request, draft.order.lines[0].quantity);
		const sent = postStockMove(ledger, delivery, Date.parse(review.deliveryDate));
		expect(sent.status).toBe('posted');
		const remaining = availableStock(sent.ledger, delivery.sku, delivery.source);
		expect(remaining).toBe(lot.available - 3);
		const valuation = validateInventoryValuation({
			method: 'fifo',
			movements: [
				inbound, { date: review.deliveryDate, kind: 'issue', quantity: String(sent.ledger.moves[0].quantity) }
			]
		});
		if (!valuation.ok) throw new Error(valuation.error);
		expect(valuation.quantity).toBe(BigInt(remaining));
		expect(valuation.cogsMinor).toBe(review.costMinor);
		expect(valuation.valueMinor).toBe(6250n);
		expect(valuation.valueMinor + valuation.cogsMinor)
			.toBe(purchase.policy.budgetCapMinor - budget.remainingMinor);
		expect(valuation.balance).toStrictEqual({
			balanced: true, debitMinor: 13_750n, creditMinor: 13_750n, inventoryMinor: 6250n
		});
	});

	it('blocks release and delivery after replaying a short receipt, even for a ready sale', () => {
		const { ledger, documents, lot, inbound } = receive('7');
		const retry = postStockMove(ledger, { ...receipt, quantity: '7' }, Date.parse(deliveryDate));
		expect(retry.status).toBe('replayed');
		expect(retry.ledger).toBe(ledger);
		expect(lot.available).toBe(7);
		const match = validateThreeWayMatch(documents, companyId);
		expect(match).toMatchObject({
			result: 'quantity', canRelease: false, rows: [{ ordered: 8, received: 7, billed: 8 }]
		});
		const draft = sale(line.quantity, line.unitPriceMinor);
		const { state, request } = validateSalesOrder(draft);
		expect(state).toBe('ready');
		if (!request) throw new Error('Missing delivery link');
		const delivery = deliveryDraft(request, draft.order.lines[0].quantity);
		const sent = postStockMove(retry.ledger, delivery, Date.parse(deliveryDate));
		expect(sent.status).toBe('insufficientStock');
		expect(sent.ledger).toBe(ledger);
		expect(validateInventoryValuation({
			method: 'fifo', movements: [inbound, { date: deliveryDate, kind: 'issue', quantity: delivery.quantity }]
		})).toStrictEqual({ ok: false, error: 'insufficientStock', index: 1 });
	});

	it('accepts the bill at the tolerance limit but blocks a sale below the billed cost', () => {
		const { documents } = receive();
		// 80 basis points on 1250 minor units allows exactly 10 more per unit.
		documents.vendorBill.lines[0].unitPriceMinor = 1260;
		const match = validateThreeWayMatch(documents, companyId);
		expect(match.canRelease).toBe(true);
		const draft = sale(3, match.rows[0].billPrice, 1259);
		expect(validateSalesOrder(draft)).toMatchObject({
			state: 'belowCost', request: null,
			review: { costMinor: 3780n, marginMinor: -3n, belowCostLines: ['SO-1-A'] }
		});
		documents.vendorBill.lines[0].unitPriceMinor = 1261;
		expect(validateThreeWayMatch(documents, companyId)).toMatchObject({
			result: 'price', canRelease: false
		});
	});

	it('keeps the received lot eligible through the delivery day and blocks a later pick', () => {
		const { lot } = receive();
		const { access, fulfillment } = sale(3, line.unitPriceMinor);
		const picker = stockScope(true, access.companyId, access.identityKey);
		if (!picker) throw new Error('Missing picker scope');
		expect(scopedLots([lot], picker, fulfillment.deliveryDate)).toStrictEqual({
			choices: [{ key: 'lot:LOT-1', stock: lot, expiry: Date.UTC(2026, 0, 3), blocked: null }],
			revokedCount: 0
		});
		expect(scopedLots([lot], picker, '2026-01-04')?.choices?.[0].blocked).toBe('expired');
	});

	it('hides cached trade documents and lots after switching between adjacent large company IDs', () => {
		const other = buildCompanyHeaders('9007199254740992')['X-Company-Id'];
		const { documents, lot } = receive();
		const draft = sale(3, line.unitPriceMinor);
		expect(validatePurchaseOrder({ ...purchase, activeCompanyId: other })).toStrictEqual({
			status: 'revoked'
		});
		expect(validateThreeWayMatch(documents, other)).toStrictEqual({
			result: 'unavailable', canRelease: false, rows: []
		});
		expect(validateSalesOrder({ ...draft, access: { ...draft.access, companyId: other } }))
			.toStrictEqual({ state: 'unavailable', request: null, review: null });
		const picker = stockScope(true, other, identityId);
		if (!picker) throw new Error('Missing picker scope');
		expect(scopedLots([lot], picker, deliveryDate)).toStrictEqual({ choices: [], revokedCount: 0 });
	});
});
