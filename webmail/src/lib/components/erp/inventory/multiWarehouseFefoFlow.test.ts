import { describe, expect, it, vi } from 'vitest';
import { createV032TradeClient, type StockMovePostRequest } from '$lib/api/erp/v032Trade';
import { httpRequest } from '$lib/http';
import {
	matchesApproval, stockSnapshot, validateCycleCount,
	type ApprovalReceipt, type InventoryAdjustment
} from '../cycle-counts/cycleCount';
import { validateInventoryValuation, type Movement } from '../inventory-valuation/inventoryValuation';
import { scopedLots, type TrackedStock } from '../lot-expiry/lotExpiry';
import { validateReorderingRule } from '../reordering-rules/reorderingRules';
import { availableStock, postStockMove, type StockLedger } from '../stock-moves/stockMoves';
import { validateWarehouses, warehousePreview, type WarehouseSnapshot } from '../warehouses/warehouses';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const company = { tenantId: '17', companyId: '42' };
const owner = { ...company, revoked: false };
const picker = { companyId: company.companyId, identityId: 'shift-3' };
const scope = { ...owner, actorId: 'keeper', capabilityVersion: 3, canPreview: true };
const today = '2028-02-29';
const transferTime = Date.parse(today + 'T08:00:00Z');
const sku = 'MILK-1L';
const source = { ...owner, id: 'A1', name: 'Cold room', warehouseId: '11', parentId: null };
const destination = { ...owner, id: 'B1', name: 'Shelf', warehouseId: '12', parentId: null };
const route = { ...owner, fromLocationId: source.id, toLocationId: destination.id };
const snapshot: WarehouseSnapshot = {
	...scope, asOfMs: transferTime,
	warehouses: [
		{ ...owner, id: source.warehouseId, name: 'Depot', parentId: null },
		{ ...owner, id: destination.warehouseId, name: 'Store', parentId: null }
	],
	locations: [source, destination, { ...destination, id: 'B2', name: 'Returns' }],
	routes: [route]
};

// Receipt order deliberately differs from expiry order.
const receipts = [
	{ lotId: '71', number: 'A', date: '2028-02-26', expiresOn: '2028-03-02', units: 3, cost: 100 },
	{ lotId: '72', number: 'B', date: '2028-02-27', expiresOn: today, units: 5, cost: 152 }
];
const lots: TrackedStock[] = receipts.map(({ number, expiresOn, units }) => ({
	...picker, tracking: 'lot', revoked: false, number, expiresOn, available: units
}));

function transferFirstLot() {
	const preview = warehousePreview(scope, snapshot);
	if (!preview.data) throw new Error('Missing warehouse preview');
	const [leg] = preview.data.snapshot.routes;
	const first = scopedLots(lots, picker, today)?.choices?.[0];
	if (!first || first.blocked) throw new Error('Missing eligible lot');

	let ledger: StockLedger = { moves: [], balances: [] };
	for (const receipt of receipts) {
		const posted = postStockMove(ledger, {
			sku, reference: 'IN-' + receipt.number, kind: 'receipt', quantity: String(receipt.units),
			source: '', destination: leg.fromLocationId
		}, Date.parse(receipt.date));
		expect(posted.status).toBe('posted');
		ledger = posted.ledger;
	}
	const transfer = {
		sku, reference: 'MOVE-' + first.stock.number, kind: 'transfer',
		quantity: String(first.stock.available), source: leg.fromLocationId, destination: leg.toLocationId
	};
	const moved = postStockMove(ledger, transfer, transferTime);
	expect(moved.status).toBe('posted');
	return { ledger: moved.ledger, transfer, lot: first.stock };
}

describe('multi-warehouse inventory and FEFO (#1950–#1955)', () => {
	it('rejects a return through a different bin and moves the first expiring lot only once', () => {
		expect(validateWarehouses(scope, snapshot, {
			...owner, fromLocationId: 'B2', toLocationId: source.id
		})).toBe('routeCycle');
		const { ledger, transfer, lot } = transferFirstLot();
		expect(lot.number).toBe('B');
		expect(availableStock(ledger, sku, source.id)).toBe(3);
		expect(availableStock(ledger, sku, destination.id)).toBe(5);
		const retry = postStockMove(ledger, transfer, transferTime + 1);
		expect(retry.status).toBe('replayed');
		expect(retry.ledger).toBe(ledger);
		const extra = postStockMove(ledger, { ...transfer, reference: 'MOVE-C' }, transferTime + 2);
		expect(extra.status).toBe('insufficientStock');
		expect(extra.ledger).toBe(ledger);
	});

	it('excludes other scopes and revoked stock, then rotates picks after the UTC expiry day', () => {
		const stock = [
			{ ...lots[0], companyId: '43' }, { ...lots[1], identityId: 'shift-4' },
			{ ...picker, revoked: true } as const, ...lots
		];
		const result = scopedLots(stock, picker, today);
		expect(result?.revokedCount).toBe(1);
		expect(result?.choices?.map(row => [row.stock.number, row.blocked])).toEqual([
			['B', null], ['A', null]
		]);
		const next = scopedLots(stock, picker, '2028-03-01');
		expect(next?.choices?.map(row => [row.stock.number, row.blocked])).toEqual([
			['A', null], ['B', 'expired']
		]);
	});

	it.each([
		{ method: 'fifo', cogs: 604n, remaining: 456n },
		{ method: 'avco', cogs: 663n, remaining: 397n }
	] as const)('reconciles the FEFO delivery with $method cost and remaining depot stock', ({
		method, cogs, remaining
	}) => {
		const { ledger, transfer } = transferFirstLot();
		const delivery = postStockMove(ledger, {
			sku, reference: 'OUT-1', kind: 'delivery', quantity: transfer.quantity,
			source: transfer.destination, destination: ''
		}, transferTime + 1);
		expect(delivery.status).toBe('posted');
		expect(availableStock(delivery.ledger, sku, destination.id)).toBe(0);
		const movements: Movement[] = receipts.map(receipt => ({
			kind: 'receipt', date: receipt.date, quantity: String(receipt.units),
			unitCostMinor: String(receipt.cost)
		}));
		movements.push({ kind: 'issue', date: today, quantity: String(delivery.ledger.moves[0].quantity) });
		const valuation = validateInventoryValuation({ method, movements });
		if (!valuation.ok) throw new Error(valuation.error);
		expect(valuation.quantity).toBe(BigInt(availableStock(delivery.ledger, sku, source.id)));
		expect(valuation.cogsMinor).toBe(cogs);
		expect(valuation.valueMinor).toBe(remaining);
		expect(valuation.entries[2].lines).toEqual([
			{ account: 'cogs', side: 'debit', amountMinor: cogs },
			{ account: 'inventory', side: 'credit', amountMinor: cogs }
		]);
		expect(valuation.balance).toEqual({
			balanced: true, debitMinor: 1060n + cogs, creditMinor: 1060n + cogs, inventoryMinor: remaining
		});
	});

	it('protects safety stock when an approved store recount drops projected stock below minimum', () => {
		const { ledger, transfer } = transferFirstLot();
		const count = {
			companyId: picker.companyId, identityKey: picker.identityId, countId: 'CC-1',
			warehouse: destination.warehouseId, bin: transfer.destination, sku,
			asOf: new Date(transferTime).toISOString(), expected: availableStock(ledger, sku, transfer.destination)
		};
		const access = { revoked: false, activeCompanyId: picker.companyId, identityKey: picker.identityId } as const;
		expect(stockSnapshot(count, { ...access, identityKey: 'shift-4' })).toBeNull();
		const line = stockSnapshot(count, access);
		if (!line) throw new Error('Missing store count');
		const rule = {
			planningDate: today, minimum: '2', maximum: '8', safetyStock: '2',
			onHand: String(line.expected), reserved: '1', demand: '2'
		};
		expect(validateReorderingRule(rule)).toMatchObject({
			ok: true, reserveNow: 2, unfilled: 0, projected: 2, reorder: 0
		});
		expect(validateCycleCount(line.expected, '4', '')).toEqual({ kind: 'reasonRequired', delta: -1 });
		const variance = validateCycleCount(line.expected, '4', ' Damaged carton ');
		expect(variance).toEqual({ kind: 'ready', counted: 4, delta: -1, reason: 'Damaged carton' });
		if (variance.kind !== 'ready') throw new Error(variance.kind);
		const { counted, delta, reason } = variance;
		const request: InventoryAdjustment = { ...line, counted, delta, reason };
		const receipt: ApprovalReceipt = {
			...request, approvedBy: 'reviewer', approvedAt: '2028-02-29T08:05:00Z', auditId: 'ADJ-1'
		};
		expect(matchesApproval(request, { ...receipt, warehouse: source.warehouseId })).toBe(false);
		expect(matchesApproval(request, receipt)).toBe(true);
		expect(validateReorderingRule({ ...rule, onHand: String(receipt.counted) })).toMatchObject({
			ok: true, reserveNow: 1, unfilled: 1, projected: 1, reorder: 7
		});
	});

	it('sends the selected lot and store warehouse in a V032 delivery measured in thousandths', async () => {
		const trade = createV032TradeClient({
			erp_warehouse_create: '/api/fixtures/warehouse',
			erp_product_create: '/api/fixtures/product',
			erp_lot_create: '/api/fixtures/lot',
			erp_sales_order_create: '/api/fixtures/sale',
			erp_sales_order_confirm: '/api/fixtures/confirm',
			erp_purchase_order_create: '/api/fixtures/purchase',
			erp_purchase_order_approve: '/api/fixtures/approve',
			erp_stock_move_post: '/api/fixtures/move',
			erp_vendor_bill_three_way_match: '/api/fixtures/match'
		});
		const { ledger, transfer, lot } = transferFirstLot();
		const receipt = receipts.find(row => row.number === lot.number);
		const store = snapshot.locations.find(row => row.id === transfer.destination);
		if (!receipt || !store) throw new Error('Missing lot or store');
		const request: StockMovePostRequest = {
			...company, productId: '31', warehouseId: store.warehouseId, lotId: receipt.lotId,
			moveKind: 'delivery', qtyMilli: BigInt(availableStock(ledger, sku, store.id)) * 1000n,
			unitCostMinor: receipt.cost, referenceKey: 'OUT-1'
		};
		const options = { enabled: true, idempotencyKey: 'OUT-1', stillCurrent: () => true };
		const send = vi.mocked(httpRequest);
		send.mockResolvedValueOnce(Response.json('81'));
		await expect(trade.stockMovePost(request, options)).resolves.toBe('81');
		expect(send).toHaveBeenCalledWith('/api/fixtures/move', expect.objectContaining({
			method: 'POST',
			headers: expect.objectContaining({
				'X-Tenant-Id': '17', 'X-Company-Id': '42', 'Idempotency-Key': 'OUT-1'
			}),
			body: JSON.stringify({
				...company, productId: '31', warehouseId: '12', lotId: '72', moveKind: 'delivery',
				qtyMilli: 5000, unitCostMinor: 152, referenceKey: 'OUT-1'
			})
		}));
		await expect(trade.stockMovePost(request, { ...options, stillCurrent: () => false }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(send).toHaveBeenCalledTimes(1);
	});
});
