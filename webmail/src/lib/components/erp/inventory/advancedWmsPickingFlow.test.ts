import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	createV032TradeClient,
	type StockMovePostRequest,
	type V032TradeRoutes
} from '$lib/api/erp/v032Trade';
import { httpRequest } from '$lib/http';
import { setLocale } from '$lib/i18n';
import { availableStock, postStockMove, type StockLedger, type StockMoveDraft } from '../stock-moves/stockMoves';
import { rules, sampleWaves } from '../wms-barcode-wave/preview';
import { previewPutaway, validateScan, type PickPreview } from '../wms-barcode-wave/validator';
import WmsBarcodeWave from '../wms-barcode-wave/WmsBarcodeWave.svelte';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const send = vi.mocked(httpRequest);
const [tape, box] = sampleWaves[0].batches[0].lines;
const [ink] = sampleWaves[0].batches[1].lines;

beforeEach(() => {
	send.mockReset();
	setLocale('en');
});

afterEach(() => {
	cleanup();
});

describe('Advanced WMS picking (#1980)', () => {
	it('resumes the next open bin after finishing a sibling batch and picking the same SKU in another wave', async () => {
		const picks: PickPreview[] = [];
		const onPickPreview = (pick: PickPreview) => { picks.push(pick); };
		render(WmsBarcodeWave, { enabled: true, onPickPreview });
		const barcode = screen.getByRole('textbox', { name: 'Barcode (GTIN)' });
		const submit = screen.getByRole('button', { name: 'Check scan' });
		const wave = screen.getByRole('combobox', { name: 'Wave' });
		const batch = screen.getByRole('combobox', { name: 'Batch' });
		async function scan(value: string) {
			await fireEvent.input(barcode, { target: { value } });
			await fireEvent.click(submit);
		}

		await scan('00214321700017');
		await scan('0214321700018');
		expect(barcode).toHaveAccessibleDescription(/check digit is incorrect/);
		await scan(box.gtin);
		expect(barcode).toHaveAccessibleDescription(/does not match/);
		expect(picks).toHaveLength(1);

		await fireEvent.change(batch, { target: { value: 'B-12' } });
		await scan(ink.gtin);
		expect(submit).toBeDisabled();
		await fireEvent.change(wave, { target: { value: 'W-02' } });
		await scan(tape.gtin);
		await fireEvent.change(wave, { target: { value: 'W-01' } });
		expect(batch).toHaveValue('B-11');
		await scan(tape.gtin);
		await scan(tape.gtin);
		expect(barcode).toHaveAccessibleDescription(/does not match/);
		await scan(box.gtin);
		expect(submit).toBeDisabled();
		expect(picks).toEqual([
			{ waveId: 'W-01', batchId: 'B-11', sku: 'TAP-40', bin: 'A-01', picked: 1, required: 2 },
			{ waveId: 'W-01', batchId: 'B-12', sku: 'INK-08', bin: 'C-02', picked: 1, required: 1 },
			{ waveId: 'W-02', batchId: 'B-21', sku: 'TAP-40', bin: 'A-01', picked: 1, required: 3 },
			{ waveId: 'W-01', batchId: 'B-11', sku: 'TAP-40', bin: 'A-01', picked: 2, required: 2 },
			{ waveId: 'W-01', batchId: 'B-11', sku: 'BOX-12', bin: 'A-05', picked: 1, required: 1 }
		]);
		expect(send).not.toHaveBeenCalled();
	});

	it('bounds cross-docking by received units and routes only the remainder to storage', () => {
		const receipt: StockMoveDraft = {
			kind: 'receipt', reference: 'IN-1', sku: tape.sku, quantity: '20', source: '', destination: 'Dock'
		};
		const received = postStockMove({ balances: [], moves: [] }, receipt, 1);
		expect(received.status).toBe('posted');
		const dock = (ledger: StockLedger) => availableStock(ledger, tape.sku, 'Dock');
		const first = validateScan(tape.gtin, [tape]);
		if (!first.ok) throw new Error(first.error);
		const delivery: StockMoveDraft = {
			kind: 'delivery', reference: 'OUT-1', sku: first.line.sku, quantity: String(first.line.picked),
			source: 'Dock', destination: ''
		};
		const partial = postStockMove(received.ledger, delivery, 2);
		expect(partial.status).toBe('posted');
		expect(dock(partial.ledger)).toBe(19);
		// The two packing bins have room in aggregate, but a putaway must fit one bin.
		expect(previewPutaway(tape, String(dock(partial.ledger)), rules)).toEqual({ kind: 'noSpace' });

		const second = validateScan(tape.gtin, [first.line]);
		if (!second.ok) throw new Error(second.error);
		expect(validateScan(tape.gtin, [second.line])).toEqual({ ok: false, error: 'complete' });
		const next = { ...delivery, reference: 'OUT-2', quantity: String(second.line.picked - first.line.picked) };
		const shipped = postStockMove(partial.ledger, next, 3);
		expect(shipped.status).toBe('posted');
		expect(dock(shipped.ledger)).toBe(18);
		expect(postStockMove(shipped.ledger, next, 4)).toEqual({ status: 'replayed', ledger: shipped.ledger });
		expect(postStockMove(shipped.ledger, { ...next, reference: 'OUT-3', quantity: '19' }, 5))
			.toEqual({ status: 'insufficientStock', ledger: shipped.ledger });

		const quantity = String(dock(shipped.ledger));
		const target = previewPutaway(tape, quantity, rules);
		expect(target).toEqual({ kind: 'byCategory', bin: 'A-09', available: 18 });
		if (!('bin' in target)) throw new Error(target.kind);
		const stored = postStockMove(shipped.ledger, {
			...delivery, kind: 'transfer', reference: 'STORE-1', quantity, destination: target.bin
		}, 6);
		expect(stored.status).toBe('posted');
		expect(dock(stored.ledger)).toBe(0);
		expect(availableStock(stored.ledger, tape.sku, target.bin)).toBe(18);
		expect(availableStock(stored.ledger, tape.sku, tape.bin)).toBe(0);
		expect(postStockMove(stored.ledger, { ...delivery, reference: 'OUT-3' }, 7).status)
			.toBe('insufficientStock');
	});

	it('uses the SKU bin through its last unit and rejects inexact putaway quantities', () => {
		expect(previewPutaway(tape, '4', rules)).toEqual({ kind: 'bySku', bin: 'A-01', available: 4 });
		expect(previewPutaway(tape, '5', rules)).toEqual({ kind: 'byCategory', bin: 'A-09', available: 18 });
		for (const quantity of ['0', '-1', '0.5', '1e1', '9007199254740992']) {
			expect(previewPutaway(tape, quantity, rules)).toEqual({ kind: 'invalidQuantity' });
		}
	});
});

// V032 exposes separate stock moves. These routes belong only to the test host.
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

describe('V032 cross-docking boundaries', () => {
	const trade = createV032TradeClient(routes);
	const stock = {
		tenantId: '7', companyId: '11', productId: '23', warehouseId: '31', lotId: '41',
		unitCostMinor: 125
	};
	const delivery = {
		...stock, moveKind: 'delivery', qtyMilli: 2000, referenceKey: 'OUT-1', orderId: '61'
	} satisfies StockMovePostRequest;
	const options = { enabled: true, stillCurrent: () => true, idempotencyKey: delivery.referenceKey };

	it('keeps the same lot and separate order links for a partial outbound shipment', async () => {
		const receipt = {
			...stock, moveKind: 'receipt', qtyMilli: 20000, referenceKey: 'IN-1', poId: '51'
		};
		send.mockResolvedValueOnce(Response.json('71')).mockResolvedValueOnce(Response.json('72'));
		await expect(trade.stockMovePost(receipt, { ...options, idempotencyKey: receipt.referenceKey }))
			.resolves.toBe('71');
		await expect(trade.stockMovePost(delivery, options)).resolves.toBe('72');
		expect(send).toHaveBeenCalledTimes(2);
		for (const [index, move] of [receipt, delivery].entries()) {
			const [path, request] = send.mock.calls[index];
			expect(path).toBe(routes.erp_stock_move_post);
			expect(request?.headers).toMatchObject({
				'X-Tenant-Id': '7', 'X-Company-Id': '11', 'Idempotency-Key': move.referenceKey
			});
			expect(JSON.parse(String(request?.body))).toStrictEqual(move);
		}
	});

	it('blocks preview fields, imprecise quantities and stale company access before dispatch', async () => {
		for (const extra of [{ barcode: tape.gtin }, { waveId: 'W-01' }, { batchId: 'B-11' }, { bin: tape.bin }]) {
			await expect(trade.stockMovePost({ ...delivery, ...extra }, options))
				.rejects.toThrow('Unknown ERP request field');
		}
		for (const qtyMilli of [0.5, Number.MAX_SAFE_INTEGER + 1, 9223372036854775808n]) {
			await expect(trade.stockMovePost({ ...delivery, qtyMilli }, options))
				.rejects.toThrow('Expected an exact signed 64-bit integer');
		}
		await expect(trade.stockMovePost(delivery, { ...options, stillCurrent: () => false }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(send).not.toHaveBeenCalled();
	});
});
