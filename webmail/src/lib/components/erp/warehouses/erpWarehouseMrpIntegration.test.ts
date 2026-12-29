import { describe, expect, it } from 'vitest';
import { SvelteDate } from 'svelte/reactivity';
import { buildCompanyHeaders, validateTenantId } from '$lib/api/erp/shared-types';
import {
	matchesApproval, stockSnapshot, validateCycleCount,
	type ApprovalReceipt, type CycleCount, type InventoryAdjustment
} from '../cycle-counts/cycleCount';
import { planWorkOrder, type WorkOrder } from '../mrp-bom/bom';
import { validateConsumption, type ManufacturingOrder } from '../mrp-consumption/consumption';
import { validateReorderingRule, type RuleDraft } from '../reordering-rules/reorderingRules';
import { rules, sampleWaves } from '../wms-barcode-wave/preview';
import { previewPutaway, validateScan, type PickLine } from '../wms-barcode-wave/validator';
import { validateWarehouses, warehousePreview, type CompanyScope, type WarehouseSnapshot } from './warehouses';

const company = { tenantId: 7, companyId: 42 };
const owner = {
	tenantId: String(validateTenantId(company.tenantId)),
	companyId: buildCompanyHeaders(company.companyId)['X-Company-Id'],
	revoked: false
};
const context = { ...owner, actorId: 'keeper', capabilityVersion: 3 };
const scope: CompanyScope = { ...context, canPreview: true };
const [tape, box] = sampleWaves[0].batches[0].lines;
const warehouse: WarehouseSnapshot = {
	...context,
	asOfMs: Date.UTC(2026, 11, 28, 7),
	warehouses: [{ ...owner, id: 'WH-1', name: 'Assembly', parentId: null }],
	locations: ['Dock', tape.bin, 'A-09'].map(id => ({
		...owner, id, name: id, warehouseId: 'WH-1', parentId: null
	})),
	routes: [{ ...owner, fromLocationId: 'Dock', toLocationId: tape.bin }]
};
const access = { revoked: false, activeCompanyId: scope.companyId, identityKey: 'shift-1' } as const;
const count: CycleCount = {
	companyId: scope.companyId, identityKey: access.identityKey, countId: 'CC-8',
	warehouse: 'WH-1', bin: tape.bin, sku: tape.sku, expected: 12,
	asOf: new SvelteDate(warehouse.asOfMs).toISOString()
};
const work: WorkOrder = {
	reference: 'WO-8', productId: 'Kit', quantity: 2,
	edges: [
		{ parentId: 'Kit', componentId: 'Pack', quantity: 2 },
		{ parentId: 'Pack', componentId: tape.sku, quantity: 2 }
	]
};

function tapeRequirement(order = work) {
	const plan = planWorkOrder(order);
	if (!plan.ok) throw new Error(plan.issue);
	return plan.root.children[0].children[0];
}

function releasedOrder(available: number): ManufacturingOrder {
	return {
		...company, orderId: work.reference, state: 'released', asOf: count.asOf.slice(0, 10),
		currency: 'EUR',
		materials: [{
			...company, materialId: count.sku, unit: 'roll', available: BigInt(available),
			unitCostMinor: 125n, currency: 'EUR'
		}]
	};
}

function ruleFor(required: number): RuleDraft {
	return {
		minimum: '3', maximum: '10', safetyStock: '2', reserved: '1',
		onHand: String(count.expected), demand: String(required), planningDate: count.asOf.slice(0, 10)
	};
}

describe('warehouse and manufacturing previews', () => {
	it('replans after an approved recount without treating suggested supply as available stock', () => {
		const stock = stockSnapshot(count, access);
		if (!stock) throw new Error('Missing cycle count');
		const rule = ruleFor(tapeRequirement().required);
		expect(validateReorderingRule(rule)).toMatchObject({ ok: true, projected: 3, reorder: 0 });

		const variance = validateCycleCount(stock.expected, '7', '  Damaged rolls  ');
		if (variance.kind !== 'ready') throw new Error(variance.kind);
		const { counted, delta, reason } = variance;
		const request: InventoryAdjustment = { ...stock, counted, delta, reason };
		const receipt: ApprovalReceipt = {
			...request, auditId: 'ADJ-8', approvedBy: 'reviewer', approvedAt: '2026-12-28T07:05:00Z'
		};
		expect(matchesApproval(request, { ...receipt, bin: 'A-09' })).toBe(false);
		expect(matchesApproval(request, receipt)).toBe(true);
		expect(receipt).toMatchObject({ delta: -5, reason: 'Damaged rolls' });

		const forecast = validateReorderingRule({ ...rule, onHand: String(receipt.counted) });
		expect(forecast).toEqual({
			ok: true, dateUtc: Date.UTC(2026, 11, 28), reserveNow: 4, unfilled: 4, projected: -2, reorder: 12
		});
		expect(validateConsumption(company, releasedOrder(receipt.counted), [{
			materialId: receipt.sku, consumed: rule.demand, scrap: '0', reason: ''
		}])).toEqual({ ok: false, error: 'stock', index: 0 });
	});

	it('routes replenishment to a category bin when the dedicated bin is too small', () => {
		const part = tapeRequirement({ ...work, quantity: 3 });
		const forecast = validateReorderingRule(ruleFor(part.required));
		if (!forecast.ok) throw new Error(forecast.issue);
		expect(forecast.reorder).toBe(11);
		const destination = previewPutaway(tape, String(forecast.reorder), rules);
		expect(destination).toEqual({ kind: 'byCategory', bin: 'A-09', available: 18 });
		if (!('bin' in destination)) throw new Error(destination.kind);
		const route = { ...owner, fromLocationId: 'Dock', toLocationId: destination.bin };
		expect(validateWarehouses(scope, warehouse, route)).toBeNull();
		const routed = { ...warehouse, routes: [...warehouse.routes, route] };
		expect(warehousePreview(scope, routed).data?.labels.get(destination.bin)).toBe('Assembly / A-09');
		expect(validateWarehouses(scope, routed, {
			...owner, fromLocationId: destination.bin, toLocationId: 'Dock'
		})).toBe('routeCycle');

		const larger = tapeRequirement({ ...work, quantity: 5 });
		const shortage = validateReorderingRule(ruleFor(larger.required));
		if (!shortage.ok) throw new Error(shortage.issue);
		expect(shortage.reorder).toBe(19);
		expect(previewPutaway(tape, String(shortage.reorder), rules)).toEqual({ kind: 'noSpace' });
	});

	it('uses the expanded component quantity for picking and costs the scanned gross issue once', () => {
		const part = tapeRequirement();
		expect(part).toMatchObject({ id: count.sku, required: 8 });
		let line: PickLine = { ...tape, sku: part.id, required: part.required };
		expect(validateScan(box.gtin, [line])).toEqual({ ok: false, error: 'mismatch' });
		for (let unit = 0; unit < part.required; unit++) {
			const scan = validateScan(tape.gtin, [line]);
			if (!scan.ok) throw new Error(scan.error);
			line = scan.line;
		}
		expect(line).toMatchObject({ bin: count.bin, picked: 8 });
		expect(validateScan(tape.gtin, [line])).toEqual({ ok: false, error: 'complete' });

		const result = validateConsumption(company, releasedOrder(count.expected), [{
			materialId: line.sku, consumed: String(line.picked), scrap: '1', reason: 'Torn roll'
		}]);
		expect(result).toMatchObject({
			ok: true,
			preview: {
				orderId: work.reference, asOf: '2026-12-28',
				lines: [{ materialId: part.id, consumed: 8n, productive: 7n, scrap: 1n }],
				productionMinor: 875n, scrapMinor: 125n, totalMinor: 1000n
			}
		});
	});

	it('rejects fractional BOM requirements at whole-unit boundaries without rounding', () => {
		const part = tapeRequirement({
			...work, edges: [work.edges[0], { ...work.edges[1], quantity: 0.125 }]
		});
		expect(part.required).toBe(0.5);
		const rule = ruleFor(part.required);
		expect(validateReorderingRule(rule)).toEqual({
			ok: false, field: 'demand', issue: 'quantity'
		});
		expect(previewPutaway(tape, rule.demand, rules)).toEqual({ kind: 'invalidQuantity' });
		expect(validateConsumption(company, releasedOrder(count.expected), [{
			materialId: part.id, consumed: rule.demand, scrap: '0', reason: ''
		}])).toEqual({ ok: false, error: 'quantity', index: 0 });
	});

	it('withholds retained warehouse, count and order data after a company switch', () => {
		const next = { ...company, companyId: 43 };
		const companyId = buildCompanyHeaders(next.companyId)['X-Company-Id'];
		expect(warehousePreview({ ...scope, companyId }, warehouse)).toEqual({
			issue: 'outsideCompany', data: null
		});
		expect(stockSnapshot(count, { ...access, activeCompanyId: companyId })).toBeNull();
		const order = releasedOrder(count.expected);
		const draft = { materialId: count.sku, consumed: '1', scrap: '0', reason: '' };
		expect(validateConsumption(company, order, [draft]).ok).toBe(true);
		expect(validateConsumption(next, order, [draft])).toEqual({ ok: false, error: 'unavailable' });
	});
});
