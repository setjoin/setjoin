import { describe, expect, it, vi } from 'vitest';
import { createV033OpsCnClient, type BomEdgeAddRequest } from '$lib/api/erp/v033OpsCn';
import { httpRequest } from '$lib/http';
import { planWorkOrder, type BomEdge, type WorkOrder } from '../mrp-bom/bom';
import {
	validateConsumption, type ConsumptionDraft, type ManufacturingOrder
} from '../mrp-consumption/consumption';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const company = { tenantId: 7, companyId: 42 };
const cart = '100';
const frame = '200';
const wheel = '300';
const bolt = '400';
const steel = '9007199254740993';
const frameSteel: BomEdge = { parentId: frame, componentId: steel, quantity: 1.5 };
const work: WorkOrder = {
	reference: 'WO-17', productId: cart, quantity: 2,
	edges: [
		{ parentId: cart, componentId: frame, quantity: 1 },
		{ parentId: cart, componentId: wheel, quantity: 2 },
		frameSteel,
		{ parentId: wheel, componentId: steel, quantity: 0.5 },
		{ parentId: wheel, componentId: bolt, quantity: 3 }
	]
};

const stock = { ...company, currency: 'EUR' };
const bolts = { ...stock, materialId: bolt, unit: 'piece', available: 24n, unitCostMinor: 25n };
const sheet = { ...stock, materialId: steel, unit: 'kg', available: 9n, unitCostMinor: 125n };
const released: ManufacturingOrder = {
	...stock, orderId: work.reference, state: 'released', asOf: '2026-12-28',
	materials: [bolts, sheet]
};

function plannedIssue(quantity = work.quantity): [ConsumptionDraft, ConsumptionDraft] {
	const plan = planWorkOrder({ ...work, quantity });
	if (!plan.ok) throw new Error(plan.issue);
	const [frames, wheels] = plan.root.children;
	const [forFrames] = frames.children;
	const [forWheels, fasteners] = wheels.children;
	// The stock snapshot has one row for steel shared by both assemblies.
	expect([forFrames.id, forWheels.id]).toEqual([steel, steel]);
	const steelRequired = forFrames.required + forWheels.required;
	return [
		{ materialId: fasteners.id, consumed: String(fasteners.required), scrap: '0', reason: '' },
		{ materialId: forFrames.id, consumed: String(steelRequired), scrap: '0', reason: '' }
	];
}

describe('multi-level BOM and work order consumption (#1956, #1957)', () => {
	it('sends the per-frame quantity in milli-units and keeps local costs out of the edge command', async () => {
		const api = createV033OpsCnClient({
			erp_bom_edge_add: '/api/fixtures/bom',
			erp_expense_claim_submit: '/api/fixtures/submit',
			erp_expense_claim_approve: '/api/fixtures/approve',
			erp_timesheet_log: '/api/fixtures/time',
			erp_jurisdiction_pack_activate: '/api/fixtures/pack',
			erp_bank_statement_import: '/api/fixtures/bank',
			erp_subscription_transition: '/api/fixtures/subscription',
			erp_cn_einvoice_issue: '/api/fixtures/invoice',
			erp_cn_seal_record: '/api/fixtures/seal'
		});
		const request: BomEdgeAddRequest = {
			tenantId: String(company.tenantId), companyId: String(company.companyId),
			parentProductId: frameSteel.parentId, componentProductId: frameSteel.componentId,
			qtyMilli: frameSteel.quantity * 1000
		};
		const send = vi.mocked(httpRequest);
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(api.bomEdgeAdd(request, { enabled: true })).resolves.toBeNull();
		expect(send).toHaveBeenCalledWith('/api/fixtures/bom', expect.objectContaining({
			method: 'POST',
			headers: { 'Content-Type': 'application/json', 'X-Tenant-Id': '7', 'X-Company-Id': '42' },
			body: JSON.stringify({
				tenantId: '7', companyId: '42', parentProductId: '200',
				componentProductId: '9007199254740993', qtyMilli: 1500
			})
		}));
		const priced = { ...request, unitCostMinor: sheet.unitCostMinor };
		await expect(api.bomEdgeAdd(priced, { enabled: true })).rejects.toThrow('Unexpected ERP request field');
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('reports a back edge through the shared raw material before expanding the work order', () => {
		const edges = [...work.edges, { parentId: steel, componentId: wheel, quantity: 1 }];
		expect(planWorkOrder({ ...work, edges })).toEqual({
			ok: false, issue: 'cycle', path: [steel, wheel, steel]
		});
	});

	it('expands the two-cart order into distinct frame and wheel requirements', () => {
		expect(planWorkOrder(work)).toMatchObject({
			ok: true,
			root: {
				id: cart, required: 2,
				children: [
					{ id: frame, required: 2, children: [
						{ id: steel, quantity: 1.5, required: 3, children: [] }
					] },
					{ id: wheel, required: 4, children: [
						{ id: steel, quantity: 0.5, required: 2, children: [] },
						{ id: bolt, quantity: 3, required: 12, children: [] }
					] }
				]
			}
		});
	});

	it('prices a whole steel issue from fractional requirements at different depths', () => {
		const spoke = '500';
		const plan = planWorkOrder({
			...work, quantity: 1,
			edges: [
				{ parentId: cart, componentId: frame, quantity: 1 },
				{ parentId: cart, componentId: wheel, quantity: 2 },
				frameSteel,
				{ parentId: wheel, componentId: spoke, quantity: 5 },
				{ parentId: spoke, componentId: steel, quantity: 0.25 }
			]
		});
		if (!plan.ok) throw new Error(plan.issue);
		const [frames, wheels] = plan.root.children;
		const [forFrames] = frames.children;
		const [spokes] = wheels.children;
		const [forSpokes] = spokes.children;
		expect(spokes.required).toBe(10);
		expect([forFrames, forSpokes]).toEqual([
			{ id: steel, quantity: 1.5, required: 1.5, children: [] },
			{ id: steel, quantity: 0.25, required: 2.5, children: [] }
		]);

		const consumed = String(forFrames.required + forSpokes.required);
		const order = { ...released, materials: [{ ...sheet, available: 4n }] };
		expect(validateConsumption(company, order, [
			{ materialId: steel, consumed, scrap: '0', reason: '' }
		])).toMatchObject({
			ok: true,
			preview: {
				lines: [{ materialId: steel, consumed: 4n, totalMinor: 500n }],
				productionMinor: 500n, scrapMinor: 0n, totalMinor: 500n
			}
		});
	});

	it('charges both steel paths once and reallocates scrap without increasing gross cost', () => {
		const [fasteners, metal] = plannedIssue();
		expect(validateConsumption(company, released, [fasteners, metal])).toMatchObject({
			ok: true, preview: { productionMinor: 925n, scrapMinor: 0n, totalMinor: 925n }
		});
		const result = validateConsumption(company, released, [
			{ ...fasteners, scrap: '2', reason: 'Stripped threads' },
			{ ...metal, scrap: '1', reason: '  Offcuts  ' }
		]);
		expect(result).toEqual({
			ok: true,
			preview: {
				orderId: 'WO-17', asOf: '2026-12-28', currency: 'EUR',
				lines: [
					{
						materialId: bolt, consumed: 12n, productive: 10n, scrap: 2n, reason: 'Stripped threads',
						productionMinor: 250n, scrapMinor: 50n, totalMinor: 300n
					},
					{
						materialId: steel, consumed: 5n, productive: 4n, scrap: 1n, reason: 'Offcuts',
						productionMinor: 500n, scrapMinor: 125n, totalMinor: 625n
					}
				],
				productionMinor: 750n, scrapMinor: 175n, totalMinor: 925n
			}
		});
	});

	it('keeps the full steel write-off exact when the rolled-up cost exceeds safe integers', () => {
		const [fasteners, metal] = plannedIssue();
		const repriced = { ...sheet, unitCostMinor: 2_000_000_000_000_001n };
		const order = { ...released, materials: [bolts, repriced] };
		expect(validateConsumption(company, order, [
			fasteners, { ...metal, scrap: metal.consumed, reason: 'Corrosion' }
		])).toMatchObject({
			ok: true,
			preview: {
				productionMinor: 300n, scrapMinor: 10_000_000_000_000_005n, totalMinor: 10_000_000_000_000_305n
			}
		});
	});

	it('rejects a fractional stock issue instead of rounding the single-cart requirement', () => {
		const drafts = plannedIssue(1);
		expect(drafts[1].consumed).toBe('2.5');
		expect(validateConsumption(company, released, drafts)).toEqual({
			ok: false, error: 'quantity', index: 1
		});
	});

	it('checks combined steel demand against stock even when each assembly fits separately', () => {
		const drafts = plannedIssue(4);
		expect(drafts[1].consumed).toBe('10');
		expect(validateConsumption(company, released, drafts)).toEqual({
			ok: false, error: 'stock', index: 1
		});
	});

	it.each([
		{ scrap: '6', reason: 'Offcuts', error: 'excessScrap' },
		{ scrap: '1', reason: '  ', error: 'missingReason' }
	])('withholds the entire cost preview on $error in the second material', ({ scrap, reason, error }) => {
		const [fasteners, metal] = plannedIssue();
		expect(validateConsumption(company, released, [fasteners, { ...metal, scrap, reason }]))
			.toEqual({ ok: false, error, index: 1 });
	});

	it('discards a valid issue after closure or a change of company or material ownership', () => {
		const drafts = plannedIssue();
		const unavailable = { ok: false, error: 'unavailable' };
		expect(validateConsumption(company, { ...released, state: 'completed' }, drafts)).toEqual(unavailable);
		expect(validateConsumption({ ...company, companyId: 43 }, released, drafts)).toEqual(unavailable);
		const foreign = { ...sheet, tenantId: 8 };
		expect(validateConsumption(company, { ...released, materials: [bolts, foreign] }, drafts))
			.toEqual(unavailable);
	});
});
