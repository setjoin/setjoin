import { describe, expect, it } from 'vitest';
import {
	canPreview, validateConsumption,
	type ConsumptionDraft, type ManufacturingOrder, type Material
} from './consumption';

const scope = { tenantId: 1, companyId: 2 };
const material: Material = {
	...scope, materialId: 'Plate', unit: 'kg', available: 4n, currency: 'EUR', unitCostMinor: 125n
};
const order: ManufacturingOrder = {
	...scope, orderId: 'MO-31', state: 'released', asOf: '2028-02-29',
	currency: 'EUR', materials: [material]
};
const draft: ConsumptionDraft = { materialId: 'Plate', consumed: '4', scrap: '2', reason: '  Cut ends  ' };

describe('manufacturing order scope', () => {
	it('requires an active tenant and company matching the order and every material', () => {
		expect(canPreview(scope, order)).toBe(true);
		expect(canPreview(null, order)).toBe(false);
		expect(canPreview(scope, null)).toBe(false);
		for (const key of ['tenantId', 'companyId'] as const) {
			expect(canPreview({ ...scope, [key]: 3 }, order)).toBe(false);
			for (const value of [0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
				const ids = { ...scope, [key]: value };
				expect(canPreview(ids, { ...order, ...ids, materials: [{ ...material, ...ids }] })).toBe(false);
			}
			const foreign = { ...material, materialId: 'Wire', [key]: 3 };
			expect(canPreview(scope, { ...order, materials: [material, foreign] })).toBe(false);
		}
	});

	it('requires a positive calendar year for the stock date', () => {
		expect(canPreview(scope, { ...order, asOf: '0000-01-01' })).toBe(false);
		expect(canPreview(scope, { ...order, asOf: '0001-01-01' })).toBe(true);
	});

	it('rejects invalid or closed snapshots and ambiguous stock or pricing', () => {
		const cases: Partial<ManufacturingOrder>[] = [
			{ orderId: ' ' }, { state: 'completed' }, { state: 'cancelled' },
			{ asOf: '2027-02-29' }, { asOf: '2028-02-29T00:00:00Z' },
			{ materials: [] }, { materials: [material, material] }, { currency: 'USD' },
			{ materials: [{ ...material, materialId: '' }] },
			{ materials: [{ ...material, unit: ' ' }] },
			{ materials: [{ ...material, unitCostMinor: -1n }] },
			{ materials: [{ ...material, available: -1n }] }
		];
		for (const change of cases) {
			expect(validateConsumption(scope, { ...order, ...change }, [draft])).toEqual({
				ok: false, error: 'unavailable'
			});
		}
	});

	it('binds each draft to exactly one snapshot line', () => {
		for (const rows of [[], [draft, draft], [{ ...draft, materialId: 'Wire' }]]) {
			expect(validateConsumption(scope, order, rows)).toEqual({ ok: false, error: 'unavailable' });
		}
	});
});

describe('material cost reconciliation', () => {
	it('splits a gross issue into production and scrap exactly once, beyond safe integers', () => {
		const wire = { ...material, materialId: 'Wire', unit: 'm', unitCostMinor: 9_007_199_254_740_993n };
		const wireDraft = { materialId: 'Wire', consumed: '3', scrap: '1', reason: 'Break' };
		const snapshot = { ...order, materials: [material, wire] };
		const result = validateConsumption(scope, snapshot, [draft, wireDraft]);
		expect(result).toEqual({
			ok: true,
			preview: {
				orderId: 'MO-31', asOf: '2028-02-29', currency: 'EUR',
				productionMinor: 18_014_398_509_482_236n,
				scrapMinor: 9_007_199_254_741_243n,
				totalMinor: 27_021_597_764_223_479n,
				lines: [
					{
						materialId: 'Plate', consumed: 4n, scrap: 2n, productive: 2n, reason: 'Cut ends',
						productionMinor: 250n, scrapMinor: 250n, totalMinor: 500n
					},
					{
						materialId: 'Wire', consumed: 3n, scrap: 1n, productive: 2n, reason: 'Break',
						productionMinor: 18_014_398_509_481_986n, scrapMinor: 9_007_199_254_740_993n,
						totalMinor: 27_021_597_764_222_979n
					}
				]
			}
		});
		expect(draft.reason).toBe('  Cut ends  ');
	});

	it('handles all scrap, no scrap and zero-cost stock without stale reasons or unused lines', () => {
		expect(validateConsumption(scope, order, [{ ...draft, scrap: '4' }])).toMatchObject({
			ok: true, preview: { productionMinor: 0n, scrapMinor: 500n, totalMinor: 500n }
		});
		const free = { ...material, materialId: 'Offcut', unitCostMinor: 0n };
		const result = validateConsumption(scope, { ...order, materials: [material, free] }, [
			{ ...draft, consumed: '0', scrap: '0' }, { ...draft, materialId: 'Offcut', scrap: '0' }
		]);
		expect(result).toMatchObject({
			ok: true, preview: { totalMinor: 0n, lines: [{ materialId: 'Offcut', productive: 4n, reason: null }] }
		});
	});

	it('compares large quantities exactly before converting them to units', () => {
		const available = 9_007_199_254_740_993n;
		const snapshot = { ...order, materials: [{ ...material, available }] };
		const row = { ...draft, consumed: available.toString() };
		expect(validateConsumption(scope, snapshot, [row])).toMatchObject({
			ok: true, preview: { totalMinor: available * 125n }
		});
		for (const consumed of [(available + 1n).toString(), '9'.repeat(10000)]) {
			expect(validateConsumption(scope, snapshot, [{ ...row, consumed }]))
				.toEqual({ ok: false, error: 'stock', index: 0 });
		}
	});

	it.each(['', '-1', '+2', '00', ' 2', '2 ', '1.5', '1e3', '0x2', 'NaN'])(
		'rejects noncanonical quantity %j in either field', (value) => {
			expect(validateConsumption(scope, order, [{ ...draft, consumed: value }])).toEqual({
				ok: false, error: 'quantity', index: 0
			});
			expect(validateConsumption(scope, order, [{ ...draft, scrap: value }])).toEqual({
				ok: false, error: 'scrapQuantity', index: 0
			});
		}
	);

	it('rejects empty issues and reports the offending line without returning partial costs', () => {
		expect(validateConsumption(scope, order, [{ ...draft, consumed: '0', scrap: '0' }]))
			.toEqual({ ok: false, error: 'empty' });
		const snapshot = { ...order, materials: [material, { ...material, materialId: 'Wire' }] };
		for (const [change, error] of [
			[{ consumed: '5' }, 'stock'], [{ scrap: '5' }, 'excessScrap'],
			[{ consumed: '0' }, 'excessScrap'], [{ reason: '   ' }, 'missingReason']
		] as const) {
			expect(validateConsumption(scope, snapshot, [draft, { ...draft, materialId: 'Wire', ...change }]))
				.toEqual({ ok: false, error, index: 1 });
		}
	});
});
