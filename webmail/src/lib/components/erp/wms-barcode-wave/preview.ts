import type { PickLine, Product, PutawayRule } from './validator';

// Synthetic, single-company examples only. Real inventory and company scope belong
// to authenticated CompanyTx reducers in the single Setjoin database (ARCH-049).
const tape = { sku: 'TAP-40', gtin: '0214321700017', category: 'packing' };
const box = { sku: 'BOX-12', gtin: '0214321700024', category: 'packing' };
const ink = { sku: 'INK-08', gtin: '0214321700031', category: 'printing' };

export const products: readonly Product[] = [tape, box, ink];

function pick(product: Product, bin: string, required: number): PickLine {
	return { ...product, bin, required, picked: 0 };
}

export const sampleWaves = [
	{
		id: 'W-01',
		due: '2026-12-28T07:30:00Z',
		batches: [
			{
				id: 'B-11',
				lines: [pick(tape, 'A-01', 2), pick(box, 'A-05', 1)]
			},
			{ id: 'B-12', lines: [pick(ink, 'C-02', 1)] }
		]
	},
	{
		id: 'W-02',
		due: '2026-12-28T14:00:00Z',
		batches: [
			{ id: 'B-21', lines: [pick(tape, 'A-01', 3)] }
		]
	}
];

export const rules: readonly PutawayRule[] = [
	{ match: { sku: tape.sku }, bin: 'A-01', available: 4 },
	{ match: { category: 'packing' }, bin: 'A-09', available: 18 },
	{ match: { category: 'printing' }, bin: 'C-02', available: 6 }
];
