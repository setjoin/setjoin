import { describe, expect, it } from 'vitest';
import {
	erpCardT40, previewReservation, queryStock, recheckStock, reconcileContention,
	type T40Contention, type T40Context, type T40Proposal, type T40Read, type T40Row
} from './erpCardT40';

const product = { companyId: 'co1', productId: 'item1', productRevision: 3, unitId: 'each' };
const scope = { ...product, warehouseId: 'north', stockRevision: 7 };
const grant = {
	actorId: 'keeper1', companyId: 'co1', warehouseId: 'north', locationId: 'bin1',
	receiptId: 'grant1', expiresOn: '2024-07-01', revoked: false
};
const ctx: T40Context = {
	actorId: 'keeper1', role: 'warehouse-keeper', companyId: 'co1', asOf: '2024-06-15',
	product: { ...product, receiptId: 'product3' }, stockRevision: 7,
	grants: [grant, { ...grant, locationId: 'bin2', receiptId: 'grant2' }]
};
const slot = { locationId: 'bin1', lotId: 'lot1', ownerId: 'owner1' };
const row: T40Row = { ...scope, ...slot, rowId: 'r1', onHand: 5, reserved: 2 };
const second = { ...row, rowId: 'r2', onHand: 3, reserved: 1 };
const third = { ...row, rowId: 'r3', locationId: 'bin2', onHand: 10, reserved: 4 };
const read: T40Read = {
	...scope, receiptId: 'read1', complete: true, locationIds: ['bin1', 'bin2'],
	rows: [row, second, third]
};
const repeat: T40Read = {
	...read, receiptId: 'read2', locationIds: ['bin2', 'bin1'], rows: [third, second, row]
};

describe('T40.AC1 authorized stock in a single base unit', () => {
	it('keeps Stage-0 off and distinguishes complete empty and single-row reads', () => {
		expect(erpCardT40).toEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expect(Object.isFrozen(erpCardT40)).toBe(true);
		expect(queryStock(ctx, { ...read, rows: [] })).toMatchObject({
			rows: [], groups: [], total: { onHand: 0, reserved: 0, available: 0 }
		});
		expect(queryStock(ctx, { ...read, rows: [row] })).toMatchObject({
			rows: [{ ...row, available: 3 }],
			groups: [{ ...slot, onHand: 5, reserved: 2, available: 3 }],
			total: { onHand: 5, reserved: 2, available: 3 }
		});
	});

	it('combines fragments only within a location, lot and owner and omits restricted data', () => {
		const rows = [
			{ ...row, companyId: 'co2' }, { ...row, warehouseId: 'south' },
			{ ...row, productId: 'item2' }, { ...row, locationId: 'restricted' },
			{ ...row, rowId: 'r4', lotId: null }, { ...row, rowId: 'r5', ownerId: null },
			third, second, { ...row, restrictedCost: 42 }
		];
		const result = queryStock(ctx, { ...read, rows });
		expect(result?.rows.map((item) => item.rowId)).toEqual(['r1', 'r2', 'r3', 'r4', 'r5']);
		expect(result?.rows[0]).toEqual({ ...row, available: 3 });
		expect(result?.groups).toEqual([
			{ ...slot, lotId: null, onHand: 5, reserved: 2, available: 3 },
			{ ...slot, ownerId: null, onHand: 5, reserved: 2, available: 3 },
			{ ...slot, onHand: 8, reserved: 3, available: 5 },
			{ ...slot, locationId: 'bin2', onHand: 10, reserved: 4, available: 6 }
		]);
		expect(result?.total).toEqual({ onHand: 28, reserved: 11, available: 17 });
		expect(queryStock(ctx, { ...read, locationIds: ['bin1'] })?.total)
			.toEqual({ onHand: 8, reserved: 3, available: 5 });
	});

	it('freezes detached projections and leaves caller data editable and in its original order', () => {
		const mutable = { ...row };
		const rows = [second, mutable];
		const locationIds = ['bin2', 'bin1'];
		const result = queryStock(ctx, { ...read, rows, locationIds });
		expect(result).not.toBeNull();
		for (const part of [result, result?.scope, result?.total, result?.groups, result?.groups[0],
			result?.locationIds, result?.rows, result?.rows[0]]) expect(Object.isFrozen(part)).toBe(true);
		expect(rows[0]).toBe(second);
		expect(locationIds[0]).toBe('bin2');
		mutable.onHand = 0;
		rows.pop();
		locationIds.pop();
		expect(result?.rows).toEqual([{ ...row, available: 3 }, { ...second, available: 2 }]);
		expect(result?.locationIds).toEqual(['bin1', 'bin2']);
		expect(Object.isFrozen(ctx.product)).toBe(false);
		expect(Object.isFrozen(grant)).toBe(false);
	});

	it('denies invalid actors, stale product or stock receipts and ambiguous or inactive grants', () => {
		const invalid: readonly Partial<T40Context>[] = [
			{ actorId: '' }, { actorId: 'keeper2' }, { role: 'other' as T40Context['role'] },
			{ companyId: 'co2' }, { asOf: '2024-02-30' }, { stockRevision: 8 },
			{ product: { ...ctx.product, productRevision: 4 } },
			{ product: { ...ctx.product, receiptId: '' } },
			{ product: { ...ctx.product, companyId: 'co2' } },
			{ product: { ...ctx.product, unitId: 'box' } },
			{ grants: [] }, { grants: [grant] }, { grants: [...ctx.grants, grant] },
			{ grants: [...ctx.grants, { ...grant, receiptId: 'new', revoked: true }] }
		];
		for (const change of invalid) expect(queryStock({ ...ctx, ...change }, read)).toBeNull();
		for (const change of [
			{ expiresOn: ctx.asOf }, { expiresOn: '2024-05-01' }, { expiresOn: '2024-06-31' },
			{ revoked: true }, { companyId: 'co2' }, { warehouseId: 'south' }, { receiptId: '' },
			{ receiptId: 'grant2' }, { receiptId: 'new', locationId: 'bin2' }
		]) {
			const grants = [{ ...grant, ...change }, ...ctx.grants.slice(1)];
			expect(queryStock({ ...ctx, grants }, read)).toBeNull();
		}
	});

	it('fails closed on incomplete, invalid, duplicate and contradictory stock evidence', () => {
		const invalid: readonly Partial<T40Read>[] = [
			{ complete: false }, { receiptId: '' }, { receiptId: grant.receiptId },
			{ locationIds: [] }, { locationIds: ['bin1', 'bin1'] }, { locationIds: ['restricted'] },
			{ warehouseId: 'south' }, { companyId: 'co2' }, { stockRevision: NaN },
			{ rows: [row, row] }, { rows: [row, { ...row, reserved: 3 }] },
			{ rows: [row, { ...second, onHand: Number.MAX_SAFE_INTEGER }] }
		];
		for (const change of invalid) expect(queryStock(ctx, { ...read, ...change })).toBeNull();
		for (const change of [
			{ rowId: ' ' }, { rowId: 'r1\n' }, { ownerId: 'a/b' }, { lotId: '' },
			{ productRevision: 2 }, { stockRevision: 6 }, { unitId: 'box' }, { onHand: -1 },
			{ reserved: -1 }, { reserved: 8 }, { available: 4 }, { reserved: 0.5 },
			{ onHand: NaN }, { reserved: Infinity }, { available: -Infinity }
		]) expect(queryStock(ctx, { ...read, rows: [{ ...row, ...change }] })).toBeNull();
	});
});

const left = {
	frozen: true, conditionId: 'race1', sideReceiptId: 'left', moveId: 'm1',
	orderId: 'order1', lineId: 'line1', quantity: 4
} as const;
const right = {
	...left, sideReceiptId: 'right', moveId: 'm2', orderId: 'order2', lineId: 'line2'
} as const;
const reference = {
	...scope, ...slot, frozen: true, receiptId: 'reference', conditionId: 'race1',
	kind: 'different-order', moves: [left, right], onHand: 5, reserved: 8, available: -3
} as const;
const readback: T40Contention = { ...reference, receiptId: 'readback', moves: [right, left] };

describe('T40.AC2 independent stock and contention readbacks', () => {
	it('ignores row ordering but rejects reused receipts, scope drift and offsetting changes', () => {
		expect(recheckStock(ctx, read, repeat)?.total).toEqual({ onHand: 18, reserved: 7, available: 11 });
		const invalid: readonly Partial<T40Read>[] = [
			{ receiptId: read.receiptId }, { receiptId: '' }, { stockRevision: 6 },
			{ rows: [row, second] }, { rows: [row, second, { ...third, lotId: 'lot2' }] },
			{ rows: [{ ...row, reserved: 1 }, { ...second, reserved: 2 }, third] }
		];
		for (const change of invalid) expect(recheckStock(ctx, read, { ...repeat, ...change })).toBeNull();
		expect(recheckStock(ctx, { ...read, rows: [] }, {
			...repeat, rows: [], locationIds: ['bin1']
		})).toBeNull();
	});

	it('keeps the frozen observation separate from the product rule and distinguishes order keys', () => {
		const result = reconcileContention(ctx, reference, readback);
		expect(result).toMatchObject({
			kind: 'different-order', observation: { onHand: 5, reserved: 8, available: -3 },
			productDifference: 'overbooking-prohibited', executionAllowed: false
		});
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result?.observation)).toBe(true);
		expect(result?.moves).toEqual(reference.moves);
		expect(result?.moves[0]).not.toBe(left);
		expect(Object.isFrozen(result?.moves)).toBe(true);
		expect(Object.isFrozen(result?.moves[0])).toBe(true);
		expect(Object.isFrozen(reference.moves)).toBe(false);
		expect(Object.isFrozen(left)).toBe(false);
		const same = {
			...reference, kind: 'same-order', conditionId: 'race2', receiptId: 'same',
			moves: [
				{ ...left, conditionId: 'race2', moveId: 'm3', sideReceiptId: 'third' },
				{ ...right, conditionId: 'race2', moveId: 'm4', sideReceiptId: 'fourth', orderId: left.orderId }
			]
		} as const;
		const sameRepeat = { ...same, receiptId: 'same-repeat' };
		expect(reconcileContention(ctx, same, sameRepeat)?.kind).toBe('same-order');
		expect(reconcileContention(ctx, same, readback)).toBeNull();
		expect(reconcileContention(ctx, reference, sameRepeat)).toBeNull();
		expect(reconcileContention(ctx, same, {
			...sameRepeat, moves: [same.moves[0], { ...same.moves[1], lineId: left.lineId }]
		})).toBeNull();
	});

	it('requires both frozen sides, matching receipts, moves, dimensions and arithmetic', () => {
		const invalid: readonly Partial<T40Contention>[] = [
			{ kind: 'same-order' }, { kind: 'unknown' as T40Contention['kind'] },
			{ receiptId: '' }, { receiptId: reference.receiptId }, { conditionId: 'race2' },
			{ stockRevision: 6 }, { locationId: 'restricted' }, { ownerId: null },
			{ onHand: 6 }, { reserved: 7 }, { available: 0 }, { available: NaN },
			{ moves: [left, left] }, { moves: [left, { ...right, frozen: false }] },
			{ moves: [left, { ...right, conditionId: 'race2' }] },
			{ moves: [left, { ...right, sideReceiptId: '' }] },
			{ moves: [left, { ...right, sideReceiptId: left.sideReceiptId }] },
			{ moves: [left, { ...right, sideReceiptId: 'changed' }] },
			{ moves: [left, { ...right, moveId: left.moveId }] },
			{ moves: [left, { ...right, quantity: Infinity }] },
			{ moves: [{ ...left, quantity: 3 }, { ...right, quantity: 5 }] }
		];
		for (const change of invalid) {
			expect(reconcileContention(ctx, reference, { ...readback, ...change })).toBeNull();
		}
		expect(reconcileContention(ctx, { ...reference, frozen: false }, readback)).toBeNull();
		expect(reconcileContention(ctx, { ...reference, available: 0 }, { ...readback, available: 0 }))
			.toBeNull();
	});
});

describe('T40.AC3 production overbooking stays prohibited', () => {
	const proposal: T40Proposal = {
		...scope, ...slot, orderId: 'order3', lineId: 'line3', policy: 'undecided', quantity: 5
	};

	it('limits previews to the exact bucket even when the warehouse has spare stock', () => {
		expect(previewReservation(ctx, read, repeat, proposal)).toEqual({
			status: 'within-availability', available: 5, executionAllowed: false
		});
		for (const policy of ['undecided', 'forbid-overbooking'] as const) {
			const blocked = previewReservation(ctx, read, repeat, { ...proposal, policy, quantity: 6 });
			expect(blocked).toEqual({ status: 'blocked-overbooking', available: 5, executionAllowed: false });
			expect(Object.isFrozen(blocked)).toBe(true);
		}
		expect(previewReservation(ctx, read, repeat, { ...proposal, ownerId: null })).toEqual({
			status: 'blocked-overbooking', available: 0, executionAllowed: false
		});
	});

	it('rejects unknown policy, invalid keys, stale reads, revoked access and unsafe quantities', () => {
		const invalid: readonly Partial<T40Proposal>[] = [
			{ policy: 'allow' as T40Proposal['policy'] }, { orderId: '' }, { lineId: ' ' },
			{ companyId: 'co2' }, { locationId: 'restricted' }, { stockRevision: 6 },
			{ productRevision: 2 }, { quantity: 0 }, { quantity: -1 }, { quantity: NaN },
			{ quantity: Infinity }, { quantity: 1.5 }, { quantity: Number.MAX_SAFE_INTEGER + 1 }
		];
		for (const change of invalid) {
			expect(previewReservation(ctx, read, repeat, { ...proposal, ...change })).toBeNull();
		}
		expect(previewReservation(ctx, read, read, proposal)).toBeNull();
		const grants = ctx.grants.map((entry) => ({ ...entry, revoked: true }));
		expect(previewReservation({ ...ctx, grants }, read, repeat, proposal)).toBeNull();
	});
});
