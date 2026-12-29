import { describe, expect, it } from 'vitest';
import { erpCardT41, modelErpCardT41, type ErpCardT41Scenario } from './erpCardT41';

type Action = ErpCardT41Scenario['actions'][number];
type Receipt = ErpCardT41Scenario['receipts'][number];
type Step = readonly [action: Action, reservationDelta: number, onHandDelta: number];

const dimensions = {
	productId: 'item-1', warehouseId: 'warehouse-1', locationId: 'bin-1',
	lotId: 'lot-1', ownerId: 'owner-1', unitId: 'each'
} as const;
const scope = { companyId: 'company-1', orderId: 'order-1' } as const;
const expected = { orderRevision: 7, stockRevision: 12 } as const;
const grant = {
	actorId: 'actor-1', companyId: scope.companyId, role: 'fulfillment',
	revoked: false, expiresOn: '2024-07-01'
} as const;
const lineA = { lineId: 'a', kind: 'physical', dimensions, ordered: 7 } as const;
const lineB = { ...lineA, lineId: 'b', ordered: 3 } as const;
const linkA = { lineId: 'a', dimensions, reservationId: 'hold-a', available: 8, reserved: 5 } as const;
const linkB = { ...linkA, lineId: 'b', reservationId: 'hold-b', reserved: 3 } as const;
const order = {
	...scope, receiptId: 't38', revision: 7, status: 'confirmed', lineCount: 2, lines: [lineA, lineB]
} as const;
const stock = {
	...scope, ...expected, receiptId: 't40', bridge: 'enabled', policy: 'partial', links: [linkB, linkA]
} as const;
const pick = { actionId: 'pick-a', lineId: 'a', kind: 'pick', quantity: 4, shipmentId: null } as const;
const ship = { ...pick, actionId: 'ship-a', kind: 'ship', quantity: 3 } as const;
const cancel = { ...pick, actionId: 'cancel-a', kind: 'cancel' } as const;
const reverse = {
	...pick, actionId: 'return-a', kind: 'return', quantity: 2, shipmentId: ship.actionId
} as const;
const pickB = { ...pick, actionId: 'pick-b', lineId: 'b', quantity: 2 } as const;
const shipB = { ...ship, actionId: 'ship-b', lineId: 'b', quantity: 2 } as const;
const cancelB = { ...cancel, actionId: 'cancel-b', lineId: 'b', quantity: 3 } as const;
const lifecycle = [
	[pick, 0, 0], [ship, -3, -3], [cancel, -2, 0], [reverse, 0, 2], [pickB, 0, 0], [shipB, -2, -2]
] as const satisfies readonly Step[];

function scenario(steps: readonly Step[] = lifecycle): ErpCardT41Scenario {
	return {
		asOf: '2024-06-15', actorId: 'actor-1', grant, order, stock, expected,
		actions: steps.map(([action]) => action),
		receipts: steps.map(([action, reservationDelta, onHandDelta]): Receipt => ({
			...scope, ...expected, ...action, status: 'accepted',
			receiptId: 'proof-' + action.actionId, reservationId: 'hold-' + action.lineId,
			reservationDelta, onHandDelta
		}))
	};
}

function projected(input: ErpCardT41Scenario) {
	const result = modelErpCardT41(input);
	if (result.status === 'blocked') throw new Error('Unexpected blocker ' + result.reason);
	return result.projection;
}

function reject(input: ErpCardT41Scenario, reason?: 'quantity' | 'receipt') {
	const result = modelErpCardT41(input);
	expect(result).toStrictEqual({
		...erpCardT41, status: 'blocked', reason: reason ?? expect.stringMatching(/^[a-z]+$/), projection: null
	});
	expect(Object.isFrozen(result)).toBe(true);
}

function expectFrozen(value: unknown) {
	if (typeof value !== 'object' || value === null) return;
	expect(Object.isFrozen(value)).toBe(true);
	for (const child of Object.values(value)) expectFrozen(child);
}

describe('T41.AC1 synthetic order and reservation evidence', () => {
	it('stays off and joins a complete order to reordered stock links and receipts by ID', () => {
		const input = scenario();
		const result = modelErpCardT41({ ...input, receipts: [...input.receipts].reverse() });
		expect(erpCardT41).toStrictEqual({ enabled: false, g0Status: 'no-go', liveVerification: 'pending' });
		expectFrozen(erpCardT41);
		expect(result).toMatchObject({ ...erpCardT41, status: 'modeled' });
		expect(result.projection?.lines).toMatchObject([
			{ lineId: 'a', reservationId: 'hold-a', dimensions },
			{ lineId: 'b', reservationId: 'hold-b', dimensions }
		]);
	});

	it('requires a current company grant and an exact calendar day before expiry', () => {
		const input = scenario();
		for (const change of [
			{ actorId: 'actor-2' }, { companyId: 'company-2' }, { revoked: true },
			{ role: 'viewer' }, { role: 'unknown' }, { expiresOn: '2024-06-15' },
			{ expiresOn: '2024-06-14' }, { expiresOn: '2024-06-31' }
		] as const) {
			reject({ ...input, grant: { ...grant, ...change } as typeof input.grant });
		}
		reject({ ...input, asOf: '2024-02-30' });
	});

	it('blocks invalid identity, missing evidence, stale snapshots and incomplete or duplicate rows', () => {
		const input = scenario();
		for (const receiptId of ['', ' ', 'two words', 'a\nb', 'x'.repeat(65)]) {
			reject({ ...input, order: { ...order, receiptId } });
		}
		for (const change of [
			{ status: 'draft' }, { orderId: '' }, { revision: 0 }, { lines: [lineA] },
			{ lines: [lineA, lineA] }, { lines: [lineA, { ...lineB, kind: 'service' }] }
		] as const) {
			reject({ ...input, order: { ...order, ...change } as typeof input.order });
		}
		for (const change of [
			{ receiptId: '' }, { receiptId: order.receiptId }, { companyId: 'company-2' },
			{ orderId: 'order-2' }, { bridge: 'disabled' }, { bridge: 'other' }, { policy: 'other' },
			{ orderRevision: 6 }, { links: [linkA] }, { links: [linkA, linkA] },
			{ links: [linkA, { ...linkB, reservationId: linkA.reservationId }] }
		] as const) {
			reject({ ...input, stock: { ...stock, ...change } as typeof input.stock });
		}
		reject({ ...input, expected: { ...expected, orderRevision: 6 } });
		reject({ ...input, expected: { ...expected, stockRevision: 11 } });
	});

	it.each(Object.keys(dimensions))('isolates stock by %s and rejects a mismatched binding', axis => {
		const other = { ...dimensions, [axis]: 'other' };
		const input = {
			...scenario(), stock: { ...stock, links: [linkA, { ...linkB, dimensions: other }] }
		};
		reject(input);
		const result = projected({ ...input, order: { ...order, lines: [lineA, { ...lineB, dimensions: other }] } });
		expect(result.stock).toEqual([
			{ dimensions, opening: 8, free: 7 }, { dimensions: other, opening: 8, free: 5 }
		]);
	});

	it('checks full reservation policy and counts shared availability once', () => {
		const input = scenario();
		const full = { ...stock, policy: 'full' } as const;
		reject({ ...input, stock: full });
		const fullyReserved = { ...order, lines: [{ ...lineA, ordered: 5 }, lineB] };
		expect(projected({ ...scenario([[pick, 0, 0]]), stock: full, order: fullyReserved }).stock)
			.toEqual([{ dimensions, opening: 8, free: 0 }]);
		reject({ ...input, stock: { ...stock, links: [linkA, { ...linkB, available: 9 }] } });
		reject({ ...input, stock: { ...stock, links: [{ ...linkA, reserved: 6 }, linkB] } });
	});
});

describe('T41.AC2 picking, shipment, cancellation and independent returns', () => {
	it('keeps picked units reserved, charges shipment once and only releases the undelivered hold', () => {
		const partial = projected(scenario(lifecycle.slice(0, 2)));
		expect(partial.lines[0]).toMatchObject({
			ordered: 7, pending: 4, reserved: 2, picked: 1, shipped: 3, cancelled: 0, returned: 0
		});
		expect(partial.stock[0].free).toBe(0);
		const cancelled = projected(scenario(lifecycle.slice(0, 3)));
		expect(cancelled.stock[0].free).toBe(2);
		expect(cancelled.lines[0]).toMatchObject({ picked: 0, cancelled: 4, returned: 0 });
		const final = projected(scenario());
		expect(final.lines).toEqual([
			{ ...lineA, reservationId: 'hold-a', pending: 0, reserved: 0, picked: 0, shipped: 3, cancelled: 4, returned: 2 },
			{ ...lineB, reservationId: 'hold-b', pending: 1, reserved: 1, picked: 0, shipped: 2, cancelled: 0, returned: 0 }
		]);
		expect(final.stock).toEqual([{ dimensions, opening: 8, free: 4 }]);
		expect(final.movements.map(m => [m.actionId, m.reservationDelta, m.onHandDelta]))
			.toEqual(lifecycle.map(([a, held, physical]) => [a.actionId, held, physical]));
		expect(final.queuedIntents).toEqual(scenario().receipts.map(({ actionId, lineId, receiptId }) =>
			({ actionId, lineId, receiptId })));
	});

	it('blocks double allocation of the last two units even with distinct accepted receipts', () => {
		const shared = { ...stock, links: [linkA, { ...linkB, reserved: 1 }] };
		const reserveA = { ...pick, kind: 'reserve', actionId: 'reserve-a', quantity: 2 } as const;
		const reserveB = { ...pickB, kind: 'reserve', actionId: 'reserve-b' } as const;
		for (const [first, second] of [[reserveA, reserveB], [reserveB, reserveA]] as const) {
			const single = projected({ ...scenario([[first, 2, 0]]), stock: shared });
			expect(single.stock).toStrictEqual([{ dimensions, opening: 8, free: 0 }]);
			reject({ ...scenario([[first, 2, 0], [second, 2, 0]]), stock: shared }, 'quantity');
		}
	});

	it('blocks a second reservation for fully covered demand even with stock left', () => {
		const reserve = { ...pick, kind: 'reserve', actionId: 'reserve-a', quantity: 2 } as const;
		const steps = [[cancelB, -3, 0], [reserve, 2, 0]] as const satisfies readonly Step[];
		const result = projected(scenario(steps));
		expect(result.lines[0]).toMatchObject({ pending: 7, reserved: 7 });
		expect(result.stock[0].free).toBe(1);
		const extra = { ...reserve, actionId: 'reserve-again', quantity: 1 };
		reject(scenario([...steps, [extra, 1, 0]]), 'quantity');
	});

	it('releases only held units once when cancelling every line of a partially reserved order', () => {
		const cancelA = { ...cancel, quantity: 7 };
		const steps = [[pick, 0, 0], [cancelA, -5, 0], [cancelB, -3, 0]] as const satisfies readonly Step[];
		const result = projected(scenario(steps));
		expect(result.lines).toMatchObject([
			{ lineId: 'a', pending: 0, reserved: 0, picked: 0, cancelled: 7 },
			{ lineId: 'b', pending: 0, reserved: 0, picked: 0, cancelled: 3 }
		]);
		expect(result.movements.slice(1)).toMatchObject([
			{ reservationId: 'hold-a', reservationDelta: -5, onHandDelta: 0 },
			{ reservationId: 'hold-b', reservationDelta: -3, onHandDelta: 0 }
		]);
		expect(result.stock).toStrictEqual([{ dimensions, opening: 8, free: 8 }]);
		reject(scenario([...steps, [{ ...cancelB, actionId: 'cancel-b-again' }, -3, 0]]), 'quantity');
		for (const delta of [-4, -7]) {
			reject(scenario([steps[0], [cancelA, delta, 0], steps[2]]), 'receipt');
		}
	});

	it('can reserve released stock on another line, only after the release', () => {
		const reserve = { ...pickB, kind: 'reserve', actionId: 'reserve-b' } as const;
		const limited = {
			...stock, links: [{ ...linkA, available: 6 }, { ...linkB, available: 6, reserved: 1 }]
		};
		reject({ ...scenario([[reserve, 2, 0], [cancel, -2, 0]]), stock: limited });
		const result = projected({ ...scenario([[cancel, -2, 0], [reserve, 2, 0], [pickB, 0, 0]]), stock: limited });
		expect(result.lines[1]).toMatchObject({ reserved: 3, picked: 2 });
		expect(result.stock[0].free).toBe(0);
	});

	it('cancels unreserved demand without crediting stock or disturbing picks', () => {
		const short = { ...cancel, quantity: 2 };
		const result = projected(scenario([[pick, 0, 0], [short, 0, 0]]));
		expect(result.lines[0]).toMatchObject({ pending: 5, reserved: 5, picked: 4, cancelled: 2 });
		expect(result.stock[0].free).toBe(0);
		reject(scenario([[pick, 0, 0], [short, -2, 0]]));
	});

	it('limits each reversal to its own shipment even across split picks and returns', () => {
		const split: readonly Step[] = [
			[pick, 0, 0], [ship, -3, -3],
			[{ ...pick, actionId: 'pick-next', quantity: 1 }, 0, 0],
			[{ ...ship, actionId: 'ship-next', quantity: 2 }, -2, -2], [reverse, 0, 2]
		];
		const again = { ...reverse, actionId: 'return-next' };
		reject(scenario([...split, [again, 0, 2]]));
		reject(scenario([...split, [{ ...again, shipmentId: 'missing' }, 0, 2]]));
		reject(scenario([...split, [pickB, 0, 0], [shipB, -2, -2], [{ ...again, shipmentId: 'ship-b' }, 0, 2]]));
		const result = projected(scenario([...split, [{ ...again, shipmentId: 'ship-next' }, 0, 2]]));
		expect(result.lines[0]).toMatchObject({ shipped: 5, returned: 4, pending: 2, cancelled: 0 });
	});

	it('rejects over-picking, unpicked shipments, cancellation of shipped units and replay', () => {
		reject(scenario([]));
		reject(scenario([[{ ...pick, quantity: 0 }, 0, 0]]));
		reject(scenario([[{ ...pick, quantity: 6 }, 0, 0]]));
		reject(scenario([[ship, -3, -3]]));
		reject(scenario([[pick, 0, 0], [ship, -3, -3], [{ ...ship, actionId: 'ship-again' }, -3, -3]]));
		reject(scenario([[pick, 0, 0], [ship, -3, -3], [{ ...cancel, quantity: 5 }, -2, 0]]));
		reject(scenario([...lifecycle, [ship, -3, -3]]));
		reject(scenario([[{ ...pick, kind: 'other' } as unknown as Action, 0, 0]]));
	});

	it.each([NaN, Infinity, -Infinity, -1, 0.5, Number.MAX_SAFE_INTEGER + 1])('rejects invalid quantity %s', quantity => {
		const input = scenario();
		reject(scenario([[{ ...pick, quantity }, 0, 0]]));
		reject({ ...input, order: { ...order, lines: [{ ...lineA, ordered: quantity }, lineB] } });
		reject({ ...input, stock: { ...stock, links: [{ ...linkA, reserved: quantity }, linkB] } });
		reject({ ...input, stock: { ...stock, links: stock.links.map(link => ({ ...link, available: quantity })) } });
	});
});

describe('T41.AC3 atomic projection', () => {
	it('discards order, stock and queued intents on a last-line refusal or inconsistent receipt', () => {
		const input = scenario();
		const prefix = input.receipts.slice(0, -1);
		const last = input.receipts[input.receipts.length - 1];
		expect(projected(scenario(lifecycle.slice(0, -1))).movements).toHaveLength(5);
		reject({ ...input, receipts: prefix });
		reject({ ...input, receipts: [...prefix, prefix[0]] });
		for (const change of [
			{ status: 'rejected' }, { status: 'other' }, { receiptId: '' }, { receiptId: prefix[0].receiptId },
			{ companyId: 'company-2' }, { orderId: 'order-2' }, { lineId: 'a' }, { actionId: 'other' },
			{ orderRevision: 6 }, { stockRevision: 11 }, { reservationId: 'hold-a' }, { kind: 'pick' },
			{ quantity: 1 }, { onHandDelta: -4 }, { reservationDelta: 0 }, { onHandDelta: NaN }
		] as const) {
			reject({ ...input, receipts: [...prefix, { ...last, ...change } as Receipt] });
		}
		reject(scenario([...lifecycle.slice(0, -1), [{ ...shipB, quantity: 3 }, -3, -3]]));
		expect(projected(input).movements).toHaveLength(6);
	});

	it('deeply freezes detached outputs and leaves the fixture mutable', () => {
		const input = structuredClone(scenario());
		const before = structuredClone(input);
		const result = modelErpCardT41(input);
		expect(input).toEqual(before);
		expectFrozen(result);
		expect(Object.isFrozen(input.actions[0])).toBe(false);
		expect(Object.isFrozen(input.receipts[0])).toBe(false);
		expect(Object.isFrozen(input.stock.links[0])).toBe(false);
		expect(Reflect.set(input.order.lines[0].dimensions, 'lotId', 'changed')).toBe(true);
		expect(result.projection?.lines[0].dimensions.lotId).toBe('lot-1');
		expect(result).toEqual(modelErpCardT41(before));
	});
});
