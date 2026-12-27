/** Stage-0 pure synthetic TypeScript ERP boundary model. No live execution. */
export const erpCardT41 = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

const axes = ['productId', 'warehouseId', 'locationId', 'lotId', 'ownerId', 'unitId'] as const;
type Dimensions = Readonly<Record<(typeof axes)[number], string>>;
type OrderLine = Readonly<{
	lineId: string;
	kind: 'physical';
	dimensions: Dimensions;
	ordered: number;
}>;

type Link = Readonly<{
	lineId: string;
	dimensions: Dimensions;
	reservationId: string;
	/** Shared free quantity before this order's opening reservations. */
	available: number;
	reserved: number;
}>;

type Scope = Readonly<{ companyId: string; orderId: string }>;
type Versions = Readonly<{ orderRevision: number; stockRevision: number }>;
type Action = Readonly<{
	actionId: string;
	lineId: string;
	quantity: number;
}> & (
	| Readonly<{ kind: 'reserve' | 'pick' | 'ship' | 'cancel'; shipmentId: null }>
	| Readonly<{ kind: 'return'; shipmentId: string }>
);
type Receipt = Scope & Versions & Action & Readonly<{
	receiptId: string;
	reservationId: string;
	status: 'accepted' | 'rejected';
	reservationDelta: number;
	onHandDelta: number;
}>;

export type ErpCardT41Scenario = Readonly<{
	asOf: string;
	actorId: string;
	grant: Readonly<{
		actorId: string;
		companyId: string;
		role: 'fulfillment' | 'viewer';
		revoked: boolean;
		expiresOn: string;
	}>;
	order: Scope & Readonly<{
		receiptId: string;
		status: 'confirmed' | 'draft';
		revision: number;
		lineCount: number;
		lines: readonly OrderLine[];
	}>;
	stock: Scope & Versions & Readonly<{
		receiptId: string;
		bridge: 'enabled' | 'disabled';
		policy: 'partial' | 'full';
		links: readonly Link[];
	}>;
	expected: Versions;
	actions: readonly Action[];
	receipts: readonly Receipt[];
}>;

type Balance = Readonly<{
	pending: number;
	reserved: number;
	picked: number;
	shipped: number;
	cancelled: number;
	returned: number;
}>;
type Line = OrderLine & Balance & Readonly<{ reservationId: string }>;
type Movement = Action & Readonly<{
	receiptId: string;
	reservationId: string;
	reservationDelta: number;
	onHandDelta: number;
}>;
type Pool = Readonly<{ opening: number; free: number; dimensions: Dimensions }>;
type Blocker = 'grant' | 'order' | 'stock' | 'revision' | 'link' | 'action' | 'receipt' | 'quantity';

function blocked(reason: Blocker) {
	return Object.freeze({ ...erpCardT41, status: 'blocked', reason, projection: null } as const);
}

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function complete(rows: readonly unknown[], count?: number): boolean {
	return Array.isArray(rows) && rows.length > 0 && (count === undefined || rows.length === count);
}

function claim(ids: Set<string>, value: string): boolean {
	if (!id(value) || ids.has(value)) return false;
	ids.add(value);
	return true;
}

function dimensionsOf(line: OrderLine, link: Link): Dimensions | null {
	const d = line.dimensions;
	if (!axes.every(axis => id(d?.[axis]) && d[axis] === link.dimensions?.[axis])) return null;
	const { productId, warehouseId, locationId, lotId, ownerId, unitId } = d;
	return Object.freeze({ productId, warehouseId, locationId, lotId, ownerId, unitId });
}

function poolKey(dimensions: Dimensions): string {
	return axes.map(axis => dimensions[axis]).join('|');
}

// Reserved includes picked units. Only a shipment consumes physical stock.
function advance(line: Line, action: Action, free: number): Line | null {
	const { pending, reserved, picked, shipped, cancelled, returned } = line;
	const q = action.quantity;
	switch (action.kind) {
		case 'reserve':
			if (q > free || q > pending - reserved) return null;
			return { ...line, reserved: reserved + q };
		case 'pick':
			if (q > reserved - picked) return null;
			return { ...line, picked: picked + q };
		case 'ship':
			if (q > picked) return null;
			return {
				...line, pending: pending - q, reserved: reserved - q,
				picked: picked - q, shipped: shipped + q
			};
		case 'cancel': {
			if (q > pending) return null;
			// Cancel unreserved demand first, then release holds, unpicking only if necessary.
			const remaining = pending - q;
			return {
				...line, pending: remaining, cancelled: cancelled + q,
				reserved: Math.min(reserved, remaining), picked: Math.min(picked, remaining)
			};
		}
		case 'return':
			if (q > shipped - returned) return null;
			return { ...line, returned: returned + q };
		default:
			return null;
	}
}

/** Replay one ordered, atomic batch against a confirmed T38 order and T40 allocation. */
export function modelErpCardT41(input: ErpCardT41Scenario) {
	if (!input) return blocked('grant');
	const { grant, order, stock, expected, actions, receipts } = input;
	if (!grant || !id(input.actorId) || input.actorId !== grant.actorId ||
		grant.role !== 'fulfillment' || grant.revoked !== false ||
		!day(input.asOf) || !day(grant.expiresOn) || input.asOf >= grant.expiresOn ||
		!id(grant.companyId) || grant.companyId !== order?.companyId) return blocked('grant');

	const evidence = new Set<string>();
	if (!id(order.orderId) || !claim(evidence, order.receiptId) || order.status !== 'confirmed' ||
		!positive(order.lineCount) || !complete(order.lines, order.lineCount)) return blocked('order');
	if (!stock || !claim(evidence, stock.receiptId) || stock.companyId !== order.companyId ||
		stock.orderId !== order.orderId || stock.bridge !== 'enabled' ||
		(stock.policy !== 'partial' && stock.policy !== 'full') ||
		!complete(stock.links, order.lineCount)) return blocked('stock');
	if (!positive(order.revision) || !positive(stock.stockRevision) ||
		order.revision !== stock.orderRevision || expected?.orderRevision !== order.revision ||
		expected.stockRevision !== stock.stockRevision) return blocked('revision');

	const links = new Map<string, Link>();
	const reservations = new Set<string>();
	for (const link of stock.links) {
		if (!id(link?.lineId) || links.has(link.lineId) ||
			!claim(reservations, link.reservationId)) return blocked('link');
		links.set(link.lineId, link);
	}

	const lines = new Map<string, Line>();
	const pools = new Map<string, Pool>();
	for (const line of order.lines) {
		if (!id(line?.lineId) || lines.has(line.lineId) || line.kind !== 'physical' ||
			!positive(line.ordered)) return blocked('order');
		const link = links.get(line.lineId);
		if (!link) return blocked('link');
		const dimensions = dimensionsOf(line, link);
		if (!dimensions) return blocked('link');
		const { available, reserved, reservationId } = link;
		const key = poolKey(dimensions);
		const pool = pools.get(key) ?? { opening: available, free: available, dimensions };
		if (!Number.isSafeInteger(available) || available < 0 || available !== pool.opening ||
			!Number.isSafeInteger(reserved) || reserved < 0 || reserved > pool.free ||
			reserved > line.ordered || (stock.policy === 'full' && reserved !== line.ordered)) {
			return blocked('stock');
		}
		pools.set(key, { ...pool, free: pool.free - reserved });
		lines.set(line.lineId, {
			lineId: line.lineId, kind: 'physical', dimensions, reservationId, ordered: line.ordered,
			pending: line.ordered, reserved, picked: 0, shipped: 0, cancelled: 0, returned: 0
		});
	}

	if (!complete(actions)) return blocked('action');
	if (!complete(receipts, actions.length)) return blocked('receipt');
	const proofs = new Map<string, Receipt>();
	for (const receipt of receipts) {
		if (!id(receipt?.actionId) || proofs.has(receipt.actionId) ||
			!claim(evidence, receipt.receiptId)) return blocked('receipt');
		proofs.set(receipt.actionId, receipt);
	}

	const movements: Movement[] = [];
	const shipments = new Map<string, Readonly<{ lineId: string; remaining: number }>>();
	for (const action of actions) {
		if (!id(action?.actionId) || !positive(action.quantity) ||
			(action.kind === 'return' ? !id(action.shipmentId) : action.shipmentId !== null)) {
			return blocked('action');
		}
		const line = lines.get(action.lineId);
		if (!line) return blocked('action');
		const proof = proofs.get(action.actionId);
		if (!proof || proof.status !== 'accepted' || proof.companyId !== order.companyId ||
			proof.orderId !== order.orderId || proof.orderRevision !== order.revision ||
			proof.stockRevision !== stock.stockRevision || proof.lineId !== line.lineId ||
			proof.reservationId !== line.reservationId || proof.kind !== action.kind ||
			proof.quantity !== action.quantity || proof.shipmentId !== action.shipmentId) {
			return blocked('receipt');
		}
		proofs.delete(action.actionId);
		const key = poolKey(line.dimensions);
		const pool = pools.get(key);
		if (!pool) return blocked('link');
		const next = advance(line, action, pool.free);
		if (!next) return blocked('quantity');
		const { actionId, lineId, quantity } = action;
		if (action.kind === 'ship') {
			shipments.set(actionId, { lineId, remaining: quantity });
		} else if (action.kind === 'return') {
			const shipment = shipments.get(action.shipmentId);
			if (!shipment || shipment.lineId !== lineId || quantity > shipment.remaining) {
				return blocked('quantity');
			}
			shipments.set(action.shipmentId, { lineId, remaining: shipment.remaining - quantity });
		}

		const reservationDelta = next.reserved - line.reserved;
		const onHandDelta = (next.returned - line.returned) - (next.shipped - line.shipped);
		if (proof.reservationDelta !== reservationDelta || proof.onHandDelta !== onHandDelta) {
			return blocked('receipt');
		}
		pools.set(key, { ...pool, free: pool.free + (onHandDelta - reservationDelta) });
		lines.set(lineId, next);
		const operation = action.kind === 'return'
			? { kind: action.kind, shipmentId: action.shipmentId } as const
			: { kind: action.kind, shipmentId: null } as const;
		movements.push(Object.freeze({
			...operation, actionId, lineId, quantity, receiptId: proof.receiptId,
			reservationId: line.reservationId, reservationDelta, onHandDelta
		}));
	}

	const projection = Object.freeze({
		companyId: order.companyId, orderId: order.orderId, orderRevision: order.revision,
		stockRevision: stock.stockRevision, orderReceiptId: order.receiptId, stockReceiptId: stock.receiptId,
		policy: stock.policy,
		lines: Object.freeze(Array.from(lines.values(), line => Object.freeze(line))),
		stock: Object.freeze(Array.from(pools.values(), pool => Object.freeze(pool))),
		movements: Object.freeze(movements),
		queuedIntents: Object.freeze(movements.map(move => Object.freeze({
			actionId: move.actionId, lineId: move.lineId, receiptId: move.receiptId
		})))
	});
	return Object.freeze({ ...erpCardT41, status: 'modeled', projection } as const);
}
