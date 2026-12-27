/** Stage-0 pure synthetic ERP boundary. No result authorizes a stock movement. */
export const erpCardT40 = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Location = Readonly<{ warehouseId: string; locationId: string }>;
type Product = Readonly<{
	companyId: string;
	productId: string;
	productRevision: number;
	unitId: string;
}>;
type Grant = Location & Readonly<{
	receiptId: string;
	actorId: string;
	companyId: string;
	expiresOn: string;
	revoked: boolean;
}>;

export type T40Context = Readonly<{
	actorId: string;
	role: 'warehouse-keeper';
	companyId: string;
	asOf: string;
	grants: readonly Grant[];
	product: Product & Readonly<{ receiptId: string }>;
	stockRevision: number;
}>;

type Scope = Product & Readonly<{ warehouseId: string; stockRevision: number }>;
type Dimensions = Readonly<{ locationId: string; lotId: string | null; ownerId: string | null }>;
type Quantities = Readonly<{ onHand: number; reserved: number; available: number }>;
export type T40Row = Scope & Dimensions & Readonly<{
	rowId: string;
	onHand: number;
	reserved: number;
	available?: number;
}>;
export type T40Read = Scope & Readonly<{
	receiptId: string;
	complete: boolean;
	locationIds: readonly string[];
	rows: readonly T40Row[];
}>;

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function list(value: unknown): boolean {
	return Array.isArray(value);
}

function dimensions(value: Dimensions): boolean {
	return id(value.locationId) && (value.lotId === null || id(value.lotId)) &&
		(value.ownerId === null || id(value.ownerId));
}

function sameScope(a: Scope, b: Scope): boolean {
	return a.companyId === b.companyId && a.productId === b.productId &&
		a.warehouseId === b.warehouseId && a.unitId === b.unitId &&
		a.productRevision === b.productRevision && a.stockRevision === b.stockRevision;
}

function copyScope(read: Scope): Scope {
	return Object.freeze({
		companyId: read.companyId, productId: read.productId, warehouseId: read.warehouseId,
		productRevision: read.productRevision, unitId: read.unitId, stockRevision: read.stockRevision
	});
}

function authorized(
	ctx: T40Context, scope: Scope, locations: readonly string[], readReceipt: string
): boolean {
	const product = ctx?.product;
	if (!product || !scope || ctx.role !== 'warehouse-keeper' || !id(ctx.actorId) ||
		!day(ctx.asOf) || !id(ctx.companyId) || ctx.companyId !== scope.companyId ||
		product.companyId !== ctx.companyId || !id(product.receiptId) ||
		!id(product.productId) || product.productId !== scope.productId ||
		!id(product.unitId) || product.unitId !== scope.unitId ||
		!positive(product.productRevision) || product.productRevision !== scope.productRevision ||
		!positive(ctx.stockRevision) || ctx.stockRevision !== scope.stockRevision ||
		!id(scope.warehouseId) || !list(ctx.grants) || !id(readReceipt) ||
		readReceipt === product.receiptId || !list(locations) || locations.length === 0) return false;

	const receipts = new Set([product.receiptId, readReceipt]);
	const granted = new Set<string>();
	for (const grant of ctx.grants) {
		if (!grant || !id(grant.receiptId) || receipts.has(grant.receiptId) ||
			grant.actorId !== ctx.actorId || grant.companyId !== ctx.companyId ||
			!id(grant.warehouseId) || !id(grant.locationId) || grant.revoked !== false ||
			!day(grant.expiresOn) || grant.expiresOn <= ctx.asOf) return false;
		receipts.add(grant.receiptId);
		const key = grant.warehouseId + '/' + grant.locationId;
		if (granted.has(key)) return false;
		granted.add(key);
	}
	for (const location of locations) {
		if (!id(location) || !granted.delete(scope.warehouseId + '/' + location)) return false;
	}
	return true;
}

function groupKey(d: Dimensions): string {
	return [d.locationId, d.lotId, d.ownerId].join('/');
}

function amounts(onHand: number, reserved: number): Quantities {
	return Object.freeze({ onHand, reserved, available: onHand - reserved });
}

function compare(a: string, b: string): number {
	return a < b ? -1 : a > b ? 1 : 0;
}

/** One warehouse and one T37 base unit. An incomplete or denied read never looks empty. */
export function queryStock(ctx: T40Context, read: T40Read) {
	if (read?.complete !== true || !list(read.rows) ||
		!authorized(ctx, read, read.locationIds, read.receiptId)) return null;

	const scope = copyScope(read);
	const locations = new Set(read.locationIds);
	const seen = new Set<string>();
	const rows: (T40Row & Quantities)[] = [];
	const groups = new Map<string, Dimensions & Quantities>();
	let onHand = 0;
	let reserved = 0;
	for (const row of read.rows) {
		if (!row || !id(row.companyId) || !id(row.productId) || !id(row.warehouseId) ||
			!id(row.locationId)) return null;
		if (row.companyId !== scope.companyId || row.productId !== scope.productId ||
			row.warehouseId !== scope.warehouseId || !locations.has(row.locationId)) continue;
		if (!sameScope(row, scope) || !dimensions(row) || !id(row.rowId) || seen.has(row.rowId) ||
			!Number.isSafeInteger(row.onHand) || !Number.isSafeInteger(row.reserved) ||
			row.reserved < 0 || row.onHand < row.reserved ||
			('available' in row && row.available !== row.onHand - row.reserved)) return null;
		seen.add(row.rowId);
		onHand += row.onHand;
		reserved += row.reserved;
		if (!Number.isSafeInteger(onHand) || !Number.isSafeInteger(reserved)) return null;

		const { locationId, lotId, ownerId, rowId } = row;
		const bucket = { locationId, lotId, ownerId };
		rows.push(Object.freeze({ ...scope, ...bucket, rowId, ...amounts(row.onHand, row.reserved) }));
		const key = groupKey(bucket);
		const prior = groups.get(key);
		groups.set(key, Object.freeze({
			...bucket, ...amounts((prior?.onHand ?? 0) + row.onHand, (prior?.reserved ?? 0) + row.reserved)
		}));
	}
	return Object.freeze({
		scope, receiptId: read.receiptId,
		locationIds: Object.freeze([...locations].sort()),
		rows: Object.freeze(rows.sort((a, b) => compare(a.rowId, b.rowId))),
		groups: Object.freeze([...groups.values()].sort((a, b) => compare(groupKey(a), groupKey(b)))),
		total: amounts(onHand, reserved)
	});
}

/** Compare canonical rows as well as scope, including requested locations with no stock. */
export function recheckStock(ctx: T40Context, initial: T40Read, repeat: T40Read) {
	const first = queryStock(ctx, initial);
	const second = queryStock(ctx, repeat);
	if (!first || !second || first.receiptId === second.receiptId ||
		!sameScope(first.scope, second.scope) ||
		first.locationIds.join('/') !== second.locationIds.join('/') ||
		first.rows.length !== second.rows.length) return null;
	for (const [index, row] of first.rows.entries()) {
		const other = second.rows[index];
		if (!other || row.rowId !== other.rowId || groupKey(row) !== groupKey(other) ||
			row.onHand !== other.onHand || row.reserved !== other.reserved) return null;
	}
	return second;
}

type OrderLine = Readonly<{ orderId: string; lineId: string; quantity: number }>;
type Movement = OrderLine & Readonly<{
	moveId: string;
	sideReceiptId: string;
	conditionId: string;
	frozen: boolean;
}>;
export type T40Contention = Scope & Dimensions & Quantities & Readonly<{
	kind: 'same-order' | 'different-order';
	conditionId: string;
	receiptId: string;
	moves: readonly [Movement, Movement];
}>;

// Only the supplied T10 observation is in scope. Never feed it to the product calculation.
const observation = amounts(5, 8);

function validLine(line: OrderLine): boolean {
	return id(line.orderId) && id(line.lineId) && positive(line.quantity);
}

function validObservation(ctx: T40Context, read: T40Contention): boolean {
	if (!read || !authorized(ctx, read, [read.locationId], read.receiptId) || !dimensions(read) ||
		!id(read.conditionId) || read.onHand !== observation.onHand ||
		read.reserved !== observation.reserved || read.available !== observation.available ||
		!list(read.moves) || read.moves.length !== 2) return false;
	for (const move of read.moves) {
		if (move?.frozen !== true || move.conditionId !== read.conditionId || !validLine(move) ||
			!id(move.moveId) || !id(move.sideReceiptId) || move.sideReceiptId === read.receiptId ||
			move.sideReceiptId === ctx.product.receiptId ||
			ctx.grants.some((grant) => grant.receiptId === move.sideReceiptId)) return false;
	}
	const [a, b] = read.moves;
	const sameOrder = a.orderId === b.orderId;
	return read.kind === (sameOrder ? 'same-order' : 'different-order') &&
		(!sameOrder || a.lineId !== b.lineId) && a.sideReceiptId !== b.sideReceiptId &&
		a.moveId !== b.moveId && a.quantity + b.quantity === read.reserved;
}

/** Each side's receipt binds its frozen movement to the same synthetic interleaving. */
export function reconcileContention(
	ctx: T40Context, reference: T40Contention & Readonly<{ frozen: boolean }>, repeat: T40Contention
) {
	if (reference?.frozen !== true || !validObservation(ctx, reference) ||
		!validObservation(ctx, repeat) || reference.receiptId === repeat.receiptId ||
		reference.conditionId !== repeat.conditionId || reference.kind !== repeat.kind ||
		!sameScope(reference, repeat) || groupKey(reference) !== groupKey(repeat)) return null;
	const moves: Movement[] = [];
	for (const move of reference.moves) {
		const other = repeat.moves.find((candidate) => candidate.moveId === move.moveId);
		if (!other || move.sideReceiptId !== other.sideReceiptId || move.orderId !== other.orderId ||
			move.lineId !== other.lineId || move.quantity !== other.quantity) return null;
		const { moveId, sideReceiptId, conditionId, orderId, lineId, quantity } = move;
		moves.push(Object.freeze({ moveId, sideReceiptId, conditionId, orderId, lineId, quantity, frozen: true }));
	}
	return Object.freeze({
		scope: copyScope(reference), locationId: reference.locationId, lotId: reference.lotId,
		ownerId: reference.ownerId, moves: Object.freeze(moves),
		kind: reference.kind, conditionId: reference.conditionId,
		referenceReceiptId: reference.receiptId, repeatReceiptId: repeat.receiptId,
		observation, productDifference: 'overbooking-prohibited', executionAllowed: false
	} as const);
}

export type T40Proposal = Scope & Dimensions & OrderLine & Readonly<{
	policy: 'undecided' | 'forbid-overbooking';
}>;

/** Even an in-stock preview confers no production permission. */
export function previewReservation(
	ctx: T40Context, initial: T40Read, repeat: T40Read, proposal: T40Proposal
) {
	const checked = recheckStock(ctx, initial, repeat);
	if (!checked || !proposal || !sameScope(checked.scope, proposal) || !dimensions(proposal) ||
		!checked.locationIds.includes(proposal.locationId) || !validLine(proposal) ||
		(proposal.policy !== 'undecided' && proposal.policy !== 'forbid-overbooking')) return null;
	const group = checked.groups.find((entry) => groupKey(entry) === groupKey(proposal));
	const available = group?.available ?? 0;
	return Object.freeze({
		status: proposal.quantity > available ? 'blocked-overbooking' : 'within-availability',
		available, executionAllowed: false
	} as const);
}
