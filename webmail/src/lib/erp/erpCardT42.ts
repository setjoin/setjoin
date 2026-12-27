// Stage-0 pure synthetic TypeScript ERP boundary model. No persistence or live execution.
export const erpCardT42 = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

interface Validity {
	readonly validFrom: string;
	readonly expiresOn: string;
}

export interface T42Grant extends Validity {
	readonly actorId: string;
	readonly companyId: string;
	readonly role: 'buyer' | 'receiver';
	readonly revoked: boolean;
}

interface Action {
	readonly requestId: string;
	readonly actorId: string;
	readonly companyId: string;
	readonly on: string;
	readonly grant: T42Grant | null;
}

export interface T42Line {
	readonly lineId: string;
	readonly revision: number;
	readonly productId: string;
	readonly unitId: string;
	readonly unitCategoryId: string;
	readonly baseUnitsPerUnit: number;
	readonly unitPriceMinor: number;
	readonly quantity: number;
	readonly warehouseId: string;
	readonly locationId: string;
	readonly ownerId: string;
}

export interface T42Quotation {
	readonly quotationId: string;
	readonly companyId: string;
	readonly revision: number;
	readonly supplierId: string;
	readonly supplierRevision: number;
	readonly currency: string;
	readonly lines: readonly T42Line[];
}

interface StockEntry {
	readonly requestId: string;
	readonly companyId: string;
	readonly orderId: string;
	readonly lineId: string;
	readonly lineRevision: number;
	readonly productId: string;
	readonly unitId: string;
	readonly warehouseId: string;
	readonly locationId: string;
	readonly ownerId: string;
	readonly lotId: string;
	readonly kind: 'receive' | 'return';
	readonly returnOf: string | null;
	readonly quantity: number;
}

export interface T42StockReceipt extends StockEntry {
	readonly receiptId: string;
	readonly version: number;
	readonly netAfter: number;
	/** Units reserved against the source receipt before a return. Zero for arrivals. */
	readonly reserved: number;
}

export interface T42Movement extends Action, StockEntry {
	/** Per order line, starting at zero. */
	readonly expectedVersion: number;
	readonly stockReceipt: T42StockReceipt | null;
}

export interface T42Input {
	readonly quotation: T42Quotation;
	readonly reopened: T42Quotation & Readonly<{ saveReceiptId: string }>;
	readonly supplier: Validity & Readonly<{
		supplierId: string;
		companyId: string;
		revision: number;
		approved: boolean;
	}>;
	readonly confirmation: Action & Readonly<{
		quotationId: string;
		revision: number;
		orderId: string;
		receiptId: string;
	}>;
	readonly movements: readonly T42Movement[];
}

interface Balance {
	readonly lineId: string;
	readonly unitId: string;
	readonly ordered: number;
	readonly received: number;
	readonly returned: number;
	readonly net: number;
	readonly outstanding: number;
	readonly version: number;
}

type Failure = 'unauthorized' | 'invalid-confirmation' | 'invalid-supplier' | 'invalid-line'
	| 'invalid-movement' | 'invalid-receipt' | 'duplicate' | 'quantity-conflict';

export type T42Result = typeof erpCardT42 & (
	| Readonly<{ ok: false; reason: Failure; movements: readonly [] }>
	| Readonly<{
		ok: true;
		quotationId: string;
		orderId: string;
		confirmationReceiptId: string;
		balances: readonly Balance[];
		movements: readonly T42StockReceipt[];
	}>
);

function reject(reason: Failure): T42Result {
	return Object.freeze({ ...erpCardT42, ok: false as const, reason, movements: Object.freeze([] as const) });
}

function isList(values: readonly unknown[]): boolean {
	return Array.isArray(values);
}

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function date(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const parsed = new Date(value + 'T00:00:00Z');
	return Number.isFinite(parsed.getTime()) && parsed.toISOString().slice(0, 10) === value;
}

function active(period: Validity, on: string): boolean {
	return date(period.validFrom) && date(period.expiresOn)
		&& period.validFrom <= on && on < period.expiresOn;
}

function authorized(action: Action, companyId: string, role: T42Grant['role']): boolean {
	const grant = action.grant;
	return grant != null && grant.revoked === false && grant.role === role
		&& id(action.actorId) && grant.actorId === action.actorId
		&& id(companyId) && action.companyId === companyId && grant.companyId === companyId
		&& date(action.on) && active(grant, action.on);
}

function matchesLine(line: T42Line, current: T42Line): boolean {
	return line != null && current != null
		&& id(line.lineId) && line.lineId === current.lineId
		&& positive(line.revision) && line.revision === current.revision
		&& id(line.productId) && line.productId === current.productId
		&& id(line.unitId) && line.unitId === current.unitId
		&& id(line.unitCategoryId) && line.unitCategoryId === current.unitCategoryId
		&& positive(line.baseUnitsPerUnit) && line.baseUnitsPerUnit === current.baseUnitsPerUnit
		&& positive(line.unitPriceMinor) && line.unitPriceMinor === current.unitPriceMinor
		&& positive(line.quantity) && line.quantity === current.quantity
		&& positive(line.quantity * line.baseUnitsPerUnit)
		&& positive(line.quantity * line.unitPriceMinor)
		&& id(line.warehouseId) && line.warehouseId === current.warehouseId
		&& id(line.locationId) && line.locationId === current.locationId
		&& id(line.ownerId) && line.ownerId === current.ownerId;
}

function matchesReceipt(move: T42Movement, receipt: T42StockReceipt): boolean {
	return id(receipt.receiptId) && receipt.requestId === move.requestId
		&& receipt.companyId === move.companyId && receipt.orderId === move.orderId
		&& receipt.lineId === move.lineId && receipt.lineRevision === move.lineRevision
		&& receipt.productId === move.productId && receipt.unitId === move.unitId
		&& receipt.warehouseId === move.warehouseId && receipt.locationId === move.locationId
		&& receipt.ownerId === move.ownerId && receipt.lotId === move.lotId
		&& receipt.kind === move.kind && receipt.returnOf === move.returnOf
		&& receipt.quantity === move.quantity && receipt.version === move.expectedVersion + 1
		&& Number.isSafeInteger(receipt.reserved) && receipt.reserved >= 0;
}

// Project only validated scalar fields. Extra properties on synthetic inputs stay private.
function copyReceipt(receipt: T42StockReceipt): T42StockReceipt {
	const { requestId, companyId, orderId, lineId, lineRevision, productId, unitId,
		warehouseId, locationId, ownerId, lotId, kind, returnOf, quantity,
		receiptId, version, netAfter, reserved } = receipt;
	return Object.freeze({
		requestId, companyId, orderId, lineId, lineRevision, productId, unitId,
		warehouseId, locationId, ownerId, lotId, kind, returnOf, quantity,
		receiptId, version, netAfter, reserved
	});
}

/** Replay one complete synthetic order in event order. A failed replay publishes no prefix. */
export function evaluateErpCardT42(input: T42Input): T42Result {
	if (!input) return reject('invalid-confirmation');
	const { quotation, reopened, supplier, confirmation, movements } = input;
	if (!quotation || !reopened || !confirmation || !isList(movements)
		|| !id(quotation.quotationId) || quotation.quotationId !== reopened.quotationId
		|| quotation.quotationId !== confirmation.quotationId
		|| !positive(quotation.revision) || quotation.revision !== reopened.revision
		|| quotation.revision !== confirmation.revision || quotation.companyId !== reopened.companyId
		|| typeof quotation.currency !== 'string' || !/^[A-Z]{3}$/.test(quotation.currency)
		|| quotation.currency !== reopened.currency || !id(reopened.saveReceiptId)
		|| !id(confirmation.requestId) || !id(confirmation.orderId) || !id(confirmation.receiptId)
		|| confirmation.receiptId === reopened.saveReceiptId) return reject('invalid-confirmation');
	if (!authorized(confirmation, quotation.companyId, 'buyer')) return reject('unauthorized');
	if (!supplier || supplier.approved !== true || supplier.companyId !== quotation.companyId
		|| !id(supplier.supplierId) || supplier.supplierId !== quotation.supplierId
		|| supplier.supplierId !== reopened.supplierId || !positive(supplier.revision)
		|| supplier.revision !== quotation.supplierRevision || supplier.revision !== reopened.supplierRevision
		|| !active(supplier, confirmation.on)) return reject('invalid-supplier');

	const lines = new Map<string, T42Line>();
	const balances = new Map<string, Balance>();
	if (!isList(quotation.lines) || !isList(reopened.lines)
		|| !quotation.lines.length || quotation.lines.length !== reopened.lines.length) {
		return reject('invalid-line');
	}
	for (const [index, line] of quotation.lines.entries()) {
		if (!matchesLine(line, reopened.lines[index]) || lines.has(line.lineId)) return reject('invalid-line');
		lines.set(line.lineId, line);
		balances.set(line.lineId, {
			lineId: line.lineId, unitId: line.unitId, ordered: line.quantity,
			received: 0, returned: 0, net: 0, outstanding: line.quantity, version: 0
		});
	}

	const requests = new Set([confirmation.requestId]);
	const receipts = new Set([reopened.saveReceiptId, confirmation.receiptId]);
	const arrivals = new Map<string, Readonly<{ lineId: string; lotId: string; remaining: number }>>();
	const accepted: T42StockReceipt[] = [];
	let lastDate = confirmation.on;
	for (const move of movements) {
		if (!move || !authorized(move, quotation.companyId, 'receiver')) return reject('unauthorized');
		const line = lines.get(move.lineId);
		const balance = balances.get(move.lineId);
		if (!line || !balance || !id(move.requestId) || !id(move.lotId) || move.on < lastDate
			|| move.orderId !== confirmation.orderId || move.lineRevision !== line.revision
			|| move.unitId !== line.unitId || move.productId !== line.productId
			|| move.warehouseId !== line.warehouseId || move.locationId !== line.locationId
			|| move.ownerId !== line.ownerId || move.expectedVersion !== balance.version
			|| (move.kind !== 'receive' && move.kind !== 'return')) return reject('invalid-movement');
		const receipt = move.stockReceipt;
		if (!receipt || !matchesReceipt(move, receipt)) return reject('invalid-receipt');
		if (requests.has(move.requestId) || receipts.has(receipt.receiptId)) return reject('duplicate');
		if (!positive(move.quantity)) return reject('quantity-conflict');

		let { received, returned } = balance;
		if (move.kind === 'receive') {
			if (move.returnOf !== null || receipt.reserved !== 0 || move.quantity > balance.outstanding) {
				return reject('quantity-conflict');
			}
			received += move.quantity;
			arrivals.set(receipt.receiptId, {
				lineId: line.lineId, lotId: move.lotId, remaining: move.quantity
			});
		} else {
			if (move.returnOf === null || !id(move.returnOf)) return reject('invalid-receipt');
			const source = arrivals.get(move.returnOf);
			if (!source || source.lineId !== line.lineId || source.lotId !== move.lotId
				|| move.quantity > source.remaining - receipt.reserved) return reject('quantity-conflict');
			returned += move.quantity;
			arrivals.set(move.returnOf, { ...source, remaining: source.remaining - move.quantity });
		}
		const net = received - returned;
		if (!Number.isSafeInteger(received) || !Number.isSafeInteger(returned)
			|| receipt.netAfter !== net) return reject('quantity-conflict');
		balances.set(line.lineId, {
			...balance, received, returned, net, outstanding: line.quantity - net, version: receipt.version
		});
		accepted.push(copyReceipt(receipt));
		requests.add(move.requestId);
		receipts.add(receipt.receiptId);
		lastDate = move.on;
	}
	return Object.freeze({
		...erpCardT42, ok: true as const,
		quotationId: quotation.quotationId, orderId: confirmation.orderId,
		confirmationReceiptId: confirmation.receiptId,
		balances: Object.freeze(Array.from(balances.values(), balance => Object.freeze(balance))),
		movements: Object.freeze(accepted)
	});
}
