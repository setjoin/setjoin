/** One whole-unit stock line from the host's active company. */
export interface CycleCount {
	readonly countId: string;
	readonly warehouse: string;
	readonly bin: string;
	readonly sku: string;
	readonly asOf: string;
	readonly expected: number;
}

export interface InventoryAdjustment extends CycleCount {
	readonly counted: number;
	readonly delta: number;
	readonly reason: string;
}

/** Only the approval service can attest to the actor, time and audit reference. */
export interface ApprovalReceipt extends InventoryAdjustment {
	readonly auditId: string;
	readonly approvedBy: string;
	readonly approvedAt: string;
}

export type ApproveAdjustment = (adjustment: InventoryAdjustment) => Promise<ApprovalReceipt>;

function hasText(value: string): boolean {
	return typeof value === 'string' && /[^\s\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(value);
}

function isUtcInstant(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{3})?Z$/.test(value)) {
		return false;
	}
	const ms = Date.parse(value);
	return Number.isFinite(ms) && new Date(ms).toISOString() === value.replace(/(:\d\d)Z$/, '$1.000Z');
}

function isQuantity(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

/** Project only stock fields. Never forward incidental host or identity properties. */
export function stockSnapshot(count: CycleCount | null): CycleCount | null {
	if (!count) return null;
	const { countId, warehouse, bin, sku, asOf, expected } = count;
	if (![countId, warehouse, bin, sku].every(hasText) || !isQuantity(expected) || !isUtcInstant(asOf)) {
		return null;
	}
	return { countId, warehouse, bin, sku, asOf, expected };
}

type Validation =
	| { kind: 'empty' | 'invalidCount'; delta: null }
	| { kind: 'matched'; delta: 0 }
	| { kind: 'reasonRequired'; delta: number }
	| { kind: 'ready'; delta: number; counted: number; reason: string };

export function validateCycleCount(expected: number, input: string, reason: string): Validation {
	if (!isQuantity(expected) || typeof input !== 'string') return { kind: 'invalidCount', delta: null };
	const digits = input.trim();
	if (!digits) return { kind: 'empty', delta: null };
	const counted = Number(digits);
	if (!/^\d+$/.test(digits) || !isQuantity(counted)) return { kind: 'invalidCount', delta: null };

	const delta = counted - expected;
	if (delta === 0) return { kind: 'matched', delta };
	if (!hasText(reason)) return { kind: 'reasonRequired', delta };
	return { kind: 'ready', counted, delta, reason: reason.trim() };
}

export function matchesApproval(request: InventoryAdjustment, receipt: ApprovalReceipt): boolean {
	return !!receipt && hasText(receipt.auditId) && hasText(receipt.approvedBy)
		&& isUtcInstant(receipt.approvedAt) && Date.parse(receipt.approvedAt) >= Date.parse(request.asOf)
		&& receipt.countId === request.countId && receipt.asOf === request.asOf
		&& receipt.warehouse === request.warehouse && receipt.bin === request.bin
		&& receipt.sku === request.sku && receipt.expected === request.expected
		&& receipt.counted === request.counted && receipt.delta === request.delta
		&& receipt.reason === request.reason;
}
