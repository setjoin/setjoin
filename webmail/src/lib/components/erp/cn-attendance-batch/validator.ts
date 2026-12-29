// ARCH-049 / #1991. Presentation checks only. The host supplies an immutable
// CompanyTx projection, including revocation of linked Calendar/Approvals records.
// Only the server can authorize a review or reserve stock in the single database.
import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

interface Company {
	tenantId: string;
	companyId: string;
}

interface Scope extends Company {
	identityId: string;
}

export interface Context extends Scope {
	canReviewAttendance: boolean;
	canDistribute: boolean;
}

const exceptionKinds = ['late', 'earlyLeave', 'missingPunch', 'absence', 'shiftConflict'] as const;

export interface ShiftException extends Company {
	id: string;
	orgPath: string;
	employee: string;
	shift: string;
	proposedCorrection: string;
	startUtc: string;
	endUtc: string;
	kind: (typeof exceptionKinds)[number];
}

export interface Batch extends Company {
	id: string;
	expiresOn: string;
	available: number;
	quality: 'released' | 'held';
}

export interface Distribution extends Company {
	id: string;
	product: string;
	destination: string;
	dispatchOn: string;
	minShelfDays: number;
	outstanding: number;
	// Stock for this order line's product and source warehouse only.
	batches: readonly Batch[];
}

export interface ActiveSnapshot extends Scope {
	state: 'active';
	exceptions: readonly ShiftException[];
	orders: readonly Distribution[];
}

// Revocation of the snapshot or a linked reference replaces the projection
// atomically. A tombstone carries no record IDs, labels, dates or counts.
export type Snapshot = ActiveSnapshot | { state: 'revoked' };

function present(value: string): boolean {
	return typeof value === 'string' && value.trim().length > 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === value;
}

function validInstant(value: string): boolean {
	return typeof value === 'string'
		&& /^\d{4}-\d{2}-\d{2}T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d(?:\.\d{3})?Z$/.test(value)
		&& validDay(value.slice(0, 10)) && Number.isFinite(Date.parse(value));
}

function validRows<T extends Company & { id: string }>(
	rows: readonly T[], scope: Company, valid: (row: T) => boolean
): boolean {
	if (!Array.isArray(rows)) return false;
	const seen = new SvelteSet<string>();
	for (const row of rows) {
		if (!row || row.tenantId !== scope.tenantId || row.companyId !== scope.companyId ||
			!present(row.id) || seen.has(row.id) || !valid(row)) return false;
		seen.add(row.id);
	}
	return true;
}

function validShift(row: ShiftException): boolean {
	return present(row.tenantId) && present(row.companyId)
		&& present(row.orgPath) && present(row.employee) && present(row.shift) && present(row.proposedCorrection)
		&& exceptionKinds.includes(row.kind) && validInstant(row.startUtc)
		&& validInstant(row.endUtc) && Date.parse(row.startUtc) < Date.parse(row.endUtc);
}

function validOrder(row: Distribution): boolean {
	return present(row.tenantId) && present(row.companyId) && present(row.product) && present(row.destination)
		&& validDay(row.dispatchOn) && Number.isSafeInteger(row.minShelfDays) && row.minShelfDays >= 0
		&& Number.isSafeInteger(row.outstanding) && row.outstanding > 0
		&& validRows(row.batches, row, (batch) => validDay(batch.expiresOn)
			&& Number.isSafeInteger(batch.available) && batch.available >= 0
			&& (batch.quality === 'held' || batch.quality === 'released'));
}

export function previewData(context?: Context, snapshot?: Snapshot) {
	if (!context || snapshot?.state !== 'active' ||
		!present(context.tenantId) || !present(context.companyId) || !present(context.identityId) ||
		context.tenantId !== snapshot.tenantId || context.companyId !== snapshot.companyId ||
		context.identityId !== snapshot.identityId) return null;

	const review = context.canReviewAttendance === true;
	const distribute = context.canDistribute === true;
	const exceptions = review ? snapshot.exceptions : null;
	const orders = distribute ? snapshot.orders : null;
	if ((!review && !distribute) ||
		(review && (!exceptions || !validRows(exceptions, context, validShift))) ||
		(distribute && (!orders || !validRows(orders, context, validOrder)))) return null;
	return { exceptions, orders };
}

export const noteLimit = 300;

interface Allocation {
	batchId: string;
	units: number;
}

export type PreviewIntent =
	| { kind: 'review'; exceptionId: string; decision: 'approve' | 'return'; note: string }
	| { kind: 'distribution'; orderId: string; allocations: Allocation[] };

export type Validation =
	| { error: 'unavailable' | 'decisionRequired' | 'noteRequired' | 'invalidUnits' | 'insufficientStock' }
	| { intent: PreviewIntent };

export function validateReview(row: ShiftException, decision: string, note: string): Validation {
	if (!present(row.id) || !validShift(row)) return { error: 'unavailable' };
	if (decision !== 'approve' && decision !== 'return') return { error: 'decisionRequired' };
	if (!present(note) || note.length > noteLimit) return { error: 'noteRequired' };
	return { intent: { kind: 'review', exceptionId: row.id, decision, note: note.trim() } };
}

// ISO 8601 calendar dates. Expiry is an exclusive boundary in this preview.
// The dispatch day comes from the projection, never the browser's local clock.
type BatchStatus = 'held' | 'expired' | 'shortLife' | 'emptyStock' | 'eligible';

export function batchStatus(order: Distribution, batch: Batch): BatchStatus {
	if (batch.quality !== 'released') return 'held';
	const days = (Date.parse(batch.expiresOn) - Date.parse(order.dispatchOn)) / 86_400_000;
	if (!Number.isFinite(days) || days <= 0) return 'expired';
	if (days < order.minShelfDays) return 'shortLife';
	if (batch.available === 0) return 'emptyStock';
	return 'eligible';
}

function byExpiry(a: Batch, b: Batch): number {
	return Date.parse(a.expiresOn) - Date.parse(b.expiresOn);
}

export function batchRows(order: Distribution, result: Validation | null) {
	const units = new SvelteMap<string, number>();
	if (result && 'intent' in result && result.intent.kind === 'distribution' && result.intent.orderId === order.id) {
		for (const item of result.intent.allocations) units.set(item.batchId, item.units);
	}
	return [...order.batches].sort(byExpiry).map((batch) => ({
		batch, state: batchStatus(order, batch), allocated: units.get(batch.id) ?? 0
	}));
}

// FEFO preview. Equal dates keep the host's pick order.
// Never emit a partial allocation if the requested quantity cannot be filled.
export function validateDistribution(order: Distribution, quantity: string): Validation {
	if (!present(order.id) || !validOrder(order)) return { error: 'unavailable' };
	if (typeof quantity !== 'string' || !/^[1-9]\d{0,15}$/.test(quantity)) return { error: 'invalidUnits' };
	let remaining = Number(quantity);
	if (!Number.isSafeInteger(remaining) || remaining > order.outstanding) {
		return { error: 'invalidUnits' };
	}
	const eligible = order.batches.filter((batch) => batchStatus(order, batch) === 'eligible');
	eligible.sort(byExpiry);
	const allocations: Allocation[] = [];
	for (const batch of eligible) {
		const units = Math.min(remaining, batch.available);
		allocations.push({ batchId: batch.id, units });
		remaining -= units;
		if (remaining === 0) break;
	}
	if (remaining !== 0) return { error: 'insufficientStock' };
	return { intent: { kind: 'distribution', orderId: order.id, allocations } };
}
