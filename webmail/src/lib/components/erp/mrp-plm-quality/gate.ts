// ARCH-049: simulate a CompanyTx read model only. The session and native
// Approvals remain authoritative. No company or actor is chosen in the form.
type Scope = Readonly<{ tenantId: string; companyId: string }>;
export type ReviewContext = Scope & Readonly<{ reviewerId: string; canReview: boolean }>;
type RecordRef = Scope & Readonly<{ id: string; revoked: boolean }>;

export type WorkOrder = RecordRef & Readonly<{
	revision: string;
	ecoId: string;
	equipmentId: string;
	startAt: number;
	eco: RecordRef & { readonly revision: string };
	quality: RecordRef & { readonly orderId: string; readonly revision: string };
	equipment: RecordRef & { readonly maintenanceDueAt: number };
}>;

export type Decisions = Readonly<{
	approval: 'pending' | 'approved' | 'rejected';
	quality: 'unchecked' | 'passed' | 'failed';
	maintenance: 'unknown' | 'operational' | 'servicing';
}>;

export type Blocker = 'pending' | 'rejected' | 'unchecked' | 'failed' | 'unknown' | 'servicing' | 'due';

export type ReleasePreview = Readonly<{
	orderId: string;
	revision: string;
	ecoId: string;
	checkId: string;
	equipmentId: string;
}>;

export type GateResult =
	| { kind: 'unavailable' }
	| { kind: 'blocked'; blockers: readonly Blocker[] }
	| { kind: 'ready'; preview: ReleasePreview };

function validId(value: string): boolean {
	return typeof value === 'string' && value.length > 0 && value === value.trim();
}

function validTime(ms: number): boolean {
	return Number.isSafeInteger(ms) && Math.abs(ms) <= 8_640_000_000_000_000;
}

// Check the entire chain before exposing even the work order identifier.
export function canReview(context: ReviewContext, order: WorkOrder): boolean {
	if (context?.canReview !== true || !validId(context.reviewerId) ||
		!validId(context.tenantId) || !validId(context.companyId)) {
		return false;
	}
	if (!order) return false;
	const { eco, quality, equipment } = order;
	const visible = [order, eco, quality, equipment].every((record) =>
		record?.revoked === false &&
		record.tenantId === context.tenantId &&
		record.companyId === context.companyId &&
		validId(record.id)
	);
	return visible &&
		validId(order.revision) &&
		eco.id === order.ecoId &&
		eco.revision === order.revision &&
		quality.revision === order.revision &&
		quality.orderId === order.id &&
		equipment.id === order.equipmentId &&
		validTime(order.startAt) &&
		validTime(equipment.maintenanceDueAt);
}

export function validateGate(context: ReviewContext, order: WorkOrder, decisions: Decisions): GateResult {
	if (!canReview(context, order)) return { kind: 'unavailable' };

	const blockers: Blocker[] = [];
	if (decisions.approval !== 'approved') {
		blockers.push(decisions.approval === 'rejected' ? 'rejected' : 'pending');
	}
	if (decisions.quality !== 'passed') {
		blockers.push(decisions.quality === 'failed' ? 'failed' : 'unchecked');
	}
	if (decisions.maintenance !== 'operational') {
		blockers.push(decisions.maintenance === 'servicing' ? 'servicing' : 'unknown');
	}
	if (order.equipment.maintenanceDueAt <= order.startAt) blockers.push('due');
	if (blockers.length) return { kind: 'blocked', blockers };

	return {
		kind: 'ready',
		preview: {
			orderId: order.id,
			revision: order.revision,
			ecoId: order.eco.id,
			checkId: order.quality.id,
			equipmentId: order.equipment.id
		}
	};
}
