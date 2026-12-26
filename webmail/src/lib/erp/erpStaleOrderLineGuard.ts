// T10.a Stage-0 pure synthetic TypeScript ERP boundary model. No live writer or queue.
type OrderScope = Readonly<{
	organizationId: string;
	companyId: string;
	orderId: string;
}>;

type LineKey = Readonly<{ lineId: string; revision: number }>;

export type ErpOrderLine = LineKey & Readonly<{
	companyId: string;
	productId: string;
	warehouseId: string;
	locationId: string;
	lotId: string;
	ownerId: string;
	unitId: string;
	quantity: number;
	unitPriceMinor: number;
	amountMinor: number;
	stockApplicability: 'eligible' | 'ineligible';
}>;

export type ErpOrderSnapshot = OrderScope & Readonly<{
	revision: number;
	currency: string;
	totalMinor: number;
	lines: readonly ErpOrderLine[];
}>;

const attemptIds = [
	'organizationId', 'companyId', 'orderId', 'subjectId', 'grantId', 'operationId',
	'buildId', 'connectionId', 'effectKey', 'requestDigest', 'contractId'
] as const;

type Attempt = Readonly<Record<typeof attemptIds[number], string> & {
	action: 'reserve';
	grantGeneration: number;
	asOf: string;
	eventSequence: number;
	queueWatermark: number;
}>;

type Grant = Readonly<{
	organizationId: string;
	companyId: string;
	subjectId: string;
	grantId: string;
	generation: number;
	role: 'inventory-manager' | 'viewer';
	status: 'active' | 'revoked';
	expiresOn: string;
}>;

// T07 and T08 describe prerequisite fixtures, never a commit of this order.
type WriterReceipt = Readonly<{
	attempt: Attempt;
	writerId: string;
	allWritersCovered: boolean;
	negativeControlsPassed: boolean;
	orderRevision: number;
	completeLineKeys: readonly LineKey[];
}>;

type JobReceipt = Readonly<{
	attempt: Attempt;
	leaseId: string;
	commitReceiptId: string;
	isolatedAcceptanceId: string;
	commit: 'committed' | 'pending';
	acceptance: 'accepted' | 'rejected';
}>;

export type ErpStaleOrderLineScenario = Readonly<{
	attempt: Attempt;
	currentCompanyId: string;
	grant: Grant;
	preview: ErpOrderSnapshot;
	current: ErpOrderSnapshot;
	t07: WriterReceipt | null;
	t08: JobReceipt | null;
}>;

type Blocker = 'invalid-attempt' | 'unauthorized' | 'writer-receipt' | 'job-receipt'
	| 'order-scope' | 'order-revision' | 'line-set' | 'line-revision'
	| 'stock-scope' | 'stock-applicability' | 'quantity' | 'amount';

const posture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending',
	// Even a match ends at the boundary.
	effects: Object.freeze({ reservations: 0, jobs: 0 })
} as const);

function validId(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._:-]*$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function nonnegative(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function validDay(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function sameAttempt(expected: Attempt, observed: Attempt): boolean {
	return !!observed && attemptIds.every(key => expected[key] === observed[key])
		&& expected.action === observed.action && expected.asOf === observed.asOf
		&& expected.grantGeneration === observed.grantGeneration
		&& expected.eventSequence === observed.eventSequence
		&& expected.queueWatermark === observed.queueWatermark;
}

function authorized(attempt: Attempt, grant: Grant, currentCompanyId: string): boolean {
	return !!grant && grant.role === 'inventory-manager' && grant.status === 'active'
		&& grant.organizationId === attempt.organizationId && grant.subjectId === attempt.subjectId
		&& grant.companyId === currentCompanyId && currentCompanyId === attempt.companyId
		&& grant.grantId === attempt.grantId && grant.generation === attempt.grantGeneration
		&& validDay(grant.expiresOn) && grant.expiresOn > attempt.asOf;
}

function sameOrder(attempt: Attempt, order: ErpOrderSnapshot): boolean {
	return !!order && order.organizationId === attempt.organizationId
		&& order.companyId === attempt.companyId && order.orderId === attempt.orderId;
}

function indexLines<T extends LineKey>(lines: readonly T[]): ReadonlyMap<string, T> | null {
	if (!Array.isArray(lines) || lines.length === 0) return null;
	const index = new Map<string, T>();
	for (const line of lines) {
		if (!line || !validId(line.lineId) || index.has(line.lineId)) return null;
		index.set(line.lineId, line);
	}
	return index;
}

const stockIds = ['productId', 'warehouseId', 'locationId', 'lotId', 'ownerId', 'unitId'] as const;

function checkLines(
	manifest: readonly LineKey[], preview: ErpOrderSnapshot, current: ErpOrderSnapshot
): Blocker | null {
	const keys = indexLines(manifest);
	const before = indexLines(preview.lines);
	const now = indexLines(current.lines);
	if (!keys || !before || !now || keys.size !== before.size || keys.size !== now.size) {
		return 'line-set';
	}

	let total = 0;
	for (const [id, key] of keys) {
		const line = before.get(id);
		const observed = now.get(id);
		if (!line || !observed) return 'line-set';
		if (!positive(key.revision) || line.revision !== key.revision || observed.revision !== key.revision) {
			return 'line-revision';
		}
		if (line.companyId !== preview.companyId || observed.companyId !== current.companyId
			|| !stockIds.every(field => validId(line[field]) && line[field] === observed[field])) {
			return 'stock-scope';
		}
		if (line.stockApplicability !== 'eligible' || observed.stockApplicability !== 'eligible') {
			return 'stock-applicability';
		}
		if (!positive(line.quantity) || line.quantity !== observed.quantity) return 'quantity';
		// Synthetic whole units and minor currency units, without taxes or discounts.
		if (!nonnegative(line.unitPriceMinor) || line.unitPriceMinor !== observed.unitPriceMinor
			|| !nonnegative(line.amountMinor) || line.amountMinor !== observed.amountMinor
			|| line.amountMinor !== line.quantity * line.unitPriceMinor) return 'amount';
		total += line.amountMinor;
	}
	if (!nonnegative(total) || total !== preview.totalMinor || total !== current.totalMinor) {
		return 'amount';
	}
	return null;
}

function check(scenario: ErpStaleOrderLineScenario): Blocker | null {
	const attempt = scenario?.attempt;
	if (!attempt || !attemptIds.every(key => validId(attempt[key])) || attempt.action !== 'reserve'
		|| !validDay(attempt.asOf) || !positive(attempt.grantGeneration)
		|| !nonnegative(attempt.eventSequence) || !nonnegative(attempt.queueWatermark)) {
		return 'invalid-attempt';
	}
	const { grant, currentCompanyId, preview, current, t07, t08 } = scenario;
	if (!authorized(attempt, grant, currentCompanyId)) return 'unauthorized';
	if (!t07 || !sameAttempt(attempt, t07.attempt) || !validId(t07.writerId)
		|| t07.allWritersCovered !== true || t07.negativeControlsPassed !== true) {
		return 'writer-receipt';
	}
	if (!t08 || !sameAttempt(attempt, t08.attempt) || !validId(t08.leaseId)
		|| !validId(t08.commitReceiptId) || !validId(t08.isolatedAcceptanceId)
		|| t08.commit !== 'committed' || t08.acceptance !== 'accepted') return 'job-receipt';
	if (!sameOrder(attempt, preview) || !sameOrder(attempt, current)) return 'order-scope';
	if (!positive(t07.orderRevision) || preview.revision !== t07.orderRevision
		|| current.revision !== t07.orderRevision) return 'order-revision';
	if (typeof preview.currency !== 'string' || !/^[A-Z]{3}$/.test(preview.currency)
		|| preview.currency !== current.currency) return 'amount';
	return checkLines(t07.completeLineKeys, preview, current);
}

export function modelErpStaleOrderLineGuard(scenario: ErpStaleOrderLineScenario) {
	const reason = check(scenario);
	return reason === null
		? Object.freeze({ ...posture, status: 'matched', reason } as const)
		: Object.freeze({ ...posture, status: 'blocked', reason } as const);
}
