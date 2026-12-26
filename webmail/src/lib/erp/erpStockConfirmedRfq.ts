// T10.c Stage-0 pure synthetic TypeScript ERP boundary model. No live execution.
export const erpStockConfirmedRfq = Object.freeze({
	stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Scope = Readonly<{
	buildId: string;
	fixedDate: string;
	organizationId: string;
	companyId: string;
	subjectId: string;
	grantId: string;
	grantGeneration: number;
	operationId: string;
	orderId: string;
	orderRevision: number;
	connectionId: string;
	writerId: string;
	queueWatermark: number;
}>;

type Grant = Readonly<{
	source: 'host';
	role: 'stock-manager' | 'viewer';
	organizationId: string;
	currentCompanyId: string;
	companyId: string;
	subjectId: string;
	grantId: string;
	generation: number;
	expiresOn: string;
	revoked: boolean;
}>;

type LineKey = Readonly<{
	lineId: string;
	productId: string;
	warehouseId: string;
	uomId: string;
}>;
type Line = LineKey & Readonly<{ revision: number; quantity: number }>;
type StockKey = LineKey & Readonly<{
	stockId: string;
	companyId: string;
	locationId: string;
	lotId: string;
	ownerId: string;
}>;
type Balance = Readonly<{ onHand: number; reserved: number; revision: number }>;
type StockRow = StockKey & Balance;
type Change = StockKey & Readonly<{ before: Balance; after: Balance }>;
type Outcome = 'confirmed' | 'contention-lost' | 'constraint-failed';
type JobKey = Readonly<{
	effectKey: string;
	requestDigest: string;
	contractId: string;
	leaseId: string;
	receiverId: string;
}>;

/** Independent fixture for one permitted terminal state. Lock order is by order line. */
export type StockRfqPlan = Readonly<{
	scope: Scope;
	lines: readonly Line[];
	lockOrder: readonly string[];
	stock: readonly Change[];
	outcome: Outcome;
	job: JobKey | null;
}>;

type Transaction = Readonly<{
	scope: Scope;
	lines: readonly Line[];
	lockOrder: readonly string[];
	outcome: Outcome;
	receiptId: string;
	eventSeq: number;
}>;
type Job = JobKey & Readonly<{
	scope: Scope;
	action: 'confirm-stock';
	queuePosition: number;
	transactionReceiptId: string;
	leaseExpiresOn: string;
	isolatedReceiver: boolean;
	commitReceiptId: string;
	commitSeq: number;
	acceptanceReceiptId: string;
	acceptanceSeq: number;
	status: 'accepted' | 'pending' | 'rejected';
}>;
type Rfq = Readonly<{
	rfqId: string;
	acceptanceReceiptId: string;
	scope: Scope;
	eventSeq: number;
	lines: readonly Line[];
	stock: readonly StockRow[];
}>;

export type StockRfqObservation = Readonly<{
	grant: Grant;
	before: readonly StockRow[];
	beforeSeq: number;
	transaction: Transaction | null;
	job: Job | null;
	after: readonly StockRow[];
	afterSeq: number;
	rfq: Rfq | null;
}>;

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(value);
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function date(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value;
}

function authorized(scope: Scope, grant: Grant): boolean {
	return !!scope && !!grant && date(scope.fixedDate) && date(grant.expiresOn)
		&& grant.expiresOn > scope.fixedDate && grant.revoked === false
		&& grant.source === 'host' && grant.role === 'stock-manager'
		&& [scope.buildId, scope.organizationId, scope.companyId, scope.subjectId, scope.grantId,
			scope.operationId, scope.orderId, scope.connectionId, scope.writerId].every(id)
		&& positive(scope.orderRevision) && positive(scope.grantGeneration)
		&& Number.isSafeInteger(scope.queueWatermark) && scope.queueWatermark >= 0
		&& grant.organizationId === scope.organizationId && grant.companyId === scope.companyId
		&& grant.currentCompanyId === scope.companyId && grant.subjectId === scope.subjectId
		&& grant.grantId === scope.grantId && grant.generation === scope.grantGeneration;
}

function sameScope(a: Scope, b: Scope): boolean {
	return !!b && a.buildId === b.buildId && a.fixedDate === b.fixedDate
		&& a.organizationId === b.organizationId && a.companyId === b.companyId
		&& a.subjectId === b.subjectId && a.grantId === b.grantId
		&& a.grantGeneration === b.grantGeneration && a.operationId === b.operationId
		&& a.orderId === b.orderId && a.orderRevision === b.orderRevision
		&& a.connectionId === b.connectionId && a.writerId === b.writerId
		&& a.queueWatermark === b.queueWatermark;
}

function sameLine(a: LineKey, b: LineKey): boolean {
	return a.lineId === b.lineId && a.productId === b.productId
		&& a.warehouseId === b.warehouseId && a.uomId === b.uomId;
}

function indexLines(plan: StockRfqPlan): ReadonlyMap<string, Line> | null {
	const lines = new Map<string, Line>();
	if (!Array.isArray(plan.lines) || !plan.lines.length || !Array.isArray(plan.lockOrder)
		|| plan.lockOrder.length !== plan.lines.length) return null;
	for (const line of plan.lines) {
		if (!line || ![line.lineId, line.productId, line.warehouseId, line.uomId].every(id)
			|| !positive(line.revision) || !positive(line.quantity) || lines.has(line.lineId)) return null;
		lines.set(line.lineId, line);
	}
	const unlocked = new Set(lines.keys());
	for (const key of plan.lockOrder) if (!unlocked.delete(key)) return null;
	return lines;
}

function matchesLines(lines: ReadonlyMap<string, Line>, observed: readonly Line[]): boolean {
	if (!Array.isArray(observed) || observed.length !== lines.size) return false;
	const remaining = new Map(lines);
	for (const row of observed) {
		const line = row && remaining.get(row.lineId);
		if (!line || !sameLine(line, row) || line.revision !== row.revision
			|| line.quantity !== row.quantity) return false;
		remaining.delete(row.lineId);
	}
	return true;
}

function validBalance(value: Balance): boolean {
	return !!value && positive(value.revision) && Number.isSafeInteger(value.onHand)
		&& Number.isSafeInteger(value.reserved) && value.reserved >= 0 && value.reserved <= value.onHand;
}

// Quantities use whole fixture units. Only new reservations count against this order.
function indexStock(plan: StockRfqPlan, lines: ReadonlyMap<string, Line>): ReadonlyMap<string, Change> | null {
	if (!Array.isArray(plan.stock)) return null;
	const stock = new Map<string, Change>();
	const details = new Set<string>();
	const reserved = new Map<string, number>();
	for (const row of plan.stock) {
		const line = row && lines.get(row.lineId);
		if (!line || !sameLine(line, row) || row.companyId !== plan.scope.companyId
			|| ![row.stockId, row.locationId, row.lotId, row.ownerId].every(id)
			|| stock.has(row.stockId)) return null;
		// The line fixes product, warehouse and unit. None of the IDs can contain a slash.
		const detail = [row.lineId, row.locationId, row.lotId, row.ownerId].join('/');
		if (details.has(detail)) return null;
		details.add(detail);
		const { before, after } = row;
		if (!validBalance(before) || !validBalance(after) || before.onHand !== after.onHand) return null;
		const delta = after.reserved - before.reserved;
		const total = (reserved.get(row.lineId) ?? 0) + delta;
		if (delta < 0 || total > line.quantity || (plan.outcome !== 'confirmed' && delta !== 0)
			|| after.revision !== before.revision + (delta > 0 ? 1 : 0)) return null;
		reserved.set(row.lineId, total);
		stock.set(row.stockId, row);
	}
	return stock;
}

function matchesStock(stock: ReadonlyMap<string, Change>, rows: readonly StockRow[], phase: 'before' | 'after'): boolean {
	if (!Array.isArray(rows) || rows.length !== stock.size) return false;
	const remaining = new Map(stock);
	for (const row of rows) {
		const expected = row && remaining.get(row.stockId);
		if (!expected || !sameLine(expected, row) || expected.companyId !== row.companyId
			|| expected.locationId !== row.locationId || expected.lotId !== row.lotId
			|| expected.ownerId !== row.ownerId || expected[phase].revision !== row.revision
			|| expected[phase].onHand !== row.onHand || expected[phase].reserved !== row.reserved) return false;
		remaining.delete(row.stockId);
	}
	return true;
}

function accepted(plan: StockRfqPlan, tx: Transaction, job: Job, afterSeq: number): boolean {
	const key = plan.job;
	return !!key && [key.effectKey, key.requestDigest, key.contractId, key.leaseId, key.receiverId].every(id)
		&& job.action === 'confirm-stock' && job.status === 'accepted' && sameScope(plan.scope, job.scope)
		&& positive(job.queuePosition) && job.queuePosition <= plan.scope.queueWatermark
		&& job.effectKey === key.effectKey && job.requestDigest === key.requestDigest
		&& job.contractId === key.contractId && job.transactionReceiptId === tx.receiptId
		&& job.leaseId === key.leaseId && date(job.leaseExpiresOn) && job.leaseExpiresOn > plan.scope.fixedDate
		&& job.receiverId === key.receiverId && job.isolatedReceiver === true
		&& id(job.commitReceiptId) && id(job.acceptanceReceiptId)
		&& new Set([tx.receiptId, job.commitReceiptId, job.acceptanceReceiptId]).size === 3
		&& positive(job.commitSeq) && positive(job.acceptanceSeq)
		&& tx.eventSeq < job.commitSeq && job.commitSeq < job.acceptanceSeq && job.acceptanceSeq < afterSeq;
}

function copyBalance({ onHand, reserved, revision }: Balance): Balance {
	return Object.freeze({ onHand, reserved, revision });
}

function copyChange(row: Change): Change {
	const { stockId, companyId, lineId, productId, warehouseId, locationId, lotId, ownerId, uomId } = row;
	return Object.freeze({
		stockId, companyId, lineId, productId, warehouseId, locationId, lotId, ownerId, uomId,
		before: copyBalance(row.before), after: copyBalance(row.after)
	});
}

type Blocker = 'authorization' | 'plan' | 'transaction' | 'before' | 'after' | 'rollback' | 'job' | 'rfq';

function blocked(reason: Blocker) {
	return Object.freeze({ status: 'blocked', reason, rfqId: null } as const);
}

/** Compare only supplied observations. A match cannot issue an RFQ or authorize a write. */
export function evaluateStockConfirmedRfq(plan: StockRfqPlan, observation: StockRfqObservation) {
	if (!plan || !observation || !authorized(plan.scope, observation.grant)) return blocked('authorization');
	const lines = indexLines(plan);
	const stock = lines && indexStock(plan, lines);
	if (!lines || !stock || (plan.outcome !== 'confirmed' && plan.outcome !== 'contention-lost'
		&& plan.outcome !== 'constraint-failed')) return blocked('plan');

	const { transaction: tx, job, beforeSeq, afterSeq, rfq } = observation;
	if (!tx || !id(tx.receiptId) || tx.outcome !== plan.outcome || !sameScope(plan.scope, tx.scope)
		|| !matchesLines(lines, tx.lines) || !Array.isArray(tx.lockOrder)
		|| tx.lockOrder.length !== plan.lockOrder.length
		|| !plan.lockOrder.every((key, index) => key === tx.lockOrder[index])
		|| !positive(beforeSeq) || !positive(tx.eventSeq) || !positive(afterSeq)
		|| beforeSeq >= tx.eventSeq || tx.eventSeq >= afterSeq) return blocked('transaction');
	if (!matchesStock(stock, observation.before, 'before')) return blocked('before');
	if (!matchesStock(stock, observation.after, 'after')) return blocked('after');

	if (tx.outcome === 'confirmed') {
		if (!job || !accepted(plan, tx, job, afterSeq)) return blocked('job');
		if (!rfq || !id(rfq.rfqId) || rfq.acceptanceReceiptId !== job.acceptanceReceiptId
			|| !positive(rfq.eventSeq) || rfq.eventSeq <= afterSeq || !sameScope(plan.scope, rfq.scope)
			|| !matchesLines(lines, rfq.lines) || !matchesStock(stock, rfq.stock, 'after')) return blocked('rfq');
	} else if (plan.job !== null || job !== null || rfq !== null) {
		return blocked('rollback');
	}
	return Object.freeze({
		status: 'matched', outcome: tx.outcome, rfqId: rfq?.rfqId ?? null,
		stock: Object.freeze(plan.stock.map(copyChange))
	} as const);
}
