// T10.AC2 — Stage-0 pure synthetic TypeScript ERP boundary model.
// One dynamic_race fixture pairs a writer with a separately leased job.
const posture = Object.freeze({
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Scenario = 'same-order' | 'different-orders' | 'independent-job' |
	'sequence-conflict' | 'constraint-failure';
type Terminal = 'committed' | 'duplicate' | 'stock-conflict' | 'late-failure' |
	'sequence-conflict' | 'constraint-failure';

interface Scope {
	readonly registrationId: string;
	readonly buildId: string;
	readonly fixedClock: string;
	readonly organizationId: string;
	readonly companyId: string;
	readonly subjectId: string;
	readonly writerId: string;
	readonly contractId: string;
	readonly grantGeneration: number;
	readonly queueWatermark: number;
}

interface StockKey {
	readonly companyId: string;
	readonly productId: string;
	readonly warehouseId: string;
	readonly locationId: string;
	readonly lotId: string;
	readonly ownerId: string;
	readonly unitId: string;
}

interface Balance {
	readonly onHand: number;
	readonly reserved: number;
	readonly available: number;
}

interface Line {
	readonly lineId: string;
	readonly revision: number;
	readonly beforeValue: string;
	readonly dynamicValue: string;
	readonly units: number;
}

interface Request {
	readonly operationId: string;
	readonly orderId: string;
	readonly effectKey: string;
	readonly requestDigest: string;
	readonly sequence: number;
	readonly lines: readonly Line[];
}

interface Intent extends Request {
	readonly expected: readonly Terminal[];
}

interface Attempt extends Request {
	readonly connectionId: string;
	readonly writerId: string;
	readonly startEvent: number;
	readonly finishEvent: number;
	readonly lockOrder: readonly string[];
	readonly reported: Terminal | 'unknown';
	/** A later lookup can settle an unknown response without another write. */
	readonly receipt: Readonly<{
		id: string;
		operationId: string;
		effectKey: string;
		event: number;
		outcome: Terminal;
	}> | null;
}

interface OrderReadback {
	readonly orderId: string;
	readonly committedOperationId: string | null;
	readonly sequence: number | null;
	readonly lines: readonly Readonly<{
		lineId: string;
		sourceRevision: number;
		dynamicValue: string;
		/** Reservation attributable to this order in the synthetic run. */
		reserved: number;
	}>[];
}

export interface ErpContentionJobInput {
	readonly scenario: Scenario;
	readonly scope: Scope;
	readonly grant: Readonly<{
		source: 'host';
		role: 'inventory-manager';
		organizationId: string;
		companyId: string;
		subjectId: string;
		generation: number;
		revoked: boolean;
		expiresAt: string;
	}>;
	readonly stock: StockKey;
	readonly before: Balance;
	readonly foreground: Intent;
	readonly job: Intent;
	readonly evidence: Readonly<{
		row: 18;
		scope: Scope;
		stock: StockKey;
		writerCoverageId: string;
		negativeControlId: string;
		foreground: Attempt;
		job: Attempt;
		lease: Readonly<{
			id: string;
			operationId: string;
			connectionId: string;
			action: 'reserve';
			grantGeneration: number;
			expiresAt: string;
			acceptanceId: string;
			status: 'accepted' | 'isolated' | 'pending';
		}>;
		readback: Readonly<{
			event: number;
			balance: Balance;
			orders: readonly OrderReadback[];
		}> | null;
	}>;
}

type Block = 'scope' | 'authorization' | 'plan' | 'interleaving' | 'lease' |
	'receipt' | 'outcome' | 'readback';

export type ErpContentionJobOutcome = typeof posture & (
	| Readonly<{ status: 'blocked'; reason: Block }>
	| Readonly<{ status: 'query-required'; operationIds: readonly string[] }>
	| Readonly<{
		status: 'matched';
		scenario: Scenario;
		foreground: Terminal;
		job: Terminal;
		reconciled: boolean;
		balance: Balance;
		committedOperationIds: readonly string[];
	}>
);

function blocked(reason: Block): ErpContentionJobOutcome {
	return Object.freeze({ ...posture, status: 'blocked', reason } as const);
}

function id(value: unknown): value is string {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(value);
}

function count(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

// Keep the readonly element type when checking arrays at the runtime boundary.
function isList(value: unknown): boolean {
	return Array.isArray(value);
}

function instant(value: string): number {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/.test(value)) {
		return NaN;
	}
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString() === value ? time : NaN;
}

function validScope(s: Scope, observed: Scope): boolean {
	return !!s && !!observed &&
		id(s.registrationId) && s.registrationId === observed.registrationId &&
		id(s.buildId) && s.buildId === observed.buildId &&
		Number.isFinite(instant(s.fixedClock)) && s.fixedClock === observed.fixedClock &&
		id(s.organizationId) && s.organizationId === observed.organizationId &&
		id(s.companyId) && s.companyId === observed.companyId &&
		id(s.subjectId) && s.subjectId === observed.subjectId &&
		id(s.writerId) && s.writerId === observed.writerId &&
		id(s.contractId) && s.contractId === observed.contractId &&
		count(s.grantGeneration) && s.grantGeneration > 0 && s.grantGeneration === observed.grantGeneration &&
		count(s.queueWatermark) && s.queueWatermark === observed.queueWatermark;
}

function validStock(key: StockKey, observed: StockKey, companyId: string): boolean {
	return !!key && !!observed && key.companyId === companyId && observed.companyId === companyId &&
		id(key.productId) && key.productId === observed.productId &&
		id(key.warehouseId) && key.warehouseId === observed.warehouseId &&
		id(key.locationId) && key.locationId === observed.locationId &&
		id(key.lotId) && key.lotId === observed.lotId &&
		id(key.ownerId) && key.ownerId === observed.ownerId &&
		id(key.unitId) && key.unitId === observed.unitId;
}

function balanced(b: Balance): boolean {
	return !!b && count(b.onHand) && count(b.reserved) && count(b.available) &&
		b.available === b.onHand - b.reserved;
}

function terminal(value: unknown): value is Terminal {
	return value === 'committed' || value === 'duplicate' || value === 'stock-conflict' ||
		value === 'late-failure' || value === 'sequence-conflict' || value === 'constraint-failure';
}

function units(request: Request): number {
	return request.lines.reduce((total, line) => total + line.units, 0);
}

function validIntent(intent: Intent): boolean {
	if (!intent || !id(intent.operationId) || !id(intent.orderId) || !id(intent.effectKey) ||
		!id(intent.requestDigest) || !count(intent.sequence) || !intent.sequence ||
		!isList(intent.expected) || !intent.expected.length ||
		new Set(intent.expected).size !== intent.expected.length ||
		!isList(intent.lines) || !intent.lines.length) return false;
	for (const result of intent.expected) if (!terminal(result)) return false;
	const seen = new Set<string>();
	for (const line of intent.lines) {
		if (!line || !id(line.lineId) || seen.has(line.lineId) ||
			!count(line.revision) || !id(line.beforeValue) || !id(line.dynamicValue) ||
			!count(line.units) || !line.units) return false;
		seen.add(line.lineId);
	}
	return count(units(intent));
}

// Compare by key, independently of row presentation order. Each key is consumed once.
function exactLines<T extends { readonly lineId: string }>(
	plan: Intent, rows: readonly T[], matches: (line: Line, row: T) => boolean
): boolean {
	if (!isList(rows) || rows.length !== plan.lines.length) return false;
	const remaining = new Map(plan.lines.map(line => [line.lineId, line]));
	for (const row of rows) {
		const line = remaining.get(row?.lineId);
		if (!line || !matches(line, row)) return false;
		remaining.delete(line.lineId);
	}
	return remaining.size === 0;
}

function sameLines(plan: Intent, observed: Request): boolean {
	return exactLines(plan, observed.lines, (a, b) =>
		a.revision === b.revision && a.units === b.units &&
		a.beforeValue === b.beforeValue && a.dynamicValue === b.dynamicValue);
}

function validPlan(input: ErpContentionJobInput): boolean {
	const { scenario, foreground: a, job: b, before } = input;
	if (!balanced(before) || !validIntent(a) || !validIntent(b) || a.operationId === b.operationId ||
		units(a) > before.available || units(b) > before.available) return false;
	if (scenario === 'same-order') {
		return a.orderId === b.orderId && a.effectKey === b.effectKey &&
			a.requestDigest === b.requestDigest && a.sequence === b.sequence && sameLines(a, b);
	}
	if (a.orderId === b.orderId || a.effectKey === b.effectKey || a.requestDigest === b.requestDigest) {
		return false;
	}
	switch (scenario) {
		case 'sequence-conflict': return a.sequence === b.sequence;
		case 'different-orders':
		case 'independent-job':
		case 'constraint-failure': return a.sequence !== b.sequence;
		default: return false;
	}
}

function validAttempt(plan: Intent, attempt: Attempt, writerId: string): boolean {
	if (!attempt || !id(attempt.connectionId) || attempt.writerId !== writerId ||
		attempt.operationId !== plan.operationId || attempt.orderId !== plan.orderId ||
		attempt.effectKey !== plan.effectKey || attempt.requestDigest !== plan.requestDigest ||
		attempt.sequence !== plan.sequence || !sameLines(plan, attempt) ||
		!count(attempt.startEvent) || !count(attempt.finishEvent) ||
		attempt.startEvent >= attempt.finishEvent || !isList(attempt.lockOrder)) return false;
	const keys = plan.lines.map(line => line.lineId).sort();
	return attempt.lockOrder.length === keys.length &&
		keys.every((key, index) => attempt.lockOrder[index] === key);
}

function validReceipt(plan: Intent, attempt: Attempt): boolean {
	const { receipt, reported, finishEvent } = attempt;
	if (receipt === null) return reported === 'unknown';
	return !!receipt && id(receipt.id) && receipt.operationId === plan.operationId &&
		receipt.effectKey === plan.effectKey && count(receipt.event) && terminal(receipt.outcome) &&
		plan.expected.includes(receipt.outcome) && (reported === 'unknown'
			? receipt.event > finishEvent
			: receipt.event === finishEvent && reported === receipt.outcome);
}

type Pair = readonly [Terminal, Terminal];

function possiblePairs(input: ErpContentionJobInput): readonly Pair[] {
	const { foreground, job, before } = input;
	const bothFit = units(job) <= before.available - units(foreground);
	function oneWinner(loser: Terminal): readonly Pair[] {
		return [['committed', loser], [loser, 'committed']];
	}
	switch (input.scenario) {
		case 'same-order': return oneWinner('duplicate');
		case 'different-orders': return bothFit ? [['committed', 'committed']] : oneWinner('stock-conflict');
		case 'independent-job':
			return bothFit ? [['committed', 'committed'], ['committed', 'late-failure']] :
				[['committed', 'late-failure']];
		case 'sequence-conflict': return oneWinner('sequence-conflict');
		case 'constraint-failure': return oneWinner('constraint-failure');
		default: return [];
	}
}

function matchesScenario(input: ErpContentionJobInput): boolean {
	const { foreground, job, evidence: { foreground: a, job: b } } = input;
	const pairs = possiblePairs(input).filter(([left, right]) =>
		foreground.expected.includes(left) && job.expected.includes(right));
	// Every registered alternative must have a compatible counterpart, even before a lookup.
	if (!foreground.expected.every(value => pairs.some(([left]) => left === value)) ||
		!job.expected.every(value => pairs.some(([, right]) => right === value))) return false;
	return pairs.some(([left, right]) =>
		(!a.receipt || a.receipt.outcome === left) && (!b.receipt || b.receipt.outcome === right) &&
		(left === 'committed' || b.finishEvent < a.finishEvent) &&
		(right === 'committed' || a.finishEvent < b.finishEvent));
}

function matchesReadback(
	input: ErpContentionJobInput, committed: readonly Intent[],
	readback: NonNullable<ErpContentionJobInput['evidence']['readback']>
): boolean {
	const { balance, orders } = readback;
	const reserved = committed.reduce((total, request) => total + units(request), input.before.reserved);
	if (!balanced(balance) || balance.onHand !== input.before.onHand || balance.reserved !== reserved ||
		!isList(orders)) return false;
	const remaining = new Map([input.foreground, input.job].map(plan => [plan.orderId, plan]));
	for (const order of orders) {
		const plan = remaining.get(order?.orderId);
		if (!plan) return false;
		const effect = committed.find(item => item.orderId === order.orderId);
		if (order.committedOperationId !== (effect?.operationId ?? null) ||
			order.sequence !== (effect?.sequence ?? null) ||
			!exactLines(plan, order.lines, (line, row) =>
				row.sourceRevision === line.revision && row.reserved === (effect ? line.units : 0) &&
				row.dynamicValue === (effect ? line.dynamicValue : line.beforeValue))) return false;
		remaining.delete(order.orderId);
	}
	return remaining.size === 0;
}

export function evaluateErpContentionJobOutcome(input: ErpContentionJobInput): ErpContentionJobOutcome {
	if (!input?.evidence) return blocked('scope');
	const { scope, grant, evidence, foreground, job } = input;
	const { foreground: a, job: b, lease, readback } = evidence;
	if (evidence.row !== 18 || !validScope(scope, evidence.scope) ||
		!validStock(input.stock, evidence.stock, scope.companyId) ||
		!id(evidence.writerCoverageId) || !id(evidence.negativeControlId)) return blocked('scope');
	const clock = instant(scope.fixedClock);
	if (!grant || grant.source !== 'host' || grant.role !== 'inventory-manager' ||
		grant.organizationId !== scope.organizationId || grant.companyId !== scope.companyId ||
		grant.subjectId !== scope.subjectId || grant.generation !== scope.grantGeneration ||
		grant.revoked !== false || !(instant(grant.expiresAt) > clock)) return blocked('authorization');
	if (!validPlan(input)) return blocked('plan');
	if (!validAttempt(foreground, a, scope.writerId) || !validAttempt(job, b, scope.writerId) ||
		a.connectionId === b.connectionId ||
		Math.max(a.startEvent, b.startEvent) >= Math.min(a.finishEvent, b.finishEvent)) {
		return blocked('interleaving');
	}
	if (!lease || !id(lease.id) || !id(lease.acceptanceId) || lease.operationId !== job.operationId ||
		lease.connectionId !== b.connectionId || lease.action !== 'reserve' ||
		lease.grantGeneration !== scope.grantGeneration || !(instant(lease.expiresAt) > clock)) {
		return blocked('lease');
	}
	if (!validReceipt(foreground, a) || !validReceipt(job, b)) return blocked('receipt');
	const events = [a.startEvent, b.startEvent, a.finishEvent, b.finishEvent];
	const receipts = [evidence.writerCoverageId, evidence.negativeControlId, lease.acceptanceId];
	for (const attempt of [a, b]) {
		if (!attempt.receipt) continue;
		receipts.push(attempt.receipt.id);
		if (attempt.reported === 'unknown') events.push(attempt.receipt.event);
	}
	if (new Set(events).size !== events.length || new Set(receipts).size !== receipts.length) {
		return blocked('receipt');
	}
	const jobStatus = !b.receipt ? 'pending' :
		b.receipt.outcome === 'committed' || b.receipt.outcome === 'duplicate' ? 'accepted' : 'isolated';
	if (lease.status !== jobStatus) return blocked('lease');
	if (!matchesScenario(input)) return blocked('outcome');
	if (!a.receipt || !b.receipt) {
		if (readback !== null) return blocked('readback');
		const pending = [a, b].filter(item => !item.receipt).map(item => item.operationId);
		return Object.freeze({ ...posture, status: 'query-required', operationIds: Object.freeze(pending) } as const);
	}
	const left = a.receipt.outcome;
	const right = b.receipt.outcome;
	const committed: Intent[] = [];
	if (left === 'committed') committed.push(foreground);
	if (right === 'committed') committed.push(job);
	if (!readback || !count(readback.event) || readback.event <= Math.max(...events) ||
		!matchesReadback(input, committed, readback)) return blocked('readback');
	const { onHand, reserved, available } = readback.balance;
	return Object.freeze({
		...posture, status: 'matched', scenario: input.scenario, foreground: left, job: right,
		reconciled: a.reported === 'unknown' || b.reported === 'unknown',
		balance: Object.freeze({ onHand, reserved, available }),
		committedOperationIds: Object.freeze(committed.map(item => item.operationId))
	} as const);
}
