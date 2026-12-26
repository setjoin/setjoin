/** T29 • Stage-0 pure synthetic TypeScript ERP boundary model. */
export const intercompanyRehearsalPosture = Object.freeze({
	stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending',
	atomicity: 'single-company-only', executesT47: false,
} as const);

type StockKey = Readonly<{
	organizationId: string;
	supplierCompanyId: string;
	productId: string;
	warehouseId: string;
	locationId: string;
	lotId: string;
	ownerId: string;
	unitId: string;
}>;

type Line = StockKey & Readonly<{
	buyerCompanyId: string;
	orderLineId: string;
	stockRevision: number;
	quantity: number;
	unitPriceMinor: number;
	currency: 'CNY' | 'USD' | 'EUR';
}>;

type Identity = Readonly<{
	organizationId: string;
	companyId: string;
	subjectId: string;
	deviceId: string;
	role: 'buyer' | 'supplier' | 'test-admin';
	membershipRevision: number;
	selectionGeneration: number;
}>;

const sharedFields = [
	'orderLineId', 'productId', 'unitId', 'quantity', 'unitPriceMinor', 'currency', 'totalMinor',
] as const;
const privateFields = ['warehouseId', 'locationId', 'lotId', 'ownerId', 'onHand', 'reserved'] as const;
type Field = (typeof sharedFields)[number] | (typeof privateFields)[number];

type Side = Readonly<{
	member: Identity & Readonly<{ active: boolean }>;
	grant: (Identity & Readonly<{
		receiptId: string;
		sampleId: string;
		configurationId: string;
		approvedLine: Line;
		action: 'preview-purchase' | 'preview-supply';
		status: 'approved' | 'denied' | 'revoked';
		validFrom: string;
		expiresOn: string;
		policyRevision: number;
	}>) | null;
	/** T27 field lists for this shared line only. */
	policy: Readonly<{
		receiptId: string;
		sampleId: string;
		companyId: string;
		revision: number;
		allowed: readonly Field[];
		forbidden: readonly Field[];
	}> | null;
}>;

const outcomes = [
	'previewed', 'invalid-line', 'invalid-reference', 'buyer-denied', 'supplier-denied',
	'duplicate-receipt', 'stock-mismatch', 'stock-conflict', 'already-recorded',
] as const;
type Outcome = (typeof outcomes)[number];
type LineScope = Pick<Line, 'organizationId' | 'buyerCompanyId' | 'orderLineId'>;
type Attempt = LineScope & Readonly<{ attemptId: string; outcome: Outcome }>;

export type IntercompanyRehearsalInput = Readonly<{
	attemptId: string;
	asOf: string;
	line: Line;
	reference: Readonly<{
		sampleId: string;
		configurationId: string;
		basis: 'synthetic-employee' | 'test-admin';
		line: Line;
	}> | null;
	buyer: Side;
	supplier: Side;
	/** Synthetic T10 observation, including the competing reservation and rollback checks. */
	stock: Readonly<{
		receiptId: string;
		sampleId: string;
		key: StockKey & LineScope;
		revision: number;
		onHand: number;
		reserved: number;
		contention: 'clear' | 'lost';
		rejectionRollback: 'confirmed' | 'missing';
		lineReserved: boolean;
		buyerBooked: boolean;
		supplierBooked: boolean;
	}> | null;
	/** Complete synthetic history for one buyer order line, including refusals. */
	history: readonly Attempt[];
}>;

function id(value: string): boolean {
	return typeof value === 'string' && /^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

const stockIds = [
	'organizationId', 'supplierCompanyId', 'productId', 'warehouseId', 'locationId',
	'lotId', 'ownerId', 'unitId',
] as const;
const lineKeys = [
	...stockIds, 'buyerCompanyId', 'orderLineId', 'stockRevision', 'quantity', 'unitPriceMinor', 'currency',
] as const;

function exactFields(actual: readonly Field[], expected: readonly Field[]): boolean {
	return Array.isArray(actual) && actual.length === expected.length &&
		expected.every((field) => actual.includes(field));
}

function authorized(
	side: Side, role: 'buyer' | 'supplier',
	reference: NonNullable<IntercompanyRehearsalInput['reference']>, asOf: string,
): boolean {
	const { sampleId, line, configurationId } = reference;
	const member = side?.member;
	const grant = side?.grant;
	const policy = side?.policy;
	const company = role === 'buyer' ? line.buyerCompanyId : line.supplierCompanyId;
	return member?.active === true && member.role === role &&
		member.organizationId === line.organizationId && member.companyId === company &&
		id(member.subjectId) && id(member.deviceId) &&
		positive(member.membershipRevision) && positive(member.selectionGeneration) &&
		grant?.status === 'approved' && id(grant.receiptId) && grant.sampleId === sampleId &&
		grant.configurationId === configurationId &&
		lineKeys.every((key) => grant.approvedLine?.[key] === line[key]) &&
		grant.action === (role === 'buyer' ? 'preview-purchase' : 'preview-supply') &&
		grant.role === role && grant.organizationId === line.organizationId && grant.companyId === company &&
		grant.subjectId === member.subjectId && grant.deviceId === member.deviceId &&
		grant.membershipRevision === member.membershipRevision &&
		grant.selectionGeneration === member.selectionGeneration &&
		day(grant.validFrom) && day(grant.expiresOn) && grant.validFrom <= asOf && asOf < grant.expiresOn &&
		policy != null && id(policy.receiptId) && policy.sampleId === sampleId &&
		policy.companyId === company && positive(policy.revision) && policy.revision === grant.policyRevision &&
		exactFields(policy.allowed, sharedFields) && exactFields(policy.forbidden, privateFields);
}

function assess(input: IntercompanyRehearsalInput): Outcome {
	const { line, reference, buyer, supplier, stock, asOf } = input;
	if (!day(asOf) || !stockIds.every((key) => id(line[key])) ||
		line.buyerCompanyId === line.supplierCompanyId || !positive(line.stockRevision) ||
		!positive(line.quantity) || !positive(line.unitPriceMinor) ||
		!positive(line.quantity * line.unitPriceMinor) || !['CNY', 'USD', 'EUR'].includes(line.currency)) {
		return 'invalid-line';
	}
	if (reference?.basis !== 'synthetic-employee' || !id(reference.sampleId) ||
		!id(reference.configurationId) || !lineKeys.every((key) => reference.line?.[key] === line[key])) {
		return 'invalid-reference';
	}
	const { sampleId } = reference;
	if (!authorized(buyer, 'buyer', reference, asOf)) return 'buyer-denied';
	if (!authorized(supplier, 'supplier', reference, asOf)) return 'supplier-denied';
	if (!stock || !id(stock.receiptId) || stock.sampleId !== sampleId ||
		stock.key?.buyerCompanyId !== line.buyerCompanyId || stock.key.orderLineId !== line.orderLineId ||
		!stockIds.every((key) => stock.key?.[key] === line[key]) || stock.revision !== line.stockRevision ||
		!Number.isSafeInteger(stock.onHand) || !Number.isSafeInteger(stock.reserved) ||
		stock.reserved < 0 || stock.reserved > stock.onHand || stock.rejectionRollback !== 'confirmed') {
		return 'stock-mismatch';
	}
	const receipts = [
		sampleId, stock.receiptId, buyer.grant?.receiptId, supplier.grant?.receiptId,
		buyer.policy?.receiptId, supplier.policy?.receiptId,
	];
	if (new Set(receipts).size !== receipts.length) return 'duplicate-receipt';
	if (stock.lineReserved !== false || stock.buyerBooked !== false || stock.supplierBooked !== false) {
		return 'already-recorded';
	}
	if (stock.contention !== 'clear' || line.quantity > stock.onHand - stock.reserved) {
		return 'stock-conflict';
	}
	return 'previewed';
}

function project(line: Line, stock: NonNullable<IntercompanyRehearsalInput['stock']>) {
	const { orderLineId, productId, unitId, quantity, unitPriceMinor, currency } = line;
	const totalMinor = quantity * unitPriceMinor;
	const available = stock.onHand - stock.reserved;
	// Only the shared object crosses the simulated company boundary.
	return Object.freeze({
		shared: Object.freeze({ orderLineId, productId, unitId, quantity, unitPriceMinor, currency, totalMinor }),
		supplierStock: Object.freeze({
			availableBefore: available, availableAfter: available - quantity,
			reservedBefore: stock.reserved, reservedAfter: stock.reserved + quantity,
		}),
		impact: Object.freeze({ reserve: quantity, buyerPayableMinor: totalMinor, supplierReceivableMinor: totalMinor }),
		reversal: Object.freeze({ reserve: -quantity, buyerPayableMinor: -totalMinor, supplierReceivableMinor: -totalMinor }),
	});
}

function copyHistory(scope: LineScope, history: readonly Attempt[]): readonly Attempt[] | null {
	if (!Array.isArray(history)) return null;
	const ids = new Set<string>();
	const copy: Attempt[] = [];
	let recorded = false;
	for (const entry of history) {
		if (!entry || !id(entry.attemptId) || ids.has(entry.attemptId) ||
			entry.organizationId !== scope.organizationId || entry.buyerCompanyId !== scope.buyerCompanyId ||
			entry.orderLineId !== scope.orderLineId || !outcomes.includes(entry.outcome)) return null;
		if (entry.outcome === 'previewed' && recorded) return null;
		if (entry.outcome === 'previewed' || entry.outcome === 'already-recorded') recorded = true;
		ids.add(entry.attemptId);
		copy.push(Object.freeze({ ...scope, attemptId: entry.attemptId, outcome: entry.outcome }));
	}
	return Object.freeze(copy);
}

/** Pure preview. Retrying a line requires carrying its returned history forward. */
export function rehearseIntercompanyFulfillment(input: IntercompanyRehearsalInput) {
	const posture = intercompanyRehearsalPosture;
	if (!input?.line || !id(input.attemptId) || !id(input.line.organizationId) ||
		!id(input.line.buyerCompanyId) || !id(input.line.orderLineId)) {
		return Object.freeze({ posture, outcome: 'invalid-scope', history: null, preview: null } as const);
	}
	const { line, attemptId, stock } = input;
	const { organizationId, buyerCompanyId, orderLineId } = line;
	const scope = { organizationId, buyerCompanyId, orderLineId };
	const history = copyHistory(scope, input.history);
	if (!history) {
		return Object.freeze({ posture, outcome: 'invalid-history', history: null, preview: null } as const);
	}
	if (history.some((entry) => entry.attemptId === attemptId)) {
		return Object.freeze({ posture, outcome: 'duplicate-attempt', history, preview: null } as const);
	}
	const recorded = history.some((entry) => entry.outcome === 'previewed' || entry.outcome === 'already-recorded');
	const outcome = recorded ? 'already-recorded' : assess(input);
	const receipt = Object.freeze({ ...scope, attemptId, outcome });
	return Object.freeze({
		posture, outcome, history: Object.freeze([...history, receipt]),
		preview: outcome === 'previewed' && stock ? project(line, stock) : null,
	});
}
