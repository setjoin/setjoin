import { SvelteDate, SvelteSet } from 'svelte/reactivity';

/** Stage-0 pure synthetic TypeScript ERP boundary model. No live execution. */
export const erpCardT38 = Object.freeze({
	enabled: false, g0Status: 'no-go', liveVerification: 'pending'
} as const);

type Evidence = Readonly<{ scopeId: string; receiptId: string }>;
type Scenario = Evidence & Readonly<{
	card: 'T22' | 'T23';
	scenario: 1 | 2 | 3 | 4;
	inputSummaryId: string;
	result: 'passed';
}>;

export type T38Context = Readonly<{
	synthetic: true;
	scopeId: string;
	companyId: string;
	actorId: string;
	today: string;
	/** Hypothetical intake only. These receipts cannot enable the card. */
	intake: Readonly<{
		productScope: Evidence & Readonly<{ decision: 'G0-GO' }>;
		serviceSample: Evidence & Readonly<{ decision: 'G1-GO' }>;
		applicationOwner: Evidence;
		hostOwner: Evidence;
		scenarios: readonly Scenario[];
		formalSale: Evidence & Readonly<{
			card: 'T38';
			companyId: string;
			permission: 'limited' | 'G2-GO';
			extensions: readonly string[];
		}>;
	}>;
	sale: Readonly<{
		entry: 'home(sale)';
		installed: boolean;
		extensions: readonly string[];
		companyIds: readonly string[];
		currency: 'USD';
		locale: 'en_US';
		demo: boolean;
	}>;
	grants: readonly Readonly<{
		actorId: string;
		companyId: string;
		role: 'salesperson';
		revoked: boolean;
		expiresOn: string;
		maxDiscountBps: number;
	}>[];
}>;

type Customer = Readonly<{
	customerId: string;
	companyId: string;
	relationshipId: string;
	relationshipRevision: number;
	eligible: boolean;
	fieldsPermitted: boolean;
}>;

type Service = Readonly<{
	productId: string;
	companyId: string;
	kind: 'service';
	invoiceOn: 'ordered';
	fieldsPermitted: boolean;
	unitId: string;
	baseUnitId: string;
	unitCategory: string;
	baseCategory: string;
	baseUnitsPerUnit: number;
	currency: 'USD';
	basePriceCents: number;
	priceRevision: number;
	validFrom: string;
	validUntil: string;
}>;

export type T38Terms = Readonly<{
	customer: Customer;
	validUntil: string;
	lines: readonly Readonly<{ service: Service; quantity: number; discountBps: number }>[];
}>;

type PricedTerms = T38Terms & Readonly<{ totalCents: number }>;
export type T38Quote = Readonly<{
	scopeId: string;
	companyId: string;
	actorId: string;
	quoteId: string;
	revision: number;
	reviewedOn: string;
	terms: PricedTerms;
	phase: 'draft' | 'awaiting-receipt' | 'confirmed' | 'cancelled';
	requestId: string | null;
	receiptId: string | null;
}>;

type ConfirmationReceipt = Evidence & Readonly<{
	companyId: string;
	actorId: string;
	quoteId: string;
	draftRevision: number;
	requestId: string;
	outcome: 'confirmed' | 'not-applied';
}>;

type Downstream = Readonly<{
	quoteId: string;
	companyId: string;
	revision: number;
	complete: boolean;
	documents: readonly Readonly<{ id: string; state: 'active' | 'void' }>[];
}>;

type Existing = Readonly<{ quote: T38Quote; expectedRevision: number }>;
export type T38Command =
	| Readonly<{ action: 'create'; quoteId: string; terms: T38Terms }>
	| (Existing & Readonly<{ action: 'revalidate'; terms: T38Terms }>)
	| (Existing & Readonly<{ action: 'confirm'; terms: T38Terms; requestId: string }>)
	| (Existing & Readonly<{ action: 'lookup'; receipts: readonly ConfirmationReceipt[] }>)
	| (Existing & Readonly<{ action: 'cancel'; downstream: Downstream }>);

type Blocker = 'scope' | 'configuration' | 'unauthorized' | 'invalid-quote' | 'stale-revision'
	| 'invalid-terms' | 'discount' | 'expired' | 'revalidate' | 'lookup-required'
	| 'receipt' | 'downstream' | 'wrong-phase' | 'unknown-action';

function blocked(reason: Blocker) {
	return Object.freeze({ status: 'blocked', reason } as const);
}

function accepted(quote: T38Quote) {
	return Object.freeze({ status: 'simulated', quote: Object.freeze(quote) } as const);
}

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]*$/.test(value);
}

function day(value: string): boolean {
	return typeof value === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(value)
		&& Number.isFinite(Date.parse(value)) && new SvelteDate(value).toISOString().slice(0, 10) === value;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function basisPoints(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0 && value <= 10000;
}

// Keep readonly element types while checking the runtime container.
function list(value: readonly unknown[]): boolean {
	return Array.isArray(value);
}

function distinctIds(values: readonly string[]): boolean {
	return list(values) && values.length > 0 && new SvelteSet(values).size === values.length
		&& Array.from(values).every(id);
}

function admitted(context: T38Context): boolean {
	const { intake, scopeId } = context;
	if (context.synthetic !== true || !id(scopeId) || !intake) return false;
	const { productScope, serviceSample, applicationOwner, hostOwner, formalSale, scenarios } = intake;
	if (productScope?.decision !== 'G0-GO' || serviceSample?.decision !== 'G1-GO'
		|| formalSale?.card !== 'T38' || formalSale.companyId !== context.companyId
		|| !['limited', 'G2-GO'].includes(formalSale.permission)
		|| !list(scenarios) || scenarios.length !== 8) return false;
	const seen = new SvelteSet<string>();
	for (const sample of scenarios) {
		if (!sample || !['T22', 'T23'].includes(sample.card) || ![1, 2, 3, 4].includes(sample.scenario)
			|| sample.result !== 'passed' || !id(sample.inputSummaryId)) return false;
		seen.add(sample.card + '-' + sample.scenario);
	}
	const proofs = [productScope, serviceSample, applicationOwner, hostOwner, formalSale, ...scenarios];
	return seen.size === 8 && proofs.every(proof => proof?.scopeId === scopeId)
		&& distinctIds(proofs.map(proof => proof.receiptId));
}

function configured({ sale, companyId, intake }: T38Context): boolean {
	const approved = intake.formalSale.extensions;
	return sale?.entry === 'home(sale)' && sale.installed === true && sale.demo === false
		&& sale.currency === 'USD' && sale.locale === 'en_US' && id(companyId)
		&& list(sale.companyIds) && sale.companyIds.length === 1 && sale.companyIds[0] === companyId
		&& distinctIds(approved) && distinctIds(sale.extensions) && approved.length === sale.extensions.length
		&& approved.every(extension => sale.extensions.includes(extension));
}

function discountLimit({ grants, actorId, companyId, today }: T38Context): number | null {
	if (!id(actorId) || !day(today) || !list(grants) || grants.length !== 1) return null;
	const grant = grants[0];
	return grant?.actorId === actorId && grant.companyId === companyId && grant.role === 'salesperson'
		&& grant.revoked === false && day(grant.expiresOn) && today <= grant.expiresOn
		&& basisPoints(grant.maxDiscountBps) ? grant.maxDiscountBps : null;
}

// Project only permitted scalar fields. Even a previously returned quote is caller input.
function price(terms: T38Terms, company: string, on: string, limit: number): PricedTerms | Blocker {
	const partner = terms?.customer;
	if (!partner || !id(partner.customerId) || partner.companyId !== company || !id(partner.relationshipId)
		|| !positive(partner.relationshipRevision) || partner.eligible !== true || partner.fieldsPermitted !== true
		|| !day(terms.validUntil) || !list(terms.lines) || !terms.lines.length) return 'invalid-terms';
	if (terms.validUntil < on) return 'expired';
	const customer = Object.freeze({
		customerId: partner.customerId, companyId: company, relationshipId: partner.relationshipId,
		relationshipRevision: partner.relationshipRevision, eligible: true, fieldsPermitted: true
	});
	const products = new SvelteSet<string>();
	const lines: T38Terms['lines'][number][] = [];
	let totalCents = 0;
	for (const line of terms.lines) {
		const item: Service = line?.service;
		if (!item || !id(item.productId) || products.has(item.productId) || item.companyId !== company
			|| item.kind !== 'service' || item.invoiceOn !== 'ordered' || item.fieldsPermitted !== true
			|| !id(item.unitId) || !id(item.baseUnitId) || !id(item.unitCategory)
			|| item.unitCategory !== item.baseCategory || !positive(item.baseUnitsPerUnit)
			|| (item.unitId === item.baseUnitId && item.baseUnitsPerUnit !== 1)
			|| item.currency !== 'USD' || !positive(item.basePriceCents) || !positive(item.priceRevision)
			|| !day(item.validFrom) || !day(item.validUntil) || item.validFrom > on
			|| !positive(line.quantity) || !basisPoints(line.discountBps)) return 'invalid-terms';
		if (item.validUntil < on) return 'expired';
		if (line.discountBps > limit) return 'discount';
		// Round half up once per line. Check for overflow before rounding.
		const gross = line.quantity * item.baseUnitsPerUnit * item.basePriceCents;
		const scaled = gross * (10000 - line.discountBps) + 5000;
		if (!positive(gross) || !positive(scaled)) return 'invalid-terms';
		totalCents += Math.floor(scaled / 10000);
		if (!Number.isSafeInteger(totalCents)) return 'invalid-terms';
		products.add(item.productId);
		const service = Object.freeze({
			productId: item.productId, companyId: company, kind: item.kind, invoiceOn: item.invoiceOn,
			fieldsPermitted: true, unitId: item.unitId, baseUnitId: item.baseUnitId,
			unitCategory: item.unitCategory, baseCategory: item.baseCategory,
			baseUnitsPerUnit: item.baseUnitsPerUnit, currency: item.currency,
			basePriceCents: item.basePriceCents, priceRevision: item.priceRevision,
			validFrom: item.validFrom, validUntil: item.validUntil
		});
		lines.push(Object.freeze({ service, quantity: line.quantity, discountBps: line.discountBps }));
	}
	return Object.freeze({ customer, validUntil: terms.validUntil, lines: Object.freeze(lines), totalCents });
}

function readQuote(context: T38Context, source: T38Quote): T38Quote | null {
	if (!source || source.scopeId !== context.scopeId || source.companyId !== context.companyId
		|| source.actorId !== context.actorId || !id(source.quoteId) || !positive(source.revision)
		|| !day(source.reviewedOn) || source.reviewedOn > context.today) return null;
	const { phase, requestId, receiptId, revision, reviewedOn, quoteId, actorId, companyId, scopeId } = source;
	switch (phase) {
		case 'draft':
			if (requestId !== null || receiptId !== null) return null;
			break;
		case 'awaiting-receipt':
			if (revision < 2 || !requestId || !id(requestId) || receiptId !== null) return null;
			break;
		case 'confirmed':
		case 'cancelled':
			if (revision < (phase === 'confirmed' ? 3 : 4) || !requestId || !id(requestId)
				|| !receiptId || !id(receiptId)) return null;
			break;
		default: return null;
	}
	const terms = price(source.terms, companyId, reviewedOn, 10000);
	if (typeof terms === 'string' || source.terms.totalCents !== terms.totalCents) return null;
	return { scopeId, companyId, actorId, quoteId, revision, reviewedOn, terms, phase, requestId, receiptId };
}

function canRefresh(previous: PricedTerms, current: PricedTerms): boolean {
	const before = previous.customer;
	const after = current.customer;
	return before.customerId === after.customerId && before.relationshipId === after.relationshipId
		&& before.relationshipRevision <= after.relationshipRevision && previous.lines.length === current.lines.length
		&& previous.lines.every(({ service }, index) => {
			const next = current.lines[index].service;
			return service.productId === next.productId && (service.priceRevision < next.priceRevision
				|| JSON.stringify(service) === JSON.stringify(next));
		});
}

function clearToCancel(quote: T38Quote, snapshot: Downstream): boolean {
	if (snapshot?.complete !== true || snapshot.companyId !== quote.companyId || snapshot.quoteId !== quote.quoteId
		|| snapshot.revision !== quote.revision || !list(snapshot.documents)) return false;
	const seen = new SvelteSet<string>();
	for (const doc of snapshot.documents) {
		if (doc?.state !== 'void' || !id(doc.id) || seen.has(doc.id)) return false;
		seen.add(doc.id);
	}
	return true;
}

/** Supply the latest synthetic quote and fresh authority for each step. */
export function modelErpCardT38(context: T38Context, command: T38Command) {
	if (!context || !admitted(context)) return blocked('scope');
	if (!configured(context)) return blocked('configuration');
	const limit = discountLimit(context);
	if (limit === null) return blocked('unauthorized');
	const { companyId, actorId, scopeId, today } = context;
	if (!command) return blocked('unknown-action');
	if (command.action === 'create') {
		if (!id(command.quoteId)) return blocked('invalid-quote');
		const terms = price(command.terms, companyId, today, limit);
		if (typeof terms === 'string') return blocked(terms);
		return accepted({ scopeId, companyId, actorId, quoteId: command.quoteId, revision: 1,
			reviewedOn: today, terms, phase: 'draft', requestId: null, receiptId: null });
	}

	const quote = readQuote(context, command.quote);
	if (!quote) return blocked('invalid-quote');
	const revision = quote.revision + 1;
	if (command.expectedRevision !== quote.revision || !positive(revision)) return blocked('stale-revision');
	if (command.action === 'lookup') {
		if (quote.phase !== 'awaiting-receipt') return blocked('wrong-phase');
		if (!list(command.receipts) || command.receipts.length !== 1) return blocked('receipt');
		const receipt = command.receipts[0];
		if (receipt?.scopeId !== scopeId || receipt.companyId !== companyId
			|| receipt.actorId !== actorId || receipt.quoteId !== quote.quoteId
			|| receipt.draftRevision !== quote.revision - 1 || receipt.requestId !== quote.requestId
			|| !id(receipt.receiptId)) return blocked('receipt');
		if (receipt.outcome === 'not-applied') {
			return accepted({ ...quote, revision, phase: 'draft', requestId: null });
		}
		if (receipt.outcome !== 'confirmed') return blocked('receipt');
		return accepted({ ...quote, revision, phase: 'confirmed', receiptId: receipt.receiptId });
	}
	if (quote.phase === 'awaiting-receipt') return blocked('lookup-required');
	if (command.action === 'cancel') {
		if (quote.phase !== 'confirmed') return blocked('wrong-phase');
		if (!clearToCancel(quote, command.downstream)) return blocked('downstream');
		return accepted({ ...quote, revision, phase: 'cancelled' });
	}
	if (command.action !== 'confirm' && command.action !== 'revalidate') return blocked('unknown-action');
	if (quote.phase !== 'draft') return blocked('wrong-phase');
	const terms = price(command.terms, companyId, today, limit);
	if (typeof terms === 'string') return blocked(terms);
	if (command.action === 'revalidate') {
		if (!canRefresh(quote.terms, terms)) return blocked('invalid-terms');
		return accepted({ ...quote, revision, reviewedOn: today, terms });
	}
	if (!id(command.requestId)) return blocked('invalid-quote');
	// A pending confirmation must leave one revision for receipt lookup.
	if (!positive(revision + 1)) return blocked('stale-revision');
	// Both sides are canonical projections. Equal totals alone do not preserve the promise.
	if (JSON.stringify(quote.terms) !== JSON.stringify(terms)) return blocked('revalidate');
	return accepted({ ...quote, revision, phase: 'awaiting-receipt', requestId: command.requestId });
}
