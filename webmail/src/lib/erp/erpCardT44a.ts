// Stage-0 pure synthetic TypeScript ERP boundary model. No live execution.
export const erpCardT44a = Object.freeze({
	card: 'T44.a',
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Origin = Readonly<{
	side: 'sales';
	companyId: string;
	orderId: string;
	lineId: string;
	currency: 'CNY' | 'USD' | 'EUR';
}>;

type SalesLine = Origin & Readonly<{
	status: 'confirmed';
	policy: 'ordered-quantity';
	revision: number;
	priceVersion: number;
	orderedQuantity: number;
	deliveredQuantity: number;
	unitPriceMinor: number;
	taxBps: number;
}>;

type Draft = Origin & Readonly<{
	requestId: string;
	draftId: string;
	kind: 'invoice' | 'credit' | 'reversal';
	originalInvoiceId: string | null;
	policy: 'ordered-quantity';
	sourceRevision: number;
	priceVersion: number;
	expectedRevision: number;
	businessDate: string;
	quantity: number;
	taxMinor: number;
}>;

type PostingLine = Readonly<{
	account: 'receivable' | 'sales' | 'tax';
	debitMinor: number;
	creditMinor: number;
}>;

type Receipt = Origin & Readonly<{
	receiptId: string;
	draftId: string;
	documentId: string;
	voucherId: string;
	originalVoucherId: string | null;
	journalId: string;
	businessDate: string;
	revision: number;
	status: 'posted' | 'reversed';
	kind: Draft['kind'];
	direction: 'debit' | 'credit';
	lines: readonly PostingLine[];
	openMinor: number;
}>;

export type SalesPosting = Readonly<{ draft: Draft; receipt: Receipt | null }>;

export type ErpCardT44aScenario = Readonly<{
	synthetic: true;
	asOf: string;
	actorId: string;
	grant: Readonly<{
		actorId: string;
		companyId: string;
		role: 'receivables-accountant';
		status: 'active' | 'revoked';
		validFrom: string;
		expiresOn: string;
	}>;
	source: SalesLine;
	/** BOOK snapshot for this sales line before the proposed posting. */
	book: Origin & Readonly<{
		journalId: string;
		status: 'open' | 'closed';
		lockedThrough: string | null;
		revision: number;
		openMinor: number;
	}>;
	history: readonly SalesPosting[];
	proposed: SalesPosting;
}>;

type Blocker = 'scope' | 'source' | 'grant' | 'book' | 'revision' | 'draft'
	| 'receipt' | 'duplicate' | 'quantity' | 'link' | 'amount' | 'balance';

function blocked(reason: Blocker) {
	return Object.freeze({ ...erpCardT44a, status: 'blocked', reason } as const);
}

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function natural(value: number): boolean {
	return Number.isSafeInteger(value) && value >= 0;
}

function positive(value: number): boolean {
	return natural(value) && value > 0;
}

function confirmed(s: SalesLine): boolean {
	return s?.side === 'sales' && s.status === 'confirmed' && s.policy === 'ordered-quantity'
		&& id(s.companyId) && id(s.orderId) && id(s.lineId)
		&& (s.currency === 'CNY' || s.currency === 'USD' || s.currency === 'EUR')
		&& positive(s.revision) && positive(s.priceVersion) && positive(s.orderedQuantity)
		&& natural(s.deliveredQuantity) && positive(s.unitPriceMinor)
		&& natural(s.taxBps) && s.taxBps <= 10000;
}

function sameOrigin(s: SalesLine, other: Origin): boolean {
	return other?.side === s.side && other.companyId === s.companyId
		&& other.orderId === s.orderId && other.lineId === s.lineId && other.currency === s.currency;
}

// Round half up per invoice. A credit removes the difference between two
// remaining tax amounts so splitting the credit cannot strand a minor unit.
function tax(s: SalesLine, quantity: number): number {
	const net = BigInt(quantity) * BigInt(s.unitPriceMinor);
	return Number((net * BigInt(s.taxBps) + BigInt(5000)) / BigInt(10000));
}

function matchesLines(lines: readonly PostingLine[], invoice: boolean, net: number, taxMinor: number) {
	const expected = new Map<string, number>([['receivable', net + taxMinor], ['sales', -net]]);
	if (taxMinor > 0) expected.set('tax', -taxMinor);
	for (const line of lines) {
		const signed = expected.get(line?.account);
		if (signed === undefined) return false;
		const debit = invoice ? signed : -signed;
		if (line.debitMinor !== Math.max(debit, 0) || line.creditMinor !== Math.max(-debit, 0)) {
			return false;
		}
		expected.delete(line.account);
	}
	return expected.size === 0;
}

type Invoice = Readonly<{ voucherId: string; quantity: number; remaining: number }>;

function entry(d: Draft, r: Receipt, netMinor: number) {
	const lines = r.lines.map(({ account, debitMinor, creditMinor }) =>
		Object.freeze({ account, debitMinor, creditMinor }));
	return Object.freeze({
		requestId: d.requestId, draftId: d.draftId, kind: d.kind, quantity: d.quantity,
		documentId: r.documentId, originalInvoiceId: d.originalInvoiceId,
		receiptId: r.receiptId, voucherId: r.voucherId, originalVoucherId: r.originalVoucherId,
		businessDate: r.businessDate, status: r.status, direction: r.direction, revision: r.revision,
		netMinor, taxMinor: d.taxMinor, grossMinor: netMinor + d.taxMinor,
		lines: Object.freeze(lines), openMinor: r.openMinor
	});
}

/** Replay one complete sales-line history and reconcile one proposed change. */
export function modelErpCardT44a(input: ErpCardT44aScenario) {
	if (input?.synthetic !== true || !day(input.asOf)) return blocked('scope');
	const { source: s, actorId, grant, book, history, proposed, asOf } = input;
	if (!confirmed(s)) return blocked('source');
	if (!id(actorId) || grant?.actorId !== actorId || grant.companyId !== s.companyId
		|| grant.role !== 'receivables-accountant' || grant.status !== 'active'
		|| !day(grant.validFrom) || !day(grant.expiresOn)
		|| grant.validFrom > asOf || asOf >= grant.expiresOn) return blocked('grant');
	if (!sameOrigin(s, book) || book.status !== 'open' || !id(book.journalId)
		|| (book.lockedThrough !== null && !day(book.lockedThrough))
		|| !natural(book.openMinor) || !Array.isArray(history)) return blocked('book');
	if (book.revision !== history.length) return blocked('revision');

	const invoices = new Map<string, Invoice>();
	const seen = new Set<string>();
	const entries: ReturnType<typeof entry>[] = [];
	let invoicedQuantity = 0;
	let creditedQuantity = 0;
	let openMinor = 0;
	let lastDate = '';

	for (let i = 0; i <= history.length; i++) {
		const current = i === history.length;
		if (current && book.openMinor !== openMinor) return blocked('balance');
		const posting: SalesPosting = current ? proposed : history[i];
		const d = posting?.draft;
		if (!sameOrigin(s, d) || d.policy !== s.policy || !id(d.requestId) || !id(d.draftId)
			|| (d.kind !== 'invoice' && d.kind !== 'credit' && d.kind !== 'reversal')
			|| !day(d.businessDate) || d.businessDate > asOf || d.businessDate < lastDate) {
			return blocked('draft');
		}
		if (current && book.lockedThrough !== null && d.businessDate <= book.lockedThrough) {
			return blocked('book');
		}
		if (d.sourceRevision !== s.revision || d.priceVersion !== s.priceVersion
			|| d.expectedRevision !== i) return blocked('revision');
		const invoice = d.kind === 'invoice';
		const r = posting.receipt;
		if (!r || !sameOrigin(s, r) || r.draftId !== d.draftId || r.journalId !== book.journalId
			|| !id(r.receiptId) || !id(r.documentId) || !id(r.voucherId) || r.kind !== d.kind
			|| r.businessDate !== d.businessDate || r.revision !== i + 1
			|| r.status !== (d.kind === 'reversal' ? 'reversed' : 'posted')
			|| r.direction !== (invoice ? 'debit' : 'credit')) return blocked('receipt');
		for (const key of [`request:${d.requestId}`, `draft:${d.draftId}`, `document:${r.documentId}`,
			`receipt:${r.receiptId}`, `voucher:${r.voucherId}`]) {
			if (seen.has(key)) return blocked('duplicate');
			seen.add(key);
		}

		if (!positive(d.quantity)) return blocked('quantity');
		let taxMinor: number;
		if (invoice) {
			if (d.originalInvoiceId !== null || r.originalVoucherId !== null) return blocked('link');
			if (d.quantity > s.orderedQuantity - invoicedQuantity) return blocked('quantity');
			invoicedQuantity += d.quantity;
			taxMinor = tax(s, d.quantity);
			invoices.set(r.documentId, {
				voucherId: r.voucherId, quantity: d.quantity, remaining: d.quantity
			});
		} else {
			if (!d.originalInvoiceId || !id(d.originalInvoiceId)) return blocked('link');
			const original = invoices.get(d.originalInvoiceId);
			if (!original || original.voucherId !== r.originalVoucherId) return blocked('link');
			if (d.quantity > original.remaining
				|| (d.kind === 'reversal' && d.quantity !== original.quantity)) return blocked('quantity');
			const remaining = original.remaining - d.quantity;
			taxMinor = tax(s, original.remaining) - tax(s, remaining);
			creditedQuantity += d.quantity;
			invoices.set(d.originalInvoiceId, { ...original, remaining });
		}
		const netMinor = d.quantity * s.unitPriceMinor;
		const grossMinor = netMinor + taxMinor;
		if (!positive(grossMinor) || d.taxMinor !== taxMinor || !Array.isArray(r.lines)
			|| !matchesLines(r.lines, invoice, netMinor, taxMinor)) return blocked('amount');
		openMinor += invoice ? grossMinor : -grossMinor;
		if (!natural(openMinor) || r.openMinor !== openMinor) return blocked('balance');
		entries.push(entry(d, r, netMinor));
		lastDate = d.businessDate;
	}

	const source = Object.freeze({
		side: s.side, companyId: s.companyId, orderId: s.orderId, lineId: s.lineId,
		status: s.status, revision: s.revision, priceVersion: s.priceVersion, policy: s.policy,
		orderedQuantity: s.orderedQuantity, deliveredQuantity: s.deliveredQuantity,
		unitPriceMinor: s.unitPriceMinor, taxBps: s.taxBps, currency: s.currency
	});
	return Object.freeze({
		...erpCardT44a, status: 'simulated', source, journalId: book.journalId,
		lockedThrough: book.lockedThrough, revision: entries.length, entries: Object.freeze(entries),
		invoicedQuantity, creditedQuantity, openMinor
	} as const);
}
