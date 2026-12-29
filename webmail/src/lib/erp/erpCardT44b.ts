import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';

// Stage-0 pure synthetic ERP boundary. Replay a complete purchase book from revision zero.
export const erpCardT44b = Object.freeze({
	card: 'T44.b',
	enabled: false,
	g0Status: 'no-go',
	liveVerification: 'pending'
} as const);

type Currency = 'CNY' | 'EUR' | 'USD';
type Direction = 'bill' | 'supplier-credit' | 'reversal';

type PurchaseLine = Readonly<{
	kind: 'purchase';
	companyId: string;
	supplierId: string;
	purchaseId: string;
	originalNumber: string;
	lineId: string;
	status: 'approved' | 'cancelled';
	receiptId: string;
	revision: number;
	basis: 'net-received';
	ordered: number;
	netReceived: number;
	returned: number;
	unitMinor: number;
	taxBps: number;
	currency: Currency;
}>;

type Draft = Readonly<{
	draftId: string;
	companyId: string;
	supplierId: string;
	supplierReference: string;
	purchaseId: string;
	lineId: string;
	receiptId: string;
	sourceRevision: number;
	bookRevision: number;
	businessDay: string;
	direction: Direction;
	originalVoucherId: string | null;
	basis: 'net-received';
	alreadyBilled: number;
	quantity: number;
	currency: Currency;
	netMinor: number;
	taxMinor: number;
	totalMinor: number;
}>;

type LedgerLine = Readonly<{
	account: 'purchases' | 'input-tax' | 'payable';
	debitMinor: number;
	creditMinor: number;
}>;

type PostingReceipt = Readonly<{
	receiptId: string;
	voucherId: string;
	companyId: string;
	journalId: string;
	draftId: string;
	revision: number;
	status: 'posted' | 'reversed';
	businessDay: string;
	currency: Currency;
	direction: Direction;
	originalVoucherId: string | null;
	lines: readonly LedgerLine[];
	/** T43 readback for the purchase line after this voucher. */
	openPayableMinor: number;
}>;

export type T44bEntry = Readonly<{
	asOf: string;
	lockedThrough: string;
	actorId: string;
	grant: Readonly<{
		actorId: string;
		companyId: string;
		journalId: string;
		role: 'payables-accountant';
		status: 'active' | 'revoked';
		validFrom: string;
		expiresOn: string;
	}>;
	source: PurchaseLine;
	draft: Draft;
	receipt: PostingReceipt;
}>;

export type T44bScenario = Readonly<{
	synthetic: true;
	companyId: string;
	journalId: string;
	currency: Currency;
	entries: readonly T44bEntry[];
}>;

type Blocker = 'invalid-book' | 'unauthorized' | 'locked-or-invalid-day' | 'invalid-source'
	| 'stale-source' | 'invalid-draft' | 'stale-book' | 'duplicate' | 'over-received'
	| 'invalid-credit' | 'amount-mismatch' | 'invalid-receipt' | 'balance-mismatch';

function blocked(reason: Blocker) {
	return Object.freeze({ ...erpCardT44b, status: 'blocked' as const, reason });
}

function id(value: string): boolean {
	return typeof value === 'string' && /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(value);
}

function day(value: string): boolean {
	if (typeof value !== 'string' || !/^[1-9]\d{3}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new SvelteDate(value + 'T00:00:00Z');
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

function whole(value: number, minimum = 0): boolean {
	return Number.isSafeInteger(value) && value >= minimum;
}

function validBook(book: T44bScenario): boolean {
	return book?.synthetic === true && id(book.companyId) && id(book.journalId) &&
		['CNY', 'EUR', 'USD'].includes(book.currency) &&
		Array.isArray(book.entries) && book.entries.length > 0;
}

function authorized(book: T44bScenario, entry: T44bEntry): boolean {
	const { actorId, grant, asOf } = entry;
	return id(actorId) && grant?.actorId === actorId && grant.companyId === book.companyId &&
		grant.journalId === book.journalId && grant.role === 'payables-accountant' &&
		grant.status === 'active' && day(grant.validFrom) && day(grant.expiresOn) &&
		grant.validFrom <= asOf && asOf < grant.expiresOn;
}

function validSource(book: T44bScenario, source: PurchaseLine): boolean {
	return source?.kind === 'purchase' && source.companyId === book.companyId &&
		source.currency === book.currency && source.basis === 'net-received' &&
		(source.status === 'approved' || source.status === 'cancelled') &&
		id(source.purchaseId) && id(source.lineId) && id(source.originalNumber) &&
		id(source.supplierId) && id(source.receiptId) && whole(source.revision, 1) &&
		whole(source.ordered, 1) && whole(source.netReceived) && whole(source.returned) &&
		source.netReceived <= source.ordered - source.returned &&
		whole(source.unitMinor, 1) && whole(source.taxBps) && source.taxBps <= 10000;
}

function consistent(previous: PurchaseLine, next: PurchaseLine): boolean {
	if (previous.ordered !== next.ordered || previous.unitMinor !== next.unitMinor ||
		previous.taxBps !== next.taxBps || next.revision < previous.revision ||
		(previous.status === 'cancelled' && next.status !== 'cancelled')) return false;
	if (previous.revision === next.revision) {
		return previous.receiptId === next.receiptId && previous.status === next.status &&
			previous.netReceived === next.netReceived && previous.returned === next.returned;
	}
	return next.returned >= previous.returned &&
		next.netReceived + next.returned >= previous.netReceived + previous.returned;
}

// Round half up in minor units. Credits release the difference between the old and
// remaining bill tax, so splitting a credit cannot leave a rounding residue.
function tax(source: PurchaseLine, quantity: number): number {
	const scaled = source.unitMinor * quantity * source.taxBps + 5000;
	return whole(scaled) ? Math.floor(scaled / 10000) : NaN;
}

function voucherLines(draft: Draft): readonly LedgerLine[] {
	function line(account: LedgerLine['account'], amount: number): LedgerLine {
		const debit = (account !== 'payable') === (draft.direction === 'bill');
		return Object.freeze({ account, debitMinor: debit ? amount : 0, creditMinor: debit ? 0 : amount });
	}
	return Object.freeze([
		line('purchases', draft.netMinor),
		...(draft.taxMinor ? [line('input-tax', draft.taxMinor)] : []),
		line('payable', draft.totalMinor)
	]);
}

function matchesLines(actual: readonly LedgerLine[], expected: readonly LedgerLine[]): boolean {
	if (actual.length !== expected.length) return false;
	return expected.every(line => actual.some(item => item?.account === line.account &&
		item.debitMinor === line.debitMinor && item.creditMinor === line.creditMinor));
}

function validReceipt(
	book: T44bScenario, draft: Draft, receipt: PostingReceipt, lines: readonly LedgerLine[]
): boolean {
	return id(receipt?.receiptId) && id(receipt.voucherId) &&
		receipt.companyId === book.companyId && receipt.journalId === book.journalId &&
		receipt.draftId === draft.draftId && receipt.revision === draft.bookRevision + 1 &&
		receipt.businessDay === draft.businessDay && receipt.currency === book.currency &&
		receipt.direction === draft.direction && receipt.originalVoucherId === draft.originalVoucherId &&
		receipt.status === (draft.direction === 'reversal' ? 'reversed' : 'posted') &&
		Array.isArray(receipt.lines) && matchesLines(receipt.lines, lines);
}

type Balance = Readonly<{
	source: PurchaseLine;
	billed: number;
	openPayableMinor: number;
	excessQuantity: number;
}>;

type Posting = Readonly<{
	source: PurchaseLine;
	draft: Draft;
	voucher: PostingReceipt;
}>;

/** Only the validated scalar fields cross the boundary, including on structurally wider inputs. */
function snapshot(source: PurchaseLine, draft: Draft, receipt: PostingReceipt, lines: readonly LedgerLine[]): Posting {
	return Object.freeze({
		source: Object.freeze({
			kind: source.kind, companyId: source.companyId, supplierId: source.supplierId,
			purchaseId: source.purchaseId, originalNumber: source.originalNumber, lineId: source.lineId,
			status: source.status, receiptId: source.receiptId, revision: source.revision, basis: source.basis,
			ordered: source.ordered, netReceived: source.netReceived, returned: source.returned,
			unitMinor: source.unitMinor, taxBps: source.taxBps, currency: source.currency
		}),
		draft: Object.freeze({
			draftId: draft.draftId, companyId: draft.companyId, supplierId: draft.supplierId,
			supplierReference: draft.supplierReference, purchaseId: draft.purchaseId, lineId: draft.lineId,
			receiptId: draft.receiptId, sourceRevision: draft.sourceRevision, bookRevision: draft.bookRevision,
			businessDay: draft.businessDay, direction: draft.direction, originalVoucherId: draft.originalVoucherId,
			basis: draft.basis, alreadyBilled: draft.alreadyBilled, quantity: draft.quantity,
			currency: draft.currency, netMinor: draft.netMinor, taxMinor: draft.taxMinor, totalMinor: draft.totalMinor
		}),
		voucher: Object.freeze({
			receiptId: receipt.receiptId, voucherId: receipt.voucherId, companyId: receipt.companyId,
			journalId: receipt.journalId, draftId: receipt.draftId, revision: receipt.revision,
			status: receipt.status, businessDay: receipt.businessDay, currency: receipt.currency,
			direction: receipt.direction, originalVoucherId: receipt.originalVoucherId, lines,
			openPayableMinor: receipt.openPayableMinor
		})
	});
}

export function modelErpCardT44b(book: T44bScenario) {
	if (!validBook(book)) return blocked('invalid-book');

	const postings: Posting[] = [];
	const purchases = new SvelteMap<string, PurchaseLine>();
	const balances = new SvelteMap<string, Balance>();
	const bills = new SvelteMap<string, Readonly<{ key: string; businessDay: string; remaining: number }>>();
	const supplierReferences = new SvelteSet<string>();
	const draftIds = new SvelteSet<string>();
	const voucherIds = new SvelteSet<string>();
	const receiptIds = new SvelteSet<string>();
	const sourceReceipts = new SvelteSet<string>();
	let lastDay = '';
	let lastLock = '';
	let total = 0;

	for (const entry of book.entries) {
		if (!entry || !day(entry.asOf) || !day(entry.lockedThrough) ||
			entry.asOf < lastDay || entry.lockedThrough < lastLock) return blocked('locked-or-invalid-day');
		if (!authorized(book, entry)) return blocked('unauthorized');
		const { source, draft, receipt } = entry;
		if (!validSource(book, source)) return blocked('invalid-source');
		const purchase = purchases.get(source.purchaseId);
		if (purchase && (purchase.supplierId !== source.supplierId ||
			purchase.originalNumber !== source.originalNumber)) return blocked('invalid-source');
		const key = source.purchaseId + ':' + source.lineId;
		const prior = balances.get(key);
		if (prior && !consistent(prior.source, source)) return blocked('stale-source');
		if (prior?.source.revision !== source.revision && sourceReceipts.has(source.receiptId)) {
			return blocked('duplicate');
		}
		const billed = prior?.billed ?? 0;
		if (!draft || !id(draft.draftId) || !id(draft.supplierReference) ||
			draft.companyId !== book.companyId || draft.supplierId !== source.supplierId ||
			draft.purchaseId !== source.purchaseId || draft.lineId !== source.lineId ||
			draft.currency !== source.currency || draft.basis !== source.basis ||
			!whole(draft.quantity, 1)) return blocked('invalid-draft');
		if (!day(draft.businessDay) || draft.businessDay <= entry.lockedThrough ||
			draft.businessDay > entry.asOf) return blocked('locked-or-invalid-day');
		if (draft.receiptId !== source.receiptId || draft.sourceRevision !== source.revision) {
			return blocked('stale-source');
		}
		if (draft.bookRevision !== postings.length || draft.alreadyBilled !== billed) {
			return blocked('stale-book');
		}
		const reference = source.supplierId + ':' + draft.supplierReference.toUpperCase();
		if (supplierReferences.has(reference) || draftIds.has(draft.draftId)) return blocked('duplicate');

		const { quantity, direction, originalVoucherId } = draft;
		const ceiling = source.status === 'cancelled' ? 0 : source.netReceived;
		let taxMinor: number;
		if (direction === 'bill') {
			if (originalVoucherId !== null) return blocked('invalid-draft');
			if (quantity > ceiling - billed) return blocked('over-received');
			taxMinor = tax(source, quantity);
		} else if (direction === 'supplier-credit' || direction === 'reversal') {
			if (!originalVoucherId || !id(originalVoucherId)) return blocked('invalid-credit');
			const bill = bills.get(originalVoucherId);
			if (!bill || bill.key !== key || draft.businessDay < bill.businessDay || quantity > bill.remaining ||
				(direction === 'reversal' && (source.status !== 'cancelled' || quantity !== bill.remaining))) {
				return blocked('invalid-credit');
			}
			const remaining = bill.remaining - quantity;
			taxMinor = tax(source, bill.remaining) - tax(source, remaining);
			bills.set(originalVoucherId, { ...bill, remaining });
		} else return blocked('invalid-draft');

		const netMinor = source.unitMinor * quantity;
		const totalMinor = netMinor + taxMinor;
		if (!whole(netMinor, 1) || !whole(taxMinor) || !whole(totalMinor, 1) ||
			draft.netMinor !== netMinor || draft.taxMinor !== taxMinor || draft.totalMinor !== totalMinor) {
			return blocked('amount-mismatch');
		}

		const lines = voucherLines(draft);
		if (!validReceipt(book, draft, receipt, lines)) return blocked('invalid-receipt');
		if (receiptIds.has(receipt.receiptId) || voucherIds.has(receipt.voucherId)) return blocked('duplicate');
		const sign = direction === 'bill' ? 1 : -1;
		const openPayableMinor = (prior?.openPayableMinor ?? 0) + sign * totalMinor;
		total += sign * totalMinor;
		if (!whole(total) || !whole(openPayableMinor) || receipt.openPayableMinor !== openPayableMinor) {
			return blocked('balance-mismatch');
		}

		const posting = snapshot(source, draft, receipt, lines);
		postings.push(posting);
		purchases.set(source.purchaseId, posting.source);
		if (direction === 'bill') bills.set(receipt.voucherId, { key, businessDay: draft.businessDay, remaining: quantity });
		supplierReferences.add(reference);
		draftIds.add(draft.draftId);
		voucherIds.add(receipt.voucherId);
		receiptIds.add(receipt.receiptId);
		sourceReceipts.add(source.receiptId);
		const nextBilled = billed + sign * quantity;
		balances.set(key, Object.freeze({
			source: posting.source, billed: nextBilled, openPayableMinor,
			excessQuantity: Math.max(0, nextBilled - ceiling)
		}));
		lastDay = entry.asOf;
		lastLock = entry.lockedThrough;
	}
	const readback = Object.freeze([...balances.values()]);
	const status = readback.some(line => line.excessQuantity > 0) ? 'credit-required' : 'reconciled';
	return Object.freeze({
		...erpCardT44b, status, revision: postings.length,
		companyId: book.companyId, journalId: book.journalId, currency: book.currency,
		postings: Object.freeze(postings), balances: readback,
		openPayableMinor: total
	} as const);
}
