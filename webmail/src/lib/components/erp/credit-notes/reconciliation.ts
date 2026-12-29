import { SvelteDate } from 'svelte/reactivity';

// ARCH-049, ERP-10. Session scope comes from the authenticated shell, independently
// of the identity and company under which each record was loaded.
export type RefundSession = Readonly<{
	tenantId: string;
	activeCompanyId: string;
	identityId: string;
}>;

type LiveSnapshot<T> = T & { readonly revoked?: false };
export type Snapshot<T> = LiveSnapshot<T> | { readonly revoked: true } | null;

export function isLiveSnapshot<T>(snapshot: Snapshot<T>): snapshot is LiveSnapshot<T> {
	return !!snapshot && (snapshot.revoked === undefined || snapshot.revoked === false);
}

// The initial jurisdiction packs use currencies with two decimal places.
type DocumentRef = Readonly<{
	tenantId: string;
	companyId: string;
	identityId: string;
	id: string;
	currency: 'CNY' | 'EUR' | 'USD';
}>;

export type OriginalInvoice = DocumentRef & Readonly<{
	issuedOn: string;
	totalMinor: bigint;
	/** All prior reductions, including refunds against this note, counted once. */
	appliedMinor: bigint;
}>;

export type CreditNote = DocumentRef & Readonly<{
	originalInvoiceId: string;
	amountMinor: bigint;
	refundedMinor: bigint;
	receiptStatus: 'none' | 'pending' | 'ready' | 'failed' | 'revoked';
}>;

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id === id.trim();
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day) || day.startsWith('0000-')) return false;
	const time = Date.parse(day);
	return Number.isFinite(time) && new SvelteDate(time).toISOString().slice(0, 10) === day;
}

function inSession(record: DocumentRef, session: RefundSession): boolean {
	return record.tenantId === session.tenantId && record.companyId === session.activeCompanyId
		&& record.identityId === session.identityId && validId(record.id);
}

function validBalance(total: bigint, used: bigint): boolean {
	return typeof total === 'bigint' && total > 0n
		&& typeof used === 'bigint' && used >= 0n && used <= total;
}

// Accept either decimal separator across a live locale switch. Never round or
// parse a prefix of a grouped, exponential or over-precision amount.
function parseMinor(input: string): bigint | null {
	if (typeof input !== 'string' || !/^\d{1,19}(?:[.,]\d{1,2})?$/.test(input)) return null;
	const [whole, fraction = ''] = input.split(/[.,]/);
	const minor = BigInt(whole + fraction.padEnd(2, '0'));
	return minor > 0n ? minor : null;
}

/** Local preview only. Null keeps missing, mismatched and inconsistent records opaque. */
export function validateRefund(
	session: Snapshot<RefundSession>,
	invoice: Snapshot<OriginalInvoice>,
	note: Snapshot<CreditNote>,
	input: string,
	previewedMinor = 0n
) {
	if (!isLiveSnapshot(session) || !isLiveSnapshot(invoice) || !isLiveSnapshot(note)
		|| !validId(session.tenantId) || !validId(session.activeCompanyId) || !validId(session.identityId)
		|| !inSession(invoice, session) || !inSession(note, session)
		|| note.originalInvoiceId !== invoice.id
		|| !['none', 'pending', 'ready', 'failed'].includes(note.receiptStatus)
		|| !validDay(invoice.issuedOn) || !['CNY', 'EUR', 'USD'].includes(invoice.currency)
		|| invoice.currency !== note.currency
		|| !validBalance(invoice.totalMinor, invoice.appliedMinor)
		|| !validBalance(note.amountMinor, note.refundedMinor)
		|| note.amountMinor > invoice.totalMinor || note.refundedMinor > invoice.appliedMinor) {
		return null;
	}

	const invoiceOpen = invoice.totalMinor - invoice.appliedMinor;
	const creditOpen = note.amountMinor - note.refundedMinor;
	if (typeof previewedMinor !== 'bigint' || previewedMinor < 0n
		|| previewedMinor > invoiceOpen || previewedMinor > creditOpen) return null;

	const invoiceRemainingMinor = invoiceOpen - previewedMinor;
	const creditRemainingMinor = creditOpen - previewedMinor;
	const limitMinor = invoiceRemainingMinor < creditRemainingMinor ? invoiceRemainingMinor : creditRemainingMinor;
	const balances = { invoiceRemainingMinor, creditRemainingMinor, limitMinor };
	if (limitMinor === 0n) return { ...balances, status: 'exhausted' } as const;
	if (input === '') return { ...balances, status: 'empty' } as const;
	const amountMinor = parseMinor(input);
	if (amountMinor === null) return { ...balances, status: 'invalid' } as const;
	if (amountMinor > limitMinor) return { ...balances, status: 'overLimit' } as const;
	return { ...balances, status: 'valid', amountMinor, nextPreviewMinor: previewedMinor + amountMinor } as const;
}
