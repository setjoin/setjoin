// ARCH-049, ERP-10. Both records come from the same authorized company snapshot.
// The initial jurisdiction packs use currencies with two decimal places.
type DocumentRef = Readonly<{
	tenantId: string;
	companyId: string;
	id: string;
	currency: 'CNY' | 'EUR' | 'USD';
}>;

export type OriginalInvoice = DocumentRef & Readonly<{
	issuedOn: string;
	totalMinor: number;
	/** All prior reductions, including refunds against this note, counted once. */
	appliedMinor: number;
}>;

export type CreditNote = DocumentRef & Readonly<{
	originalInvoiceId: string;
	amountMinor: number;
	refundedMinor: number;
	receiptStatus: 'none' | 'pending' | 'ready' | 'failed' | 'revoked';
}>;

function validId(id: string): boolean {
	return typeof id === 'string' && id.length > 0 && id === id.trim();
}

function validDay(day: string): boolean {
	if (typeof day !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(day)) return false;
	const time = Date.parse(day);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === day;
}

function validBalance(total: number, used: number): boolean {
	return Number.isSafeInteger(total) && total > 0
		&& Number.isSafeInteger(used) && used >= 0 && used <= total;
}

// Accept either decimal separator across a live locale switch. Never round or
// parse a prefix of a grouped, exponential or over-precision amount.
function parseMinor(input: string): number | null {
	if (typeof input !== 'string' || !/^\d{1,14}(?:[.,]\d{1,2})?$/.test(input)) return null;
	const [whole, fraction = ''] = input.split(/[.,]/);
	const minor = Number(whole + fraction.padEnd(2, '0'));
	return Number.isSafeInteger(minor) && minor > 0 ? minor : null;
}

/** Local preview only. Null keeps missing, mismatched and inconsistent records opaque. */
export function validateRefund(
	invoice: OriginalInvoice | null,
	note: CreditNote | null,
	input: string,
	previewedMinor = 0
) {
	if (!invoice || !note || !validId(invoice.tenantId) || invoice.tenantId !== note.tenantId
		|| !validId(invoice.companyId) || invoice.companyId !== note.companyId
		|| !validId(invoice.id) || !validId(note.id) || note.originalInvoiceId !== invoice.id
		|| !validDay(invoice.issuedOn) || !['CNY', 'EUR', 'USD'].includes(invoice.currency)
		|| invoice.currency !== note.currency
		|| !validBalance(invoice.totalMinor, invoice.appliedMinor)
		|| !validBalance(note.amountMinor, note.refundedMinor)
		|| note.amountMinor > invoice.totalMinor || note.refundedMinor > invoice.appliedMinor) {
		return null;
	}

	const invoiceOpen = invoice.totalMinor - invoice.appliedMinor;
	const creditOpen = note.amountMinor - note.refundedMinor;
	if (!Number.isSafeInteger(previewedMinor) || previewedMinor < 0
		|| previewedMinor > Math.min(invoiceOpen, creditOpen)) return null;

	const invoiceRemainingMinor = invoiceOpen - previewedMinor;
	const creditRemainingMinor = creditOpen - previewedMinor;
	const limitMinor = Math.min(invoiceRemainingMinor, creditRemainingMinor);
	const balances = { invoiceRemainingMinor, creditRemainingMinor, limitMinor };
	if (limitMinor === 0) return { ...balances, status: 'exhausted' } as const;
	if (input === '') return { ...balances, status: 'empty' } as const;
	const amountMinor = parseMinor(input);
	if (amountMinor === null) return { ...balances, status: 'invalid' } as const;
	if (amountMinor > limitMinor) return { ...balances, status: 'overLimit' } as const;
	return { ...balances, status: 'valid', amountMinor, nextPreviewMinor: previewedMinor + amountMinor } as const;
}
