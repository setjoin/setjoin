import { SvelteDate } from 'svelte/reactivity';

/** ERP-09 (#1943, ARCH-049). Keep the snapshot bound to its originating company. */
export interface CustomerInvoice {
	readonly companyId: string;
	readonly issueDate: string;
	readonly currency: 'CNY' | 'EUR' | 'USD';
	readonly totalMinor: number;
	/** Ordered calendar-day offsets from issue, with 10,000 basis points in total. */
	readonly terms: readonly { readonly days: number; readonly shareBps: number }[];
	readonly recipient?: string | null;
	readonly taxId?: string | null;
}

interface Installment {
	dueDate: string;
	shareBps: number;
	amountMinor: number;
}

type Blocker = 'invoice' | 'issueDate' | 'amount' | 'terms' | 'recipient' | 'taxId';

// Some invisible fillers count as letters and survive trim().
const invalidFieldCharacters = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}\p{Default_Ignorable_Code_Point}]/u;

export function validCompanyId(value: unknown): value is string {
	return typeof value === 'string' && value.trim().length > 0 && !invalidFieldCharacters.test(value);
}

function paymentSchedule(invoice: CustomerInvoice, issued: number): Installment[] | null {
	const { terms, totalMinor } = invoice;
	if (!Array.isArray(terms) || terms.length === 0 || terms.length > 10_000) return null;

	const rows: Installment[] = [];
	let previousDay = -1;
	let cumulativeBps = 0;
	let allocated = 0;
	for (const term of invoice.terms) {
		if (!term || !Number.isSafeInteger(term.days) || term.days <= previousDay
			|| !Number.isInteger(term.shareBps) || term.shareBps <= 0
			|| term.shareBps > 10_000 - cumulativeBps) return null;

		const due = issued + term.days * 86_400_000;
		if (due > Date.UTC(9999, 11, 31)) return null;

		// Round cumulative shares half up so the last installment closes the exact balance.
		cumulativeBps += term.shareBps;
		const subtotal = Number((BigInt(totalMinor) * BigInt(cumulativeBps) + 5_000n) / 10_000n);
		if (subtotal <= allocated) return null;
		rows.push({
			dueDate: new SvelteDate(due).toISOString().slice(0, 10),
			shareBps: term.shareBps,
			amountMinor: subtotal - allocated
		});
		allocated = subtotal;
		previousDay = term.days;
	}
	return cumulativeBps === 10_000 ? rows : null;
}

// One plain mailbox only. Delivery and jurisdiction-specific tax checks belong to the server.
function validRecipient(value: CustomerInvoice['recipient']): boolean {
	if (typeof value !== 'string' || invalidFieldCharacters.test(value)) return false;
	const address = value.trim();
	if (address.length > 254) return false;
	const [local, domain, extra] = address.split('@');
	return extra === undefined && !!local && local.length <= 64
		&& /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/i.test(local)
		&& !!domain && domain.includes('.')
		&& domain.split('.').every((part) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(part));
}

/** Local readiness only. Never return the recipient or tax ID in the projection. */
export function validateCustomerInvoice(invoice?: CustomerInvoice | null) {
	const blockers: Blocker[] = [];
	let schedule: Installment[] | null = null;

	if (!invoice || !validCompanyId(invoice.companyId)) {
		blockers.push('invoice');
	} else {
		const { issueDate, totalMinor, currency, recipient, taxId } = invoice;
		const issued = typeof issueDate === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(issueDate)
			? Date.parse(issueDate + 'T00:00:00Z') : NaN;
		if (!Number.isFinite(issued) || issueDate.startsWith('0000')
			|| new SvelteDate(issued).toISOString().slice(0, 10) !== issueDate) blockers.push('issueDate');
		if (!Number.isSafeInteger(totalMinor) || totalMinor <= 0
			|| !['CNY', 'EUR', 'USD'].includes(currency)) blockers.push('amount');

		if (blockers.length === 0) {
			schedule = paymentSchedule(invoice, issued);
			if (!schedule) blockers.push('terms');
		}
		if (!validRecipient(recipient)) blockers.push('recipient');
		if (typeof taxId !== 'string' || !/[\p{L}\p{N}]/u.test(taxId)
			|| invalidFieldCharacters.test(taxId)) blockers.push('taxId');
	}

	return { ready: blockers.length === 0, blockers, schedule };
}
