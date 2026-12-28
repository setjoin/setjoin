import type { DriveVersion } from '$lib/drive/api';

type DocumentKind = 'bill' | 'debitNote';
type Voucher = Readonly<Pick<DriveVersion, 'id' | 'sha256'>>;

/**
 * The host supplies one authorized company/vendor snapshot. Existing numbers
 * cover both document kinds in that scope. Withdraw the snapshot on revocation.
 */
export interface VendorBillContext {
	readonly companyId: string;
	readonly vendorId: string;
	readonly vendorName: string;
	readonly currency: string;
	readonly existing: readonly { readonly kind: DocumentKind; readonly invoiceNumber: string }[];
	readonly voucher: Voucher | null;
}

export interface VendorBillDraft {
	kind: DocumentKind;
	invoiceNumber: string;
	originalInvoice: string;
	issueDate: string;
	amount: string;
}

function visible(value: string): boolean {
	return typeof value === 'string' && value.trim() !== '' && !/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(value);
}

function invoiceKey(number: string): string {
	return number.normalize('NFKC').trim().replace(/\s+/gu, ' ').toUpperCase();
}

/** Index the host's snapshot once per refresh, independently of draft edits. */
export function prepareVendorBills(context: VendorBillContext | null) {
	if (!context || !visible(context.companyId) || !visible(context.vendorId)
		|| !visible(context.vendorName) || typeof context.currency !== 'string'
		|| !/^[A-Z]{3}$/.test(context.currency)) return null;

	const { companyId, vendorId, vendorName, currency, voucher, existing } = context;
	if (!Array.isArray(context.existing) || !voucher || !Number.isSafeInteger(voucher.id) || voucher.id <= 0
		|| typeof voucher.sha256 !== 'string' || !/^[a-fA-F0-9]{64}$/.test(voucher.sha256)) return null;

	const numbers = new Set<string>();
	const bills: string[] = [];
	for (const entry of existing) {
		if (!entry || (entry.kind !== 'bill' && entry.kind !== 'debitNote')
			|| !visible(entry.invoiceNumber)) return null;
		const key = invoiceKey(entry.invoiceNumber);
		if (numbers.has(key)) return null;
		numbers.add(key);
		if (entry.kind === 'bill') bills.push(entry.invoiceNumber);
	}

	const version = Object.freeze({ id: voucher.id, sha256: voucher.sha256.toLowerCase() });
	return Object.freeze({
		companyId, vendorId, vendorName, currency, version,
		key: JSON.stringify([companyId, vendorId, currency, version.id, version.sha256]),
		bills: Object.freeze(bills),
		hasNumber: (number: string) => numbers.has(invoiceKey(number)),
	});
}

type Scope = NonNullable<ReturnType<typeof prepareVendorBills>>;

export type BillIssue = 'numberRequired' | 'duplicate' | 'originalRequired' | 'dateRequired'
	| 'amountRequired' | 'unavailable';

export type VendorBillReference = Readonly<VendorBillDraft & {
	companyId: string;
	vendorId: string;
	currency: string;
	voucher: Voucher;
}>;

type Validation = { issue: BillIssue; reference?: never }
	| { issue: null; reference: VendorBillReference };

/** Local preview only. The authoritative posting transaction must enforce uniqueness. */
export function validateVendorBill(scope: Scope | null, draft: VendorBillDraft): Validation {
	if (!scope || (draft.kind !== 'bill' && draft.kind !== 'debitNote')) return { issue: 'unavailable' };
	if (!visible(draft.invoiceNumber)) return { issue: 'numberRequired' };
	if (scope.hasNumber(draft.invoiceNumber)) return { issue: 'duplicate' };

	const originalInvoice = draft.kind === 'debitNote' ? draft.originalInvoice : '';
	if (draft.kind === 'debitNote' && !scope.bills.includes(originalInvoice)) {
		return { issue: 'originalRequired' };
	}

	const { issueDate, amount } = draft;
	if (typeof issueDate !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(issueDate)
		|| issueDate.startsWith('0000') || !Number.isFinite(Date.parse(issueDate))
		|| new Date(issueDate).toISOString().slice(0, 10) !== issueDate) return { issue: 'dateRequired' };

	// Preserve decimal precision without a floating-point conversion.
	if (typeof amount !== 'string' || !/^\d+(?:[.,]\d+)?$/.test(amount) || !/[1-9]/.test(amount)) {
		return { issue: 'amountRequired' };
	}

	return {
		issue: null,
		reference: Object.freeze({
			companyId: scope.companyId,
			vendorId: scope.vendorId,
			kind: draft.kind,
			invoiceNumber: draft.invoiceNumber.trim(),
			originalInvoice,
			issueDate,
			amount: amount.replace(',', '.'),
			currency: scope.currency,
			voucher: scope.version,
		}),
	};
}
