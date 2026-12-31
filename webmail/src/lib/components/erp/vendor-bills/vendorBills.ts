import { untrack } from 'svelte';
import { SvelteDate, SvelteSet } from 'svelte/reactivity';
import type { DriveVersion } from '$lib/drive/api';
import { localeCode } from '$lib/i18n';

type DocumentKind = 'bill' | 'debitNote';
type Voucher = Readonly<Pick<DriveVersion, 'id' | 'sha256'>>;

/** Live session state, supplied independently of the cached vendor snapshot. */
export interface VendorBillAccess {
	readonly identityId: string;
	readonly activeCompanyId: string;
	/** Covers both the ERP record and its linked DriveSet voucher. */
	readonly revoked: boolean;
}

/** Bind the snapshot to the identity and company that loaded both document kinds. */
export interface VendorBillContext {
	readonly identityId: string;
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
	return typeof value === 'string' && /[^\s\p{Default_Ignorable_Code_Point}]/u.test(value)
		&& !/[\p{Cc}\p{Cf}\p{Cs}\p{Zl}\p{Zp}]/u.test(value);
}

function invoiceKey(number: string): string {
	// Ignore invisible marks for comparison only, before composing adjacent characters.
	return number.replace(/\p{Default_Ignorable_Code_Point}/gu, '')
		.normalize('NFKC').trim().replace(/\s+/gu, ' ').toUpperCase();
}

// NumberFormat alone assigns a default precision even to unknown currency codes.
const currencies = new SvelteSet(Intl.supportedValuesOf?.('currency'));

/** Return the same opaque result for revoked, stale and unavailable snapshots. */
export function prepareVendorBills(context: VendorBillContext | null, access: VendorBillAccess | null) {
	if (access?.revoked !== false || !visible(access.activeCompanyId) || !visible(access.identityId)
		|| !context || context.companyId !== access.activeCompanyId
		|| context.identityId !== access.identityId) return null;

	if (!visible(context.vendorId) || !visible(context.vendorName) || !currencies.has(context.currency)) return null;

	const { companyId, vendorId, vendorName, currency, voucher, existing } = context;
	const { maximumFractionDigits: digits } = new Intl.NumberFormat(untrack(localeCode), {
		style: 'currency', currency,
	}).resolvedOptions();
	if (digits === undefined) return null;
	if (!Array.isArray(existing) || !voucher || !Number.isSafeInteger(voucher.id) || voucher.id <= 0
		|| typeof voucher.sha256 !== 'string' || !/^[a-fA-F0-9]{64}$/.test(voucher.sha256)) return null;

	const keys: string[] = [];
	const bills: string[] = [];
	for (const entry of existing) {
		if (!entry || (entry.kind !== 'bill' && entry.kind !== 'debitNote')
			|| !visible(entry.invoiceNumber)) return null;
		keys.push(invoiceKey(entry.invoiceNumber));
		if (entry.kind === 'bill') bills.push(entry.invoiceNumber);
	}
	const numbers = new SvelteSet(keys);
	if (numbers.size !== keys.length) return null;

	const version = Object.freeze({ id: voucher.id, sha256: voucher.sha256.toLowerCase() });
	return Object.freeze({
		companyId, vendorId, vendorName, currency, digits, version,
		key: JSON.stringify([access.identityId, companyId, vendorId, currency, version.id, version.sha256]),
		bills: Object.freeze(bills),
		hasNumber: (number: string) => numbers.has(invoiceKey(number)),
	});
}

type Scope = NonNullable<ReturnType<typeof prepareVendorBills>>;

export type BillIssue = 'numberRequired' | 'duplicate' | 'originalRequired' | 'dateRequired'
	| 'amountRequired' | 'amountPrecision' | 'unavailable';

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
		|| new SvelteDate(issueDate).toISOString().slice(0, 10) !== issueDate) return { issue: 'dateRequired' };

	if (typeof amount !== 'string' || !/^\d+(?:[.,]\d+)?$/.test(amount)) {
		return { issue: 'amountRequired' };
	}
	const [whole, fraction = ''] = amount.split(/[.,]/);
	const { digits } = scope;
	if (fraction.length > digits) return { issue: 'amountPrecision' };
	const minor = BigInt(whole + fraction.padEnd(digits, '0'));
	if (minor <= 0n) return { issue: 'amountRequired' };
	const scale = 10n ** BigInt(digits);
	const decimal = digits === 0 ? minor.toString()
		: `${minor / scale}.${(minor % scale).toString().padStart(digits, '0')}`;

	return {
		issue: null,
		reference: Object.freeze({
			companyId: scope.companyId,
			vendorId: scope.vendorId,
			kind: draft.kind,
			invoiceNumber: draft.invoiceNumber.trim(),
			originalInvoice,
			issueDate,
			amount: decimal,
			currency: scope.currency,
			voucher: scope.version,
		}),
	};
}
