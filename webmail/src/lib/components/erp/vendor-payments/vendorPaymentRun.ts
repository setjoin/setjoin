import { SvelteDate, SvelteSet } from 'svelte/reactivity';

/** Live session context. Rotate the version when grants change, including re-grants. */
export interface VendorPaymentAccess {
	readonly activeCompanyId: string;
	readonly identityId: string;
	readonly capabilityVersion: string;
	readonly canViewPayments: boolean;
	readonly revoked: boolean;
}

/** Keep the original scope of the snapshot across session and company changes. */
export interface VendorPaymentRun {
	readonly companyId: string;
	readonly identityId: string;
	readonly capabilityVersion: string;
	readonly revoked: false;
	readonly runId: string;
	readonly paymentDate: string;
	readonly preparerId: string;
	readonly releaserId: string;
	readonly currency: string;
	/** Canonical decimal strings in the currency's minor unit, including on each payment. */
	readonly declaredTotalMinor: string;
	readonly payments: readonly {
		readonly invoiceId: string;
		readonly vendorName: string;
		readonly currency: string;
		readonly amountMinor: string;
	}[];
}

export type VendorPaymentSnapshot = VendorPaymentRun | { readonly revoked: true };

export type ReleaseIssue =
	| 'invalidRun'
	| 'empty'
	| 'invalidPayment'
	| 'currencyMismatch'
	| 'duplicateInvoice'
	| 'invalidTotal'
	| 'totalMismatch'
	| 'missingActors'
	| 'sameActor';

interface Preview {
	runId: string;
	paymentDate: string;
	preparerId: string;
	releaserId: string;
	currency: string;
	payments: { invoiceId: string; vendorName: string; amountMinor: bigint }[];
	totalMinor: bigint;
	declaredTotalMinor: bigint;
}

export interface ReleaseCheck {
	preview: Preview | null;
	issues: readonly ReleaseIssue[];
}

function unavailable(issue: ReleaseIssue): ReleaseCheck {
	return { preview: null, issues: [issue] };
}

function positiveMinor(value: string): bigint | null {
	return typeof value === 'string' && /^[1-9][0-9]*$/.test(value) ? BigInt(value) : null;
}

function text(value: string): string {
	// trim() alone leaves zero-width characters and other invisible controls.
	if (typeof value !== 'string' || !/[^\s\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(value)) return '';
	return value.trim();
}

function validDate(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	// HTML calendar dates require a positive year, even though JS accepts year zero.
	if (value.startsWith('0000-')) return false;
	const date = new SvelteDate(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
}

/** A denied snapshot yields no details or validation diagnostics. */
export function reviewVendorPaymentRun(
	access: VendorPaymentAccess | null,
	run: VendorPaymentSnapshot | null
): ReleaseCheck | null {
	if (access?.revoked !== false || access.canViewPayments !== true ||
		!text(access.activeCompanyId) || !text(access.identityId) || !text(access.capabilityVersion)) {
		return null;
	}
	if (run !== null && (run.revoked !== false ||
		run.companyId !== access.activeCompanyId || run.identityId !== access.identityId ||
		run.capabilityVersion !== access.capabilityVersion)) {
		return null;
	}
	return validateVendorPaymentRun(run);
}

/** Local preflight only. A successful comparison cannot authorize a payment. */
export function validateVendorPaymentRun(run: VendorPaymentRun | null): ReleaseCheck {
	if (!run || !text(run.runId) || !validDate(run.paymentDate) ||
		typeof run.currency !== 'string' || !/^[A-Z]{3}$/.test(run.currency) ||
		!Array.isArray(run.payments)) {
		return unavailable('invalidRun');
	}
	if (!run.payments.length) return unavailable('empty');
	const declaredTotalMinor = positiveMinor(run.declaredTotalMinor);
	if (declaredTotalMinor === null) return unavailable('invalidTotal');

	const payments: Preview['payments'] = [];
	const invoices = new SvelteSet<string>();
	const issues = new SvelteSet<ReleaseIssue>();
	let totalMinor = 0n;
	for (const payment of run.payments) {
		const invoiceId = text(payment?.invoiceId);
		const vendorName = text(payment?.vendorName);
		const amountMinor = positiveMinor(payment?.amountMinor);
		if (!invoiceId || !vendorName || amountMinor === null) return unavailable('invalidPayment');
		if (payment.currency !== run.currency) return unavailable('currencyMismatch');

		const key = invoiceId.toLowerCase();
		if (invoices.has(key)) issues.add('duplicateInvoice');
		invoices.add(key);
		payments.push({ invoiceId, vendorName, amountMinor });
		totalMinor += amountMinor;
	}

	if (totalMinor !== declaredTotalMinor) issues.add('totalMismatch');
	const preparerId = text(run.preparerId);
	const releaserId = text(run.releaserId);
	if (!preparerId || !releaserId) issues.add('missingActors');
	else if (preparerId.toLowerCase() === releaserId.toLowerCase()) issues.add('sameActor');

	return {
		preview: {
			runId: text(run.runId), paymentDate: run.paymentDate, preparerId, releaserId,
			currency: run.currency, payments, totalMinor, declaredTotalMinor
		},
		issues: [...issues]
	};
}
