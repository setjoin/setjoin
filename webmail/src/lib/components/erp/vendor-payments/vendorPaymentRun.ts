/** Already scoped to the active company. IDs identify records, not display names. */
export interface VendorPaymentRun {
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
	return typeof value === 'string' ? value.trim() : '';
}

function validDate(value: string): boolean {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
	const date = new Date(value);
	return Number.isFinite(date.getTime()) && date.toISOString().slice(0, 10) === value;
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
	const invoices = new Set<string>();
	const issues = new Set<ReleaseIssue>();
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
