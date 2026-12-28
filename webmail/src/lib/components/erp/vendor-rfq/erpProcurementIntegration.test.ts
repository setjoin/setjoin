import { describe, expect, it } from 'vitest';
import { buildCompanyHeaders, validateTenantId } from '$lib/api/erp/shared-types';
import { previewDocument, type DocumentSequence, type Party } from '../party-master/partyMaster';
import { validatePurchaseOrder, type PurchaseOrderPolicy } from '../purchase-orders/purchaseOrder';
import {
	prepareVendorBills, validateVendorBill, type VendorBillContext, type VendorBillDraft
} from '../vendor-bills/vendorBills';
import {
	reviewVendorPaymentRun, type VendorPaymentAccess, type VendorPaymentRun
} from '../vendor-payments/vendorPaymentRun';
import { validateVendorRfq, type CompanyScope } from './vendorRfq';
import { bid, scope, snapshot, vendor } from './vendorRfq.fixtures';

const companyId = buildCompanyHeaders('9007199254740993')['X-Company-Id'];
const session: CompanyScope = { ...scope, companyId, tenantId: String(validateTenantId('42')) };
const access: VendorPaymentAccess = {
	activeCompanyId: companyId, identityId: session.identityId, revoked: false,
	capabilityVersion: 'payments-1', canViewPayments: true
};
const supplier: Party = {
	companyId, name: 'Atlas Metals', taxId: '', customer: false, vendor: true, employee: false
};
const sequence: DocumentSequence = {
	companyId, series: 'RFQ', lastNumber: 73, asOfMs: Date.UTC(2026, 4, 1)
};
const cap = 9_007_199_254_740_993n;
const policy: PurchaseOrderPolicy = {
	companyId, currency: 'EUR', asOfMs: sequence.asOfMs, requesterUserId: 20,
	budgetCapMinor: cap,
	tiers: [
		{ upToMinor: cap - 1n, approverUserId: 21, approverName: 'Morgan' },
		{ upToMinor: cap + 1n, approverUserId: 22, approverName: 'Sam' }
	]
};

function procurement(billedAmount?: string) {
	const preview = previewDocument(session.companyId, supplier, sequence);
	if (!preview.ok) throw new Error(preview.error);
	const line = { rfqId: preview.documentId, quantity: 3 };
	const entry = vendor({
		...session, name: supplier.name,
		bid: { ...bid, ...line, unitPriceMinor: 3_002_399_751_580_331n }
	});
	const request = { ...snapshot([entry]), ...session, ...line };
	const quote = validateVendorRfq(session, request);
	if (!quote || quote.revoked) throw new Error('Expected a visible RFQ');
	const [row] = quote.rows;
	if (!row || row.totalMinor === null) throw new Error('Expected a priced bid');

	// The order and bill accept decimal EUR amounts, while the quote uses cents.
	const cents = row.totalMinor.toString().padStart(3, '0');
	const total = `${cents.slice(0, -2)},${cents.slice(-2)}`;
	const order = {
		enabled: true, activeCompanyId: companyId, authenticatedUserId: 20,
		revoked: false, policy, total
	};
	const context: VendorBillContext = {
		companyId: preview.companyId, identityId: session.identityId, vendorId: row.id,
		vendorName: row.name, currency: quote.currency, existing: [],
		voucher: { id: 23, sha256: 'Ab09'.repeat(16) }
	};
	const draft: VendorBillDraft = {
		kind: 'bill', invoiceNumber: ' INV-17 ', originalInvoice: '',
		issueDate: quote.asOf, amount: billedAmount ?? total
	};
	const bill = validateVendorBill(prepareVendorBills(context, access), draft);
	if (bill.issue !== null) throw new Error(bill.issue);
	const { reference } = bill;

	// Compare the declared quote total with the independently normalized bill.
	const payment = {
		invoiceId: reference.invoiceNumber, vendorName: context.vendorName,
		currency: reference.currency, amountMinor: BigInt(reference.amount.replace('.', '')).toString()
	};
	const run: VendorPaymentRun = {
		companyId: reference.companyId, identityId: context.identityId, revoked: false,
		capabilityVersion: access.capabilityVersion, runId: 'RUN-1', paymentDate: '2026-05-08',
		preparerId: 'preparer', releaserId: 'releaser', currency: policy.currency,
		declaredTotalMinor: row.totalMinor.toString(), payments: [payment]
	};
	return { request, quote, order, context, draft, reference, payment, run };
}

describe('ERP procurement previews', () => {
	it('carries an exact bid through the approval tier, voucher and payment at the budget cap', () => {
		const { quote, order, reference, run } = procurement();
		expect(quote).toMatchObject({
			rfqId: 'RFQ-74', currency: 'EUR',
			rows: [{ id: 'V-1', name: 'Atlas Metals', bidStatus: 'current', totalMinor: cap }]
		});
		expect(validatePurchaseOrder(order)).toMatchObject({
			status: 'approvals', remainingMinor: 0n,
			target: { approverKind: 'user', approverRef: 22 }
		});
		expect(reference).toMatchObject({
			companyId: '9007199254740993', vendorId: 'V-1', currency: 'EUR',
			amount: '90071992547409.93', voucher: { id: 23, sha256: 'ab09'.repeat(16) }
		});
		expect(reviewVendorPaymentRun(access, run)).toMatchObject({
			issues: [],
			preview: {
				totalMinor: cap, declaredTotalMinor: cap, currency: 'EUR',
				payments: [{ invoiceId: 'INV-17', vendorName: 'Atlas Metals', amountMinor: cap }]
			}
		});
	});

	it('detects a bill one cent above both the budget and the quoted payment total', () => {
		const { order, reference, run } = procurement('90071992547409,94');
		expect(validatePurchaseOrder({ ...order, total: reference.amount }))
			.toEqual({ status: 'overBudget', excessMinor: 1n });
		expect(reviewVendorPaymentRun(access, run)).toMatchObject({
			issues: ['totalMismatch'], preview: { totalMinor: cap + 1n, declaredTotalMinor: cap }
		});
	});

	it('flags a repeated invoice in both previews even when the payment total balances', () => {
		const { context, draft, reference, payment, run } = procurement();
		const refreshed = prepareVendorBills({ ...context, existing: [reference] }, access);
		const duplicate = reference.invoiceNumber.toLowerCase();
		expect(validateVendorBill(refreshed, { ...draft, invoiceNumber: duplicate }))
			.toEqual({ issue: 'duplicate' });
		expect(reviewVendorPaymentRun(access, {
			...run, declaredTotalMinor: (2n * cap).toString(),
			payments: [payment, { ...payment, invoiceId: duplicate }]
		})?.issues).toEqual(['duplicateInvoice']);
	});

	it('hides every cached preview after switching to the adjacent large company ID', () => {
		const { request, order, context, draft, run } = procurement();
		const next = buildCompanyHeaders('9007199254740992')['X-Company-Id'];
		const switched = { ...access, activeCompanyId: next };
		expect(previewDocument(next, supplier, sequence)).toEqual({ ok: false, error: 'unavailable' });
		expect(validateVendorRfq({ ...session, companyId: next }, request)).toBeNull();
		expect(validatePurchaseOrder({ ...order, activeCompanyId: next })).toEqual({ status: 'revoked' });
		expect(validateVendorBill(prepareVendorBills(context, switched), draft))
			.toEqual({ issue: 'unavailable' });
		expect(reviewVendorPaymentRun(switched, run)).toBeNull();
	});

	it('withholds cached details and payment discrepancies after revocation', () => {
		const { request, order, context, run } = procurement('90071992547409,94');
		const revoked = { ...access, revoked: true };
		expect(validateVendorRfq({ ...session, revoked: true }, request)).toEqual({ revoked: true });
		expect(validatePurchaseOrder({ ...order, revoked: true })).toEqual({ status: 'revoked' });
		expect(prepareVendorBills(context, revoked)).toBeNull();
		expect(reviewVendorPaymentRun(revoked, run)).toBeNull();
	});
});
