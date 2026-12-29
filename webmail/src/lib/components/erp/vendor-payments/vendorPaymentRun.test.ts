import { describe, expect, it } from 'vitest';
import { validateVendorPaymentRun, type VendorPaymentRun } from './vendorPaymentRun';

const first = {
	invoiceId: 'INV-1', vendorName: 'Acorn', currency: 'EUR', amountMinor: '900719925474099300'
};
const second = { ...first, invoiceId: 'INV-2', vendorName: 'Oak', amountMinor: '1' };
const run: VendorPaymentRun = {
	companyId: 'company-1', identityId: 'viewer-1', capabilityVersion: 'v1', revoked: false,
	runId: 'RUN-1', paymentDate: '2028-02-29', currency: 'EUR',
	preparerId: 'user-1', releaserId: 'user-2',
	declaredTotalMinor: '900719925474099301', payments: [first, second]
};

describe('validateVendorPaymentRun', () => {
	it('preserves the last minor unit above the safe integer range without changing the run', () => {
		const input = structuredClone(run);
		const { preview, issues } = validateVendorPaymentRun(input);
		expect(issues).toEqual([]);
		expect(preview?.totalMinor).toBe(900719925474099301n);
		expect(preview?.declaredTotalMinor).toBe(preview?.totalMinor);
		expect(input).toEqual(run);
	});

	it.each(['900719925474099300', '900719925474099302'])(
		'detects a one-unit difference from %s',
		declaredTotalMinor => {
			const result = validateVendorPaymentRun({ ...run, declaredTotalMinor });
			expect(result.issues).toEqual(['totalMismatch']);
			expect(result.preview?.totalMinor).toBe(900719925474099301n);
		}
	);

	it.each([
		{ preparerId: '', releaserId: 'user-2', issue: 'missingActors' },
		{ preparerId: 'user-1', releaserId: '  ', issue: 'missingActors' },
		{ preparerId: 'user-1', releaserId: ' \u200B\u2060 ', issue: 'missingActors' },
		{ preparerId: 'user-1', releaserId: 'user-1', issue: 'sameActor' },
		{ preparerId: ' user-1', releaserId: 'USER-1 ', issue: 'sameActor' }
	])('requires two distinct IDs ($preparerId, $releaserId)', ({ preparerId, releaserId, issue }) => {
		expect(validateVendorPaymentRun({ ...run, preparerId, releaserId }).issues).toEqual([issue]);
	});

	it('reports independent blockers together even when the vendor name changes', () => {
		const result = validateVendorPaymentRun({
			...run, payments: [first, { ...second, invoiceId: ' inv-1 ' }],
			declaredTotalMinor: '1', releaserId: run.preparerId
		});
		expect(result.issues).toEqual(['duplicateInvoice', 'totalMismatch', 'sameActor']);
	});

	it.each(['', ' ', '0', '01', '-1', '+1', ' 1', '1\n', '1.00', '1e2', '0x10', '１２'])(
		'rejects noncanonical or nonpositive minor units %j in lines and totals',
		amountMinor => {
			expect(validateVendorPaymentRun({
				...run, payments: [first, { ...second, amountMinor }]
			})).toEqual({ preview: null, issues: ['invalidPayment'] });
			expect(validateVendorPaymentRun({ ...run, declaredTotalMinor: amountMinor }).issues)
				.toEqual(['invalidTotal']);
		}
	);

	it('never presents a partial total for an empty, incomplete or mixed-currency run', () => {
		expect(validateVendorPaymentRun({ ...run, payments: [] }))
			.toEqual({ preview: null, issues: ['empty'] });
		for (const payment of [
			{ ...second, invoiceId: '' }, { ...second, vendorName: ' ' },
			{ ...second, invoiceId: '\u200B' }, { ...second, vendorName: '\u0085' }
		]) {
			expect(validateVendorPaymentRun({ ...run, payments: [first, payment] }))
				.toEqual({ preview: null, issues: ['invalidPayment'] });
		}
		expect(validateVendorPaymentRun({
			...run, payments: [first, { ...second, currency: 'USD' }]
		})).toEqual({ preview: null, issues: ['currencyMismatch'] });
	});

	it('rejects year zero without excluding the first valid calendar year', () => {
		expect(validateVendorPaymentRun({ ...run, paymentDate: '0000-01-01' }))
			.toEqual({ preview: null, issues: ['invalidRun'] });
		expect(validateVendorPaymentRun({ ...run, paymentDate: '0001-01-01' }).issues).toEqual([]);
	});

	it('rejects missing snapshots, invalid IDs, malformed currencies and impossible dates', () => {
		for (const input of [
			null, { ...run, runId: ' ' }, { ...run, runId: '\uFE0F' }, { ...run, currency: 'EU' },
			{ ...run, paymentDate: '2027-02-29' }, { ...run, paymentDate: '2028-02-29T00:00Z' }
		]) {
			expect(validateVendorPaymentRun(input)).toEqual({ preview: null, issues: ['invalidRun'] });
		}
	});
});
