import { describe, expect, it } from 'vitest';
import {
	prepareVendorBills, validateVendorBill,
	type VendorBillContext, type VendorBillDraft,
} from './vendorBills';

const voucher = { id: 23, sha256: 'Ab09'.repeat(16) };
const context: VendorBillContext = {
	companyId: 'C1',
	vendorId: 'V1',
	vendorName: 'Example Trading',
	currency: 'EUR',
	existing: [
		{ kind: 'bill', invoiceNumber: 'INV 01' },
		{ kind: 'debitNote', invoiceNumber: 'DN-02' },
	],
	voucher,
};
const scope = prepareVendorBills(context);
const bill: VendorBillDraft = {
	kind: 'bill',
	invoiceNumber: ' INV-03 ',
	originalInvoice: '',
	issueDate: '2024-02-29',
	amount: '9007199254740993.01',
};

describe('DriveSet voucher references', () => {
	it('pins the exact version and digest without retaining mutable inputs or unrelated metadata', () => {
		const source = { ...voucher, extra: 'unused' };
		const draft = { ...bill, originalInvoice: 'INV 01' };
		const { reference } = validateVendorBill(prepareVendorBills({ ...context, voucher: source }), draft);
		source.id++;
		source.sha256 = 'b'.repeat(64);
		draft.invoiceNumber = 'replacement';
		expect(reference).toEqual({
			...bill, invoiceNumber: 'INV-03', companyId: 'C1', vendorId: 'V1', currency: 'EUR',
			voucher: { id: 23, sha256: 'ab09'.repeat(16) },
		});
		expect(Object.isFrozen(reference)).toBe(true);
		expect(Object.isFrozen(reference?.voucher)).toBe(true);
	});

	it.each(['', 'a'.repeat(63), '0'.repeat(65), 'g'.repeat(64), voucher.sha256 + '\n', ' ' + voucher.sha256])(
		'refuses a malformed digest %j', sha256 => {
			expect(prepareVendorBills({ ...context, voucher: { ...voucher, sha256 } })).toBeNull();
		},
	);

	it.each([0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, Infinity])('rejects version %s', id => {
		expect(prepareVendorBills({ ...context, voucher: { ...voucher, id } })).toBeNull();
	});

	it('fails closed on withdrawn, incomplete or ambiguous context', () => {
		const snapshots: (VendorBillContext | null)[] = [
			null, { ...context, voucher: null }, { ...context, companyId: ' ' }, { ...context, vendorId: '' },
			{ ...context, existing: [{ kind: 'bill', invoiceNumber: '' }] },
			{ ...context, existing: [...context.existing, { kind: 'bill', invoiceNumber: 'inv 01' }] },
		];
		for (const snapshot of snapshots) {
			expect(validateVendorBill(prepareVendorBills(snapshot), bill)).toEqual({ issue: 'unavailable' });
		}
	});
});

describe('vendor bill validation', () => {
	it.each([' INV 01 ', 'inv   01', 'ＩＮＶ　０１', 'Dn-02'])(
		'blocks duplicate %s for either document type', invoiceNumber => {
			const duplicate = { ...bill, invoiceNumber };
			expect(validateVendorBill(scope, duplicate)).toEqual({ issue: 'duplicate' });
			expect(validateVendorBill(scope, { ...duplicate, kind: 'debitNote', originalInvoice: 'INV 01' }))
				.toEqual({ issue: 'duplicate' });
		},
	);

	it('keeps independent vendor histories and preserves significant punctuation and zeros', () => {
		const other = prepareVendorBills({ ...context, vendorId: 'V2', existing: [] });
		expect(validateVendorBill(other, { ...bill, invoiceNumber: 'INV 01' }).issue).toBeNull();
		for (const invoiceNumber of ['INV-01', 'INV 1']) {
			expect(validateVendorBill(scope, { ...bill, invoiceNumber }).issue).toBeNull();
		}
	});

	it('allows a debit note only against a bill in the current snapshot', () => {
		const note = { ...bill, kind: 'debitNote', invoiceNumber: 'DN-03', amount: '12,50' } as const;
		for (const originalInvoice of ['', 'DN-02', 'unknown']) {
			expect(validateVendorBill(scope, { ...note, originalInvoice })).toEqual({ issue: 'originalRequired' });
		}
		expect(validateVendorBill(scope, { ...note, originalInvoice: 'INV 01' }).reference)
			.toMatchObject({ kind: 'debitNote', originalInvoice: 'INV 01', amount: '12.50' });
	});

	it.each([' ', '\u200b', 'inv\u202e01', 'INV\n01'])('rejects missing or hidden number %j', invoiceNumber => {
		expect(validateVendorBill(scope, { ...bill, invoiceNumber })).toEqual({ issue: 'numberRequired' });
	});

	it.each(['', '0000-01-01', '2023-02-29', '2024-04-31', '2024-13-01', '2024-01-01T00:00Z'])(
		'rejects invalid issue date %j', issueDate => {
			expect(validateVendorBill(scope, { ...bill, issueDate })).toEqual({ issue: 'dateRequired' });
		},
	);

	it.each(['', '0.00', '-1', '1e2', '1,000.00', 'NaN'])('rejects amount %j', amount => {
		expect(validateVendorBill(scope, { ...bill, amount })).toEqual({ issue: 'amountRequired' });
	});
});
