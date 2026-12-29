import { describe, expect, it } from 'vitest';
import {
	prepareVendorBills, validateVendorBill,
	type VendorBillAccess, type VendorBillContext, type VendorBillDraft,
} from './vendorBills';

const voucher = { id: 23, sha256: 'Ab09'.repeat(16) };
const access: VendorBillAccess = { identityId: 'U1', activeCompanyId: 'C1', revoked: false };
const context: VendorBillContext = {
	identityId: 'U1',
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
const scope = prepareVendorBills(context, access);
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
		const snapshot = prepareVendorBills({ ...context, voucher: source }, access);
		const { reference } = validateVendorBill(snapshot, draft);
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
			expect(prepareVendorBills({ ...context, voucher: { ...voucher, sha256 } }, access)).toBeNull();
		},
	);

	it.each([0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1, Infinity])('rejects version %s', id => {
		expect(prepareVendorBills({ ...context, voucher: { ...voucher, id } }, access)).toBeNull();
	});

	it('rejects retained snapshots without a live grant for the same company and identity', () => {
		for (const grant of [null, { ...access, revoked: true }, { ...access, activeCompanyId: 'C2' },
			{ ...access, identityId: 'U2' }]) {
			expect(prepareVendorBills(context, grant)).toBeNull();
		}
		for (const invalid of [
			{ identityId: '' }, { companyId: ' ' }, { identityId: '\u034f' }, { companyId: '\ufe0f' },
		]) {
			const snapshot = { ...context, ...invalid };
			expect(prepareVendorBills(snapshot, {
				...access, identityId: snapshot.identityId, activeCompanyId: snapshot.companyId,
			})).toBeNull();
		}
	});

	it('changes the draft key when only the authenticated identity changes', () => {
		const identityId = 'U2';
		const next = prepareVendorBills({ ...context, identityId }, { ...access, identityId });
		expect(next).not.toBeNull();
		expect(next?.key).not.toBe(scope?.key);
	});

	it('fails closed on withdrawn, incomplete or ambiguous context', () => {
		const snapshots: (VendorBillContext | null)[] = [
			null, { ...context, voucher: null }, { ...context, companyId: ' ' }, { ...context, vendorId: '' },
			{ ...context, currency: 'ZZZ' },
			{ ...context, vendorId: '\u034f' },
			{ ...context, existing: [{ kind: 'bill', invoiceNumber: '' }] },
			{ ...context, existing: [{ kind: 'bill', invoiceNumber: ' \ufe0f ' }] },
			{ ...context, existing: [...context.existing, { kind: 'bill', invoiceNumber: 'inv 01' }] },
			{ ...context, existing: [...context.existing, { kind: 'debitNote', invoiceNumber: 'IN\u034fV 01' }] },
		];
		for (const snapshot of snapshots) {
			expect(validateVendorBill(prepareVendorBills(snapshot, access), bill)).toEqual({ issue: 'unavailable' });
		}
	});
});

describe('vendor bill validation', () => {
	it.each([' INV 01 ', 'inv   01', 'ＩＮＶ　０１', 'Dn-02', 'IN\u034fV 01', 'DN-02\ufe0f'])(
		'blocks duplicate %s for either document type', invoiceNumber => {
			const duplicate = { ...bill, invoiceNumber };
			expect(validateVendorBill(scope, duplicate)).toEqual({ issue: 'duplicate' });
			expect(validateVendorBill(scope, { ...duplicate, kind: 'debitNote', originalInvoice: 'INV 01' }))
				.toEqual({ issue: 'duplicate' });
		},
	);

	it('keeps independent vendor histories and preserves significant punctuation and zeros', () => {
		const other = prepareVendorBills({ ...context, vendorId: 'V2', existing: [] }, access);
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

	it.each([' ', '\u200b', 'inv\u202e01', 'INV\n01', ' \u034f\ufe0f ', 'INV-\ud800'])(
		'rejects missing, hidden or malformed number %j', invoiceNumber => {
			expect(validateVendorBill(scope, { ...bill, invoiceNumber })).toEqual({ issue: 'numberRequired' });
		},
	);

	it('preserves visible Unicode numbers in the reference while comparing their normalized keys', () => {
		const invoiceNumber = '票-\u{20000}\ufe00';
		expect(validateVendorBill(scope, { ...bill, invoiceNumber }).reference?.invoiceNumber).toBe(invoiceNumber);
		const snapshot = prepareVendorBills({ ...context, existing: [{ kind: 'bill', invoiceNumber }] }, access);
		expect(validateVendorBill(snapshot, { ...bill, invoiceNumber: '票-\u{20000}' })).toEqual({ issue: 'duplicate' });
	});

	it.each(['', '0000-01-01', '2023-02-29', '2024-04-31', '2024-13-01', '2024-01-01T00:00Z'])(
		'rejects invalid issue date %j', issueDate => {
			expect(validateVendorBill(scope, { ...bill, issueDate })).toEqual({ issue: 'dateRequired' });
		},
	);

	it.each(['', '0.00', '-1', '1e2', '1,000.00', 'NaN'])('rejects amount %j', amount => {
		expect(validateVendorBill(scope, { ...bill, amount })).toEqual({ issue: 'amountRequired' });
	});

	it.each([
		['EUR', '0.001'], ['EUR', '1,230'], ['JPY', '1.0'], ['KWD', '0.0001'],
	])('refuses excess %s precision without rounding %s', (currency, amount) => {
		const snapshot = prepareVendorBills({ ...context, currency }, access);
		expect(validateVendorBill(snapshot, { ...bill, amount })).toEqual({ issue: 'amountPrecision' });
	});

	it.each([
		['EUR', '9007199254740993,01', '9007199254740993.01'],
		['EUR', '0.1', '0.10'],
		['JPY', '9007199254740993', '9007199254740993'],
		['KWD', '0.001', '0.001'],
	])('preserves exact %s minor units for %s', (currency, amount, expected) => {
		const snapshot = prepareVendorBills({ ...context, currency }, access);
		expect(validateVendorBill(snapshot, { ...bill, amount }).reference?.amount).toBe(expected);
	});
});
