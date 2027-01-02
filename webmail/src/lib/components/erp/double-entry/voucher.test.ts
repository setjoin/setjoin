import { describe, expect, it } from 'vitest';
import { previewReversal, validateVoucher, validateVoucherHeader, type Voucher, type VoucherLine } from './voucher';

const amount = '9007199254740993';
const debit = Object.freeze({ account: '1001', debit: amount, credit: '' });
const credit = Object.freeze({ account: '4001', debit: '0', credit: amount });
const posted: Voucher = Object.freeze({
	companyId: 'company-a',
	reference: 'JV-12', date: '2026-01-01', currency: 'CNY', status: 'posted',
	lines: Object.freeze([debit, credit])
});

describe('double-entry validation', () => {
	it('sums split entries exactly above the safe integer range', () => {
		const lines = [
			debit,
			{ ...credit, credit: '9007199254740992' },
			{ ...credit, account: '4002', credit: '1' }
		];
		expect(validateVoucher(lines)).toEqual({
			valid: true, issues: [null, null, null],
			totals: { debit: 9007199254740993n, credit: 9007199254740993n }
		});
		expect(validateVoucher(lines.slice(0, 2))).toMatchObject({
			valid: false, totals: { debit: 9007199254740993n, credit: 9007199254740992n }
		});
	});

	it.each(['-1', '+1', '0.01', '1e2', '1,000', ' 1', '1 ', '1\n', '0x10', '１２', 'NaN'])(
		'rejects malformed minor units %j even on both sides', value => {
			expect(validateVoucher([
				{ ...debit, debit: value }, { ...credit, credit: value }
			])).toEqual({
				valid: false, totals: null,
				issues: [{ code: 'amount', fields: ['debit'] }, { code: 'amount', fields: ['credit'] }]
			});
		}
	);

	it('rejects a missing line even when all present lines balance', () => {
		const lines = [debit, credit];
		lines.length = 3;
		expect(validateVoucher(lines)).toMatchObject({ valid: false, totals: null });
		expect(previewReversal({ ...posted, lines }, 'credit-note')).toBeNull();
	});

	it('rejects a sparse voucher whose missing credit is inherited from another snapshot', () => {
		const lines = [debit];
		lines.length = 2;
		Object.setPrototypeOf(lines, posted.lines);
		expect(validateVoucher(lines)).toMatchObject({ valid: false, totals: null });
		expect(previewReversal({ ...posted, lines }, 'credit-note')).toBeNull();
	});

	it('uses the indexed rows even when map is bound to a different posting', () => {
		const lines: VoucherLine[] = [debit, { ...credit, credit: '1' }];
		Object.defineProperty(lines, 'map', { value: posted.lines.map.bind(posted.lines) });
		expect(validateVoucher(lines)).toEqual({
			valid: false, issues: [null, null], totals: { debit: 9007199254740993n, credit: 1n }
		});
		expect(previewReversal({ ...posted, lines }, 'credit-note')).toBeNull();

		lines[0] = { ...debit, debit: '1' };
		expect(previewReversal({ ...posted, lines }, 'credit-note')?.lines).toEqual([
			{ account: debit.account, debit: '0', credit: '1' },
			{ account: credit.account, debit: '1', credit: '0' }
		]);
	});

	it.each(['account', 'debit', 'credit'])('rejects a balanced row with inherited %s', field => {
		const row = { ...debit };
		Object.setPrototypeOf(row, debit);
		Reflect.deleteProperty(row, field);
		const lines = [row, credit];
		expect(validateVoucher(lines)).toMatchObject({ valid: false, totals: null });
		expect(previewReversal({ ...posted, lines }, 'credit-note')).toBeNull();
	});

	it('withholds totals and reversals for malformed snapshot rows', () => {
		for (const row of [null, { ...debit, account: null }, { ...debit, credit: 0 }]) {
			const lines = [row, credit] as unknown as Voucher['lines'];
			expect(validateVoucher(lines)).toMatchObject({ valid: false, totals: null });
			expect(previewReversal({ ...posted, lines }, 'red-storno')).toBeNull();
		}
	});

	it.each([
		' \u200b\u0085 ', '\ud800', '\udfff', ' \u2800\u200b ', '\ufff9\ufffa\ufffb'
	])('rejects a blank account %j even when balanced', account => {
		const lines = [{ ...debit, account }, credit];
		expect(validateVoucher(lines)).toMatchObject({
			valid: false, issues: [{ code: 'missing', fields: ['account'] }, null]
		});
		expect(previewReversal({ ...posted, lines }, 'credit-note')).toBeNull();
	});

	it('preserves a valid surrogate pair as account content', () => {
		const account = '\u{20000}';
		const lines = [{ ...debit, account }, credit];
		expect(previewReversal({ ...posted, lines }, 'credit-note')?.lines[0].account).toBe(account);
	});

	it('rejects empty, zero, two-sided, and unassigned lines even if the totals match', () => {
		expect(validateVoucher([]).valid).toBe(false);
		expect(validateVoucher([{ ...debit, credit: amount }]).valid).toBe(false);
		const zero = { ...debit, debit: '', credit: '0' };
		expect(validateVoucher([zero, zero]).valid).toBe(false);
		expect(validateVoucher([debit, credit, zero])).toMatchObject({
			valid: false, issues: [null, null, { code: 'empty' }]
		});
		expect(validateVoucher([{ ...debit, account: '  ' }, credit])).toMatchObject({
			valid: false, issues: [{ code: 'missing' }, null]
		});
		expect(validateVoucher([{ ...debit, credit: '1' }, { ...credit, debit: '1' }]))
			.toMatchObject({ valid: false, issues: [{ code: 'both' }, { code: 'both' }] });
	});
});

describe('posted voucher reversals', () => {
	it.each(['companyId', 'reference', 'currency', 'date', 'status', 'lines'])(
		'rejects a posting that inherits %s from another snapshot', field => {
			const voucher = { ...posted, companyId: 'company-b' };
			Object.setPrototypeOf(voucher, posted);
			Reflect.deleteProperty(voucher, field);
			expect(previewReversal(voucher, 'red-storno')).toBeNull();
		}
	);

	it.each([null, undefined])('rejects a missing snapshot %s without throwing', value => {
		const voucher = value as unknown as Voucher;
		expect(validateVoucherHeader(voucher)).toBeNull();
		expect(previewReversal(voucher, 'red-storno')).toBeNull();
		expect(previewReversal(voucher, 'credit-note')).toBeNull();
	});

	it.each([
		{ date: '2026-02-29' }, { date: '2026-04-31' }, { date: '2026-13-01' },
		{ date: '2026-01' }, { date: '0000-01-01' }, { companyId: ' ' },
		{ reference: '' }, { currency: ' ' }, { reference: '\u200b' }, { currency: '\u0085' },
		{ reference: '\ud800' }, { currency: '\u2800' }, { reference: '\ufff9' }
	])('rejects an invalid posting header %j', header => {
		expect(previewReversal({ ...posted, ...header }, 'credit-note')).toBeNull();
	});

	it.each(['1970-01-01', '2024-02-29'])('accepts a real UTC day %s', date => {
		expect(previewReversal({ ...posted, date }, 'red-storno')?.originalReference)
			.toBe(posted.reference);
	});

	it('negates amounts in place by column for red storno, without changing the source', () => {
		const preview = previewReversal(posted, 'red-storno');
		expect(preview).toEqual({
			method: 'red-storno', originalReference: posted.reference,
			lines: [
				{ account: debit.account, debit: '-' + amount, credit: '0' },
				{ account: credit.account, debit: '0', credit: '-' + amount }
			],
			totals: { debit: -9007199254740993n, credit: -9007199254740993n }
		});
		expect(validateVoucher(preview?.lines ?? []).valid).toBe(false);
		expect(debit.credit).toBe('');
	});

	it('swaps sides for a credit note and preserves account order', () => {
		expect(previewReversal(posted, 'credit-note')).toEqual({
			method: 'credit-note', originalReference: posted.reference,
			lines: [
				{ account: debit.account, debit: '0', credit: amount },
				{ account: credit.account, debit: amount, credit: '0' }
			],
			totals: { debit: 9007199254740993n, credit: 9007199254740993n }
		});
	});

	it('does not reverse a draft or an invalid posting', () => {
		expect(previewReversal({ ...posted, status: 'draft' }, 'red-storno')).toBeNull();
		expect(previewReversal({ ...posted, lines: [debit] }, 'credit-note')).toBeNull();
		expect(previewReversal({
			...posted, lines: [debit, { ...credit, credit: '-1' }]
		}, 'red-storno')).toBeNull();
	});
});
