import { describe, expect, it } from 'vitest';
import { validateRefund, type CreditNote, type OriginalInvoice } from './reconciliation';

const invoice: OriginalInvoice = Object.freeze({
	id: 'INV-8', tenantId: 'acme', companyId: 'north', currency: 'CNY', issuedOn: '2024-02-29',
	totalMinor: 10_000, appliedMinor: 7_000
});
const note: CreditNote = Object.freeze({
	id: 'CN-5', tenantId: 'acme', companyId: 'north', currency: 'CNY', originalInvoiceId: invoice.id,
	amountMinor: 5_000, refundedMinor: 1_000, receiptStatus: 'pending'
});

describe('validateRefund', () => {
	it('counts a previous refund once and accepts the exact invoice balance', () => {
		expect(validateRefund(invoice, note, '30.00')).toEqual({
			invoiceRemainingMinor: 3_000, creditRemainingMinor: 4_000, limitMinor: 3_000,
			status: 'valid', amountMinor: 3_000, nextPreviewMinor: 3_000
		});
		expect(validateRefund(invoice, note, '30.01')).toMatchObject({ status: 'overLimit' });
	});

	it('also limits refunds to the remaining credit when the invoice allows more', () => {
		const smaller = { ...note, amountMinor: 1_029 };
		expect(validateRefund(invoice, smaller, '0,29')).toMatchObject({
			status: 'valid', limitMinor: 29, amountMinor: 29
		});
		expect(validateRefund(invoice, smaller, '0.3')).toMatchObject({ status: 'overLimit' });
	});

	it('uses the cumulative preview and blocks further additions once either balance is zero', () => {
		expect(validateRefund(invoice, note, '0.02', 2_999)).toMatchObject({ status: 'overLimit' });
		expect(validateRefund(invoice, note, '0.01', 2_999)).toMatchObject({
			status: 'valid', nextPreviewMinor: 3_000
		});
		expect(validateRefund(invoice, note, '0.01', 3_000)).toMatchObject({
			status: 'exhausted', limitMinor: 0, creditRemainingMinor: 1_000
		});
		expect(validateRefund(invoice, { ...note, refundedMinor: 5_000 }, '1')).toMatchObject({
			status: 'exhausted', limitMinor: 0
		});
		expect(validateRefund({ ...invoice, appliedMinor: 10_000 }, note, '')).toMatchObject({
			status: 'exhausted', limitMinor: 0
		});
	});

	it('distinguishes empty input from malformed, nonpositive and unsafe amounts', () => {
		expect(validateRefund(invoice, note, '')?.status).toBe('empty');
		for (const input of [
			' ', '0', '0.00', '-1', '+1', '.5', '3.', '1,000', '1.234', '1,2.3',
			'2e1', 'NaN', 'Infinity', '1\n', '90071992547409.92', '9'.repeat(100)
		]) {
			expect(validateRefund(invoice, note, input)?.status, input).toBe('invalid');
		}
	});

	it('keeps the last cent at the safe integer boundary', () => {
		const totalMinor = Number.MAX_SAFE_INTEGER;
		const largeInvoice = { ...invoice, totalMinor, appliedMinor: 1 };
		const largeNote = { ...note, amountMinor: totalMinor, refundedMinor: 0 };
		expect(validateRefund(largeInvoice, largeNote, '90071992547409.90')).toMatchObject({
			status: 'valid', amountMinor: totalMinor - 1
		});
		expect(validateRefund(largeInvoice, largeNote, '90071992547409.91')?.status).toBe('overLimit');
	});

	it('requires the original document, tenant, company, currency and a real calendar day', () => {
		expect(validateRefund(null, note, '1')).toBeNull();
		expect(validateRefund(invoice, null, '1')).toBeNull();
		for (const change of [
			{ id: ' ' }, { originalInvoiceId: 'INV-9' }, { tenantId: 'other' },
			{ companyId: 'south' }, { currency: 'EUR' }
		] satisfies Partial<CreditNote>[]) {
			expect(validateRefund(invoice, { ...note, ...change }, '1')).toBeNull();
		}
		for (const issuedOn of ['2025-02-29', '2026-04-31', '2026-05-01T00:00:00Z']) {
			expect(validateRefund({ ...invoice, issuedOn }, note, '1')).toBeNull();
		}
	});

	it('fails closed on inconsistent balances and out-of-range preview totals', () => {
		for (const value of [-1, 0.1, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(validateRefund({ ...invoice, totalMinor: value }, note, '1')).toBeNull();
			expect(validateRefund({ ...invoice, appliedMinor: value }, note, '1')).toBeNull();
			expect(validateRefund(invoice, { ...note, amountMinor: value }, '1')).toBeNull();
			expect(validateRefund(invoice, { ...note, refundedMinor: value }, '1')).toBeNull();
			expect(validateRefund(invoice, note, '1', value)).toBeNull();
		}
		expect(validateRefund(invoice, note, '1', 3_001)).toBeNull();
		expect(validateRefund({ ...invoice, appliedMinor: 10_001 }, note, '1')).toBeNull();
		expect(validateRefund({ ...invoice, appliedMinor: 999 }, note, '1')).toBeNull();
		expect(validateRefund(invoice, { ...note, amountMinor: 10_001 }, '1')).toBeNull();
		expect(validateRefund(invoice, { ...note, refundedMinor: 5_001 }, '1')).toBeNull();
	});
});
