import { describe, expect, it } from 'vitest';
import { validateRefund, type CreditNote, type OriginalInvoice } from './reconciliation';

const session = { tenantId: 'acme', activeCompanyId: 'north', identityId: 'user-a' };
const invoice: OriginalInvoice = Object.freeze({
	id: 'INV-8', tenantId: 'acme', companyId: 'north', identityId: 'user-a', currency: 'CNY', issuedOn: '2024-02-29',
	totalMinor: 10_000n, appliedMinor: 7_000n
});
const note: CreditNote = Object.freeze({
	id: 'CN-5', tenantId: 'acme', companyId: 'north', identityId: 'user-a', currency: 'CNY', originalInvoiceId: invoice.id,
	amountMinor: 5_000n, refundedMinor: 1_000n, receiptStatus: 'pending'
});

describe('validateRefund', () => {
	it('counts a previous refund once and accepts the exact invoice balance', () => {
		expect(validateRefund(session, invoice, note, '30.00')).toEqual({
			invoiceRemainingMinor: 3_000n, creditRemainingMinor: 4_000n, limitMinor: 3_000n,
			status: 'valid', amountMinor: 3_000n, nextPreviewMinor: 3_000n
		});
		expect(validateRefund(session, invoice, note, '30.01')).toMatchObject({ status: 'overLimit' });
	});

	it('also limits refunds to the remaining credit when the invoice allows more', () => {
		const smaller = { ...note, amountMinor: 1_029n };
		expect(validateRefund(session, invoice, smaller, '0,29')).toMatchObject({
			status: 'valid', limitMinor: 29n, amountMinor: 29n
		});
		expect(validateRefund(session, invoice, smaller, '0.3')).toMatchObject({ status: 'overLimit' });
	});

	it('uses the cumulative preview and blocks further additions once either balance is zero', () => {
		expect(validateRefund(session, invoice, note, '0.02', 2_999n)).toMatchObject({ status: 'overLimit' });
		expect(validateRefund(session, invoice, note, '0.01', 2_999n)).toMatchObject({
			status: 'valid', nextPreviewMinor: 3_000n
		});
		expect(validateRefund(session, invoice, note, '0.01', 3_000n)).toMatchObject({
			status: 'exhausted', limitMinor: 0n, creditRemainingMinor: 1_000n
		});
		expect(validateRefund(session, invoice, { ...note, refundedMinor: 5_000n }, '1')).toMatchObject({
			status: 'exhausted', limitMinor: 0n
		});
		expect(validateRefund(session, { ...invoice, appliedMinor: 10_000n }, note, '')).toMatchObject({
			status: 'exhausted', limitMinor: 0n
		});
	});

	it('distinguishes empty input from malformed, nonpositive and oversized amounts', () => {
		expect(validateRefund(session, invoice, note, '')?.status).toBe('empty');
		for (const input of [
			' ', '0', '0.00', '-1', '+1', '.5', '3.', '1,000', '1.234', '1,2.3',
			'2e1', 'NaN', 'Infinity', '1\n', '9'.repeat(100)
		]) {
			expect(validateRefund(session, invoice, note, input)?.status, input).toBe('invalid');
		}
	});

	it('keeps the last cent beyond the safe integer range', () => {
		const totalMinor = 9_007_199_254_740_995n;
		const largeInvoice = { ...invoice, totalMinor, appliedMinor: 1n };
		const largeNote = { ...note, amountMinor: totalMinor, refundedMinor: 0n };
		expect(validateRefund(session, largeInvoice, largeNote, '90071992547409.93', 1n)).toMatchObject({
			status: 'valid', amountMinor: totalMinor - 2n, nextPreviewMinor: totalMinor - 1n
		});
		expect(validateRefund(session, largeInvoice, largeNote, '90071992547409.94', 1n)?.status).toBe('overLimit');
	});

	it('rejects stale snapshots independently of the two records agreeing', () => {
		for (const scope of [
			null, { revoked: true } as const,
			{ ...session, tenantId: 'other' }, { ...session, activeCompanyId: 'south' },
			{ ...session, identityId: 'user-b' }, { ...session, identityId: '' }
		]) {
			expect(validateRefund(scope, invoice, note, '1')).toBeNull();
		}
		expect(validateRefund(session, { ...invoice, identityId: 'user-b' }, note, '1')).toBeNull();
		expect(validateRefund(session, invoice, { ...note, identityId: 'user-b' }, '1')).toBeNull();
		expect(validateRefund(session, { revoked: true }, note, '1')).toBeNull();
		expect(validateRefund(session, invoice, { revoked: true }, '1')).toBeNull();
	});

	it('rejects malformed revocation flags on any snapshot and accepts explicit false', () => {
		for (const malformed of [null, 0, '']) {
			// Simulate untyped flags at the snapshot boundary.
			const revoked = malformed as unknown as false;
			expect(validateRefund({ ...session, revoked }, invoice, note, '1')).toBeNull();
			expect(validateRefund(session, { ...invoice, revoked }, note, '1')).toBeNull();
			expect(validateRefund(session, invoice, { ...note, revoked }, '1')).toBeNull();
		}
		expect(validateRefund(
			{ ...session, revoked: false }, { ...invoice, revoked: false }, { ...note, revoked: false }, '1'
		)?.status).toBe('valid');
	});

	it('requires a known, non-revoked receipt status', () => {
		for (const value of [undefined, null, 'revoked', 'REVOKED', 'constructor', 'unknown']) {
			const receiptStatus = value as CreditNote['receiptStatus'];
			expect(validateRefund(session, invoice, { ...note, receiptStatus }, '1')).toBeNull();
		}
	});

	it('requires the original document, tenant, company, currency and a real calendar day', () => {
		expect(validateRefund(session, null, note, '1')).toBeNull();
		expect(validateRefund(session, invoice, null, '1')).toBeNull();
		for (const change of [
			{ id: ' ' }, { originalInvoiceId: 'INV-9' }, { tenantId: 'other' },
			{ companyId: 'south' }, { currency: 'EUR' }
		] satisfies Partial<CreditNote>[]) {
			expect(validateRefund(session, invoice, { ...note, ...change }, '1')).toBeNull();
		}
		for (const issuedOn of ['0000-01-01', '2025-02-29', '2026-04-31', '2026-05-01T00:00:00Z']) {
			expect(validateRefund(session, { ...invoice, issuedOn }, note, '1')).toBeNull();
		}
	});

	it('fails closed on inconsistent balances and out-of-range preview totals', () => {
		for (const malformed of [-1n, 1, 0.1, NaN, Infinity, '100']) {
			// Simulate untyped snapshot data crossing the component boundary.
			const value = malformed as bigint;
			expect(validateRefund(session, { ...invoice, totalMinor: value }, note, '1')).toBeNull();
			expect(validateRefund(session, { ...invoice, appliedMinor: value }, note, '1')).toBeNull();
			expect(validateRefund(session, invoice, { ...note, amountMinor: value }, '1')).toBeNull();
			expect(validateRefund(session, invoice, { ...note, refundedMinor: value }, '1')).toBeNull();
			expect(validateRefund(session, invoice, note, '1', value)).toBeNull();
		}
		expect(validateRefund(session, invoice, note, '1', 3_001n)).toBeNull();
		expect(validateRefund(session, { ...invoice, appliedMinor: 10_001n }, note, '1')).toBeNull();
		expect(validateRefund(session, { ...invoice, appliedMinor: 999n }, note, '1')).toBeNull();
		expect(validateRefund(session, invoice, { ...note, amountMinor: 10_001n }, '1')).toBeNull();
		expect(validateRefund(session, invoice, { ...note, refundedMinor: 5_001n }, '1')).toBeNull();
	});
});
