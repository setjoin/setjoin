import { cleanup, fireEvent, render, within } from '@testing-library/svelte/svelte5';
import { afterEach, assert, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import CreditNotePanel from '../credit-notes/CreditNotePanel.svelte';
import {
	validateRefund, type CreditNote, type OriginalInvoice, type RefundSession
} from '../credit-notes/reconciliation';
import { validateCustomerInvoice, type CustomerInvoice } from '../customer-invoicing/customerInvoice';
import SuiteBindingsPanel from '../suite-bindings/SuiteBindingsPanel.svelte';
import { validateSuiteBindings, type ErpRecord, type SuiteReference } from '../suite-bindings/suiteBindings';

const session: RefundSession = {
	tenantId: '17', activeCompanyId: '9007199254740993', identityId: '42'
};
const invoice = {
	companyId: session.activeCompanyId, currency: 'EUR', issueDate: '2028-02-28', totalMinor: 10_002,
	terms: [{ days: 0, shareBps: 2500 }, { days: 1, shareBps: 2500 }, { days: 30, shareBps: 5000 }],
	recipient: 'billing@example.test', taxId: 'TEST-42'
} satisfies CustomerInvoice;
const scope = { tenantId: session.tenantId, companyId: invoice.companyId };
const owner = { ...scope, identityId: session.identityId, currency: invoice.currency };
const original: OriginalInvoice = {
	...owner, id: 'INV-42', issuedOn: invoice.issueDate, totalMinor: BigInt(invoice.totalMinor),
	// The applied total already includes the 501 cents refunded against this note.
	appliedMinor: 3_002n
};
const note: CreditNote = {
	...owner, id: 'CN-7', originalInvoiceId: original.id,
	amountMinor: 5_001n, refundedMinor: 501n, receiptStatus: 'ready'
};
const record = { ...scope, recordId: note.id, access: 'granted' } satisfies ErpRecord;
const receipt = {
	...record, app: 'PdfSet', itemId: 'pdf-81', label: 'Refund CN-7.pdf',
	updatedAt: '2028-03-01T12:00:00Z', linked: true
} satisfies SuiteReference;

describe('Customer invoices and credit notes (#1943, #1944)', () => {
	it('retains the exact schedule while dispatch is blocked and omits billing details when ready', () => {
		const schedule = [
			{ dueDate: '2028-02-28', shareBps: 2500, amountMinor: 2501 },
			{ dueDate: '2028-02-29', shareBps: 2500, amountMinor: 2500 },
			{ dueDate: '2028-03-29', shareBps: 5000, amountMinor: 5001 }
		];
		expect(validateCustomerInvoice({ ...invoice, recipient: null, taxId: '' })).toStrictEqual({
			ready: false, blockers: ['recipient', 'taxId'], schedule
		});
		expect(validateCustomerInvoice(invoice)).toStrictEqual({ ready: true, blockers: [], schedule });
		expect(validateCustomerInvoice({ ...invoice, terms: invoice.terms.slice(1) })).toStrictEqual({
			ready: false, blockers: ['terms'], schedule: null
		});
	});

	it('credits the last installment and exhausts only its unused balance across two previews', () => {
		const { ready, schedule } = validateCustomerInvoice(invoice);
		assert(ready && schedule);
		const credit = { ...note, amountMinor: BigInt(schedule[2].amountMinor) };
		const first = validateRefund(session, original, credit, '20,00');
		assert(first?.status === 'valid');
		expect(first).toStrictEqual({
			status: 'valid', invoiceRemainingMinor: 7_000n, creditRemainingMinor: 4_500n,
			limitMinor: 4_500n, amountMinor: 2_000n, nextPreviewMinor: 2_000n
		});
		expect(validateRefund(session, original, credit, '25.01', first.nextPreviewMinor))
			.toMatchObject({ status: 'overLimit', limitMinor: 2_500n });
		const last = validateRefund(session, original, credit, '25.00', first.nextPreviewMinor);
		assert(last?.status === 'valid');
		expect(validateRefund(session, original, credit, '0.01', last.nextPreviewMinor)).toStrictEqual({
			status: 'exhausted', invoiceRemainingMinor: 2_500n, creditRemainingMinor: 0n, limitMinor: 0n
		});
	});

	it('rechecks the invoice balance and document link after a partial preview', () => {
		const first = validateRefund(session, original, note, '12.34');
		assert(first?.status === 'valid');
		const updated = { ...original, appliedMinor: 8_767n };
		expect(validateRefund(session, updated, note, '0.02', first.nextPreviewMinor)).toStrictEqual({
			status: 'overLimit', invoiceRemainingMinor: 1n, creditRemainingMinor: 3_266n, limitMinor: 1n
		});
		expect(validateRefund(session, updated, note, '0.01', first.nextPreviewMinor))
			.toMatchObject({ status: 'valid', nextPreviewMinor: 1_235n });
		expect(validateRefund(session, { ...updated, id: 'INV-43' }, note, '0.01', first.nextPreviewMinor))
			.toBeNull();
	});
});

describe('PdfSet credit note receipts', () => {
	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
	});

	it('requires a current grant for the exact tenant, company and credit note', () => {
		const otherCompany = '9007199254740992';
		expect(validateSuiteBindings(false, record, [receipt])).toStrictEqual({ kind: 'off' });
		expect(validateSuiteBindings(true, { access: 'revoked' }, [receipt])).toStrictEqual({ kind: 'unavailable' });
		expect(validateSuiteBindings(true, record, [receipt])).toStrictEqual({
			kind: 'ready', canManage: false, rows: [{
				kind: 'visible', app: 'PdfSet', itemId: 'pdf-81', label: 'Refund CN-7.pdf',
				updatedAt: '2028-03-01T12:00:00Z', linked: true
			}]
		});
		for (const change of [{ companyId: otherCompany }, { tenantId: '18' }, { recordId: original.id }]) {
			expect(validateSuiteBindings(true, { ...record, ...change }, [receipt])).toStrictEqual({
				kind: 'ready', canManage: false, rows: [{ kind: 'tombstone' }]
			});
		}
		expect(validateRefund({ ...session, activeCompanyId: otherCompany }, original, note, '1')).toBeNull();
	});

	it('removes the draft and receipt metadata on revocation despite a retained PdfSet grant', async () => {
		setLocale('en');
		const network = vi.fn();
		vi.stubGlobal('fetch', network);
		const props = { enabled: true, session, invoice: original, creditNote: note };
		const panel = render(CreditNotePanel, { ...props });
		const bindings = render(SuiteBindingsPanel, { enabled: true, record, references: [receipt] });
		const credit = within(panel.container);
		const refs = within(bindings.container);
		expect(credit.getByText('PdfSet receipt')).toBeVisible();
		expect(credit.getByText('Ready')).toBeVisible();
		expect(refs.getByText(receipt.label)).toBeVisible();
		await fireEvent.input(credit.getByRole('textbox'), { target: { value: '12.34' } });
		await fireEvent.click(credit.getByRole('button', { name: 'Add to preview' }));
		expect(credit.getByRole('status')).toHaveTextContent(/Total refund in preview\s*EUR\s*12\.34/);

		await panel.rerender({ ...props, creditNote: { ...note, receiptStatus: 'revoked' } });
		const revoked = { access: 'revoked', app: receipt.app, itemId: receipt.itemId } as const;
		await bindings.rerender({ enabled: true, record, references: [receipt, revoked] });
		expect(credit.getByRole('status')).toHaveTextContent('unavailable');
		expect(credit.queryByRole('textbox')).toBeNull();
		expect(panel.container).not.toHaveTextContent(/INV-42|CN-7|PdfSet|EUR/);
		expect(refs.getByRole('status')).toHaveTextContent('Linked (0) · Available (0) · Unavailable (2)');

		// A ready note alone cannot restore access to the PDF.
		await panel.rerender(props);
		expect(credit.getByText('Ready')).toBeVisible();
		expect(credit.getByRole('status')).toHaveTextContent(/Maximum refund\s*EUR\s*45\.00/);
		expect(credit.getByRole('button', { name: 'Reset preview' })).toBeDisabled();
		for (const value of [receipt.itemId, receipt.label, receipt.updatedAt]) {
			expect(bindings.container.innerHTML).not.toContain(value);
		}
		expect(network).not.toHaveBeenCalled();
	});
});
