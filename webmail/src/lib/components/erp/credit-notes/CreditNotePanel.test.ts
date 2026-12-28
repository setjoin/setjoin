import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import CreditNotePanel from './CreditNotePanel.svelte';
import type { CreditNote, OriginalInvoice } from './reconciliation';

const invoice: OriginalInvoice = {
	id: 'INV-42', tenantId: 'acme', companyId: 'north', currency: 'EUR', issuedOn: '2026-01-02',
	totalMinor: 12_000, appliedMinor: 8_875
};
const creditNote: CreditNote = {
	id: 'CN-17', tenantId: 'acme', companyId: 'north', currency: 'EUR', originalInvoiceId: invoice.id,
	amountMinor: 6_000, refundedMinor: 2_000, receiptStatus: 'pending'
};
const props = { enabled: true, invoice, creditNote };
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function enter(value: string) {
	return fireEvent.input(screen.getByRole('textbox'), { target: { value } });
}

describe('CreditNotePanel', () => {
	it('renders nothing by default and discards the preview when access is removed', async () => {
		const view = render(CreditNotePanel, { invoice, creditNote });
		expect(view.container).toBeEmptyDOMElement();
		await view.rerender(props);
		await enter('12.50');
		await fireEvent.click(screen.getByRole('button', { name: 'Add to preview' }));
		expect(screen.getByRole('status')).toHaveTextContent(/EUR\s*18\.75/);
		await view.rerender({ ...props, enabled: false });
		expect(view.container).toBeEmptyDOMElement();
		await view.rerender(props);
		expect(screen.getByRole('status')).toHaveTextContent(/EUR\s*31\.25/);
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('announces errors, partial refunds, the exact cap and reset in one persistent status', async () => {
		render(CreditNotePanel, props);
		const status = screen.getByRole('status');
		const input = screen.getByRole('textbox', { name: 'Refund amount (EUR)' });
		const add = screen.getByRole('button', { name: 'Add to preview' });
		const reset = screen.getByRole('button', { name: 'Reset preview' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(input).toHaveAttribute('aria-describedby', status.id);
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*31\.25/);
		expect(add).toBeDisabled();
		expect(reset).toBeDisabled();
		expect(screen.getByText('INV-42')).toBeVisible();
		expect(screen.getByText('CN-17')).toBeVisible();
		expect(screen.getByText('Pending')).toBeVisible();

		await enter('10.001');
		expect(status).toHaveTextContent('up to two decimal places');
		expect(input).toHaveAttribute('aria-invalid', 'true');
		expect(add).toBeDisabled();
		await enter('10.01');
		expect(status).toHaveTextContent('You can add this refund');
		expect(add).toBeEnabled();
		await fireEvent.click(add);
		expect(input).toHaveValue('');
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*21\.24/);
		expect(status).toHaveTextContent(/Total refund in preview\s*EUR\s*10\.01/);
		expect(screen.getByText(/EUR\s*29\.99/)).toBeVisible();

		await enter('21.25');
		expect(status).toHaveTextContent('exceeds the available balance');
		expect(add).toBeDisabled();
		await fireEvent.click(add);
		expect(status).toHaveTextContent(/EUR\s*21\.24/);
		await enter('21.24');
		await fireEvent.click(add);
		expect(status).toHaveTextContent('No refundable balance remains.');
		expect(status).toHaveTextContent(/Total refund in preview\s*EUR\s*31\.25/);
		expect(input).toBeDisabled();
		expect(add).toBeDisabled();
		expect(screen.getByText('Pending')).toBeVisible();

		await fireEvent.click(reset);
		expect(input).toBeEnabled();
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*31\.25/);
		expect(status).not.toHaveTextContent('Total refund in preview');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('switches language, UTC date, currency and receipt copy without losing the entry', async () => {
		render(CreditNotePanel, props);
		const panel = screen.getByRole('region', { name: 'Credit note reconciliation' });
		const status = screen.getByRole('status');
		const input = screen.getByRole('textbox');
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.getByText('Jan 2, 2026')).toHaveAttribute('datetime', '2026-01-02');
		await enter('31,26');
		expect(status).toHaveTextContent('exceeds the available balance');

		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('heading', { name: '贷项通知单核销' })).toBeVisible();
		expect(screen.getByText('2026年1月2日')).toBeVisible();
		expect(screen.getByText('处理中')).toBeVisible();
		expect(status).toHaveTextContent('请您调低金额');
		expect(input).toHaveValue('31,26');

		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(screen.getByText('02.01.2026')).toBeVisible();
		expect(screen.getByText('Ausstehend')).toBeVisible();
		expect(status).toHaveTextContent('Bitte verringern Sie den Betrag');
		expect(status).toHaveTextContent(/31,25\s*EUR/);
		expect(screen.getByRole('textbox', { name: 'Erstattungsbetrag (EUR)' })).toBe(input);
		await enter('31,25');
		await fireEvent.click(screen.getByRole('button', { name: 'Zur Vorschau hinzufügen' }));
		expect(status).toHaveTextContent('Es steht kein Betrag mehr');
		setLocale('en');
		await tick();
		expect(status).toHaveTextContent('No refundable balance remains.');
	});

	it('updates PdfSet status only from the supplied note', async () => {
		const view = render(CreditNotePanel, { ...props });
		for (const [receiptStatus, label] of [
			['ready', 'Ready'], ['failed', 'Failed'], ['none', 'Not issued'], ['revoked', 'Unavailable']
		] as const) {
			await view.rerender({ ...props, creditNote: { ...creditNote, receiptStatus } });
			expect(screen.getByText(label)).toBeVisible();
			expect(screen.getByText('PdfSet receipt')).toBeVisible();
			expect(screen.getByRole('status')).toHaveTextContent(/EUR\s*31\.25/);
		}
	});

	it('drops stale entries and conceals metadata for mismatched or revoked records', async () => {
		const view = render(CreditNotePanel, { ...props });
		await enter('20');
		await view.rerender({ ...props, invoice: { ...invoice, appliedMinor: 11_999 } });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent(/EUR\s*0\.01/);
		for (const changed of [{ ...creditNote, originalInvoiceId: 'INV-41' }, null]) {
			await view.rerender({ ...props, creditNote: changed });
			expect(screen.getByRole('status')).toHaveTextContent('unavailable');
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
			expect(view.container).not.toHaveTextContent(/INV-42|CN-17|Pending|PdfSet|EUR/);
		}
	});
});
