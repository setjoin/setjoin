import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import CustomerInvoicePreview from './CustomerInvoicePreview.svelte';
import type { CustomerInvoice } from './customerInvoice';

const invoice = {
	issueDate: '2026-12-02',
	totalMinor: 123_456,
	currency: 'EUR',
	terms: [{ days: 30, shareBps: 10_000 }],
	recipient: 'billing@example.test',
	taxId: 'TEST-482'
} as const satisfies CustomerInvoice;

describe('customer invoice preview', () => {
	const network = vi.fn();

	beforeEach(() => {
		setLocale('en');
		vi.stubGlobal('fetch', network.mockClear());
	});

	afterEach(() => {
		cleanup();
		vi.unstubAllGlobals();
		setLocale('en');
		expect(network).not.toHaveBeenCalled();
	});

	it('renders nothing by default and removes the preview when disabled', async () => {
		const { container, rerender } = render(CustomerInvoicePreview, { props: { invoice } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');

		await rerender({ enabled: true });
		expect(screen.getByRole('status')).toHaveTextContent('Ready');
		expect(screen.getByText('This preview does not send or queue the invoice.')).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(container).not.toHaveTextContent(invoice.recipient);
		expect(container).not.toHaveTextContent(invoice.taxId);

		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('announces each blocker and readiness change in the same live region', async () => {
		const { rerender } = render(CustomerInvoicePreview, {
			props: { enabled: true, invoice: { ...invoice, recipient: '', taxId: null } }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('MailSet dispatch');
		expect(status).toHaveTextContent('Blocked');
		expect(status).toHaveTextContent('recipient email address');
		expect(status).toHaveTextContent('tax ID');
		expect(screen.getByRole('table', { name: /Payment schedule/ })).toBeVisible();

		await rerender({ invoice: { ...invoice, taxId: ' ' } });
		expect(status).not.toHaveTextContent('recipient email address');
		expect(status).toHaveTextContent('tax ID');
		expect(status).not.toHaveTextContent('Ready');

		await rerender({ invoice });
		expect(status).toHaveTextContent('Ready');
		expect(status).not.toHaveTextContent('Blocked');

		await rerender({ invoice: { ...invoice, recipient: null } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Blocked');
		expect(status).toHaveTextContent('recipient email address');
		expect(status).not.toHaveTextContent('tax ID');
	});

	it('replaces installments on term changes and drops stale rows on invalid input', async () => {
		const { rerender } = render(CustomerInvoicePreview, { props: { enabled: true, invoice } });
		const status = screen.getByRole('status');
		const table = screen.getByRole('table');
		expect(within(table).getAllByRole('rowheader')).toHaveLength(2);
		await rerender({ invoice: {
			...invoice, terms: [{ days: 0, shareBps: 2500 }, { days: 30, shareBps: 7500 }]
		} });
		const rows = within(table).getAllByRole('row');
		expect(rows).toHaveLength(4);
		expect(rows[1]).toHaveTextContent(/25%.*EUR 308\.64/);
		expect(rows[2]).toHaveTextContent(/75%.*EUR 925\.92/);
		expect(rows[3]).toHaveTextContent(/Invoice total.*EUR 1,234\.56/);

		await rerender({ invoice: { ...invoice, terms: [] } });
		expect(screen.queryByRole('table')).toBeNull();
		expect(status).toHaveTextContent('Please check the due dates');
		expect(status).not.toHaveTextContent('Ready');

		await rerender({ invoice: null });
		expect(status).toHaveTextContent('Please select a customer invoice.');
		expect(screen.queryByRole('table')).toBeNull();
	});

	it('switches copy, UTC dates and currency in place with the active locale', async () => {
		render(CustomerInvoicePreview, { props: { enabled: true, invoice: { ...invoice, taxId: null } } });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const table = screen.getByRole('table');
		for (const [language, title, message] of [
			['en', 'Payment schedule', 'Please provide the customer’s tax ID.'],
			['zh', '付款计划', '请您提供客户的纳税人识别号。'],
			['de', 'Zahlungsplan', 'Bitte geben Sie die Steuernummer des Kunden an.']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(status).toHaveTextContent(message);
			expect(table).toHaveTextContent(title);
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			const due = within(table).getByText(date.format(Date.UTC(2027, 0, 1)));
			expect(due).toHaveAttribute('datetime', '2027-01-01');
			const amount = new Intl.NumberFormat(localeCode(), {
				style: 'currency', currency: 'EUR', currencyDisplay: 'code'
			}).format(1234.56);
			expect(table).toHaveTextContent(amount.replace(/\s/g, ' '));
		}
	});
});
