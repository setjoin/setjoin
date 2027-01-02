import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import CustomerInvoicePreview from './CustomerInvoicePreview.svelte';
import type { CustomerInvoice } from './customerInvoice';

const invoice = {
	companyId: 'company-a',
	issueDate: '2026-12-02',
	totalMinor: 123_456,
	currency: 'EUR',
	terms: [{ days: 30, shareBps: 10_000 }],
	recipient: 'billing@example.test',
	taxId: 'TEST-482'
} as const satisfies CustomerInvoice;

const access = { activeCompanyId: invoice.companyId, revoked: false };

function expectTombstone(container: HTMLElement) {
	expect(screen.getByRole('status')).toHaveTextContent(/^This preview is unavailable\.$/);
	expect(container).toHaveTextContent(/^Customer invoice preview\s*This preview is unavailable\.$/);
	expect(container.querySelector('table, time, [datetime], ul')).toBeNull();
	for (const value of [
		invoice.companyId, invoice.recipient, invoice.taxId, invoice.issueDate, '2027-01-01',
		invoice.currency, '1,234.56', String(invoice.totalMinor), '100%', 'MailSet', 'Ready', 'Blocked'
	]) {
		expect(container.innerHTML).not.toContain(value);
	}
}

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
		const { container, rerender } = render(CustomerInvoicePreview, { props: { ...access, invoice } });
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

	it('requires both a nonblank active company and explicit current access', async () => {
		const { container, rerender } = render(CustomerInvoicePreview, {
			props: { enabled: true, activeCompanyId: invoice.companyId, invoice }
		});
		expectTombstone(container);

		await rerender({ revoked: false, activeCompanyId: null });
		expectTombstone(container);
		await rerender({ activeCompanyId: '   ', invoice: { ...invoice, companyId: '   ' } });
		expectTombstone(container);
	});

	it.each(['\u200b', '\u3164', 'company-a\u0000'])(
		'clears the preview even when both company IDs match an invalid value (%j)', async (companyId) => {
			const { container, rerender } = render(CustomerInvoicePreview, {
				props: { enabled: true, ...access, invoice }
			});
			expect(screen.getByRole('table')).toHaveTextContent('EUR 1,234.56');

			await rerender({ activeCompanyId: companyId, invoice: { ...invoice, companyId } });
			expectTombstone(container);
			await rerender({ invoice: null });
			expectTombstone(container);
		}
	);

	it('removes the retained invoice on company switch until a matching snapshot arrives', async () => {
		const { container, rerender } = render(CustomerInvoicePreview, {
			props: { enabled: true, ...access, invoice }
		});
		expect(screen.getByRole('table')).toHaveTextContent('EUR 1,234.56');
		expect(screen.getByRole('status')).toHaveTextContent('Ready');

		await rerender({ activeCompanyId: 'company-b' });
		expectTombstone(container);

		await rerender({ invoice: { ...invoice, companyId: 'company-b', totalMinor: 4200 } });
		expect(screen.getByRole('table')).toHaveTextContent('EUR 42.00');
		expect(container).not.toHaveTextContent('1,234.56');
	});

	it.each([
		{ readiness: 'Ready', recipient: invoice.recipient },
		{ readiness: 'Blocked', recipient: null }
	])('removes $readiness dispatch details on revocation', async ({ readiness, recipient }) => {
		const { container, rerender } = render(CustomerInvoicePreview, {
			props: { enabled: true, ...access, invoice: { ...invoice, recipient } }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(readiness);
		expect(screen.getByRole('table')).toHaveTextContent('EUR 1,234.56');

		await rerender({ revoked: true });
		expect(screen.getByRole('status')).toBe(status);
		expectTombstone(container);

		setLocale('zh');
		await tick();
		expect(status).toHaveTextContent('此预览暂不可用。');
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Diese Vorschau ist nicht verfügbar.');
		expect(screen.queryByRole('table')).toBeNull();

		setLocale('en');
		await rerender({ invoice: null });
		expectTombstone(container);
	});

	it('announces each blocker and readiness change in the same live region', async () => {
		const { rerender } = render(CustomerInvoicePreview, {
			props: { enabled: true, ...access, invoice: { ...invoice, recipient: '', taxId: null } }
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
		const { rerender } = render(CustomerInvoicePreview, { props: { enabled: true, ...access, invoice } });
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

	it('keeps one-cent changes exact in the installments and total when replacing an invoice', async () => {
		// For both the total and the first installment, the adjacent amounts coincide as floats in euros.
		const first = {
			...invoice, totalMinor: Number.MAX_SAFE_INTEGER - 1,
			terms: [{ days: 0, shareBps: 9800 }, { days: 30, shareBps: 200 }]
		};
		const { rerender } = render(CustomerInvoicePreview, {
			props: { enabled: true, ...access, invoice: first }
		});
		function amounts() {
			return within(screen.getByRole('table')).getAllByRole('cell', { name: /EUR/ })
				.map(cell => cell.textContent?.replace(/\s+/g, ' ').trim());
		}

		expect(amounts()).toStrictEqual([
			'EUR 88,270,552,696,461.70', 'EUR 1,801,439,850,948.20', 'EUR 90,071,992,547,409.90'
		]);
		await rerender({ invoice: { ...first, totalMinor: Number.MAX_SAFE_INTEGER } });
		expect(amounts()).toStrictEqual([
			'EUR 88,270,552,696,461.71', 'EUR 1,801,439,850,948.20', 'EUR 90,071,992,547,409.91'
		]);

		setLocale('de');
		await tick();
		expect(amounts()).toStrictEqual([
			'88.270.552.696.461,71 EUR', '1.801.439.850.948,20 EUR', '90.071.992.547.409,91 EUR'
		]);
		await rerender({ invoice: null });
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ invoice: first });
		expect(amounts()).toStrictEqual([
			'88.270.552.696.461,70 EUR', '1.801.439.850.948,20 EUR', '90.071.992.547.409,90 EUR'
		]);
	});

	it('switches copy, UTC dates and currency in place with the active locale', async () => {
		render(CustomerInvoicePreview, { props: { enabled: true, ...access, invoice: { ...invoice, taxId: null } } });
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
