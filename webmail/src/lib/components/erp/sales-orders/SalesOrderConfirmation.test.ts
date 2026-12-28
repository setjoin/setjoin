import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import { access, discounted, draft, fulfillment, order } from './fixtures';
import SalesOrderConfirmation from './SalesOrderConfirmation.svelte';

const network = vi.fn();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	try {
		cleanup();
		expect(network).not.toHaveBeenCalled();
	} finally {
		network.mockClear();
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

describe('SalesOrderConfirmation', () => {
	it('renders nothing by default and removes order data when disabled again', async () => {
		const { container, rerender } = render(SalesOrderConfirmation, { access, order, fulfillment });
		expect(container).toBeEmptyDOMElement();
		await rerender({ enabled: true });
		expect(screen.getByText(order.orderId)).toBeInTheDocument();
		await rerender({ enabled: false });
		expect(container).toBeEmptyDOMElement();
	});

	it('previews linked records and amounts locally without claiming a saved order', async () => {
		render(SalesOrderConfirmation, draft);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveTextContent('All lines cover their cost');
		for (const value of ['SO-42', 'DL-12', 'INV-5', 'USD 46.00', 'USD 34.00', 'USD 12.00']) {
			expect(screen.getByText(value)).toBeInTheDocument();
		}
		await fireEvent.click(screen.getByRole('button', { name: 'Check order' }));
		expect(status).toHaveTextContent('Confirmation checks passed. No changes were saved.');
	});

	it('preserves the sign of a subunit loss and the last cent of a large total', async () => {
		const { rerender } = render(SalesOrderConfirmation, {
			...draft, order: { ...order, lines: [discounted.lines[1]] }
		});
		expect(screen.getByText('-USD 0.02')).toBeInTheDocument();
		const line = { ...order.lines[0], quantity: 1, unitPriceMinor: Number.MAX_SAFE_INTEGER };
		await rerender({ order: { ...order, lines: [line] } });
		expect(screen.getByText('USD 90,071,992,547,409.91')).toBeInTheDocument();
		expect(screen.getByRole('button')).toBeEnabled();
	});

	it('blocks a loss, honors an explicit grant and removes it immediately on revocation', async () => {
		const onConfirm = vi.fn();
		const { rerender } = render(SalesOrderConfirmation, { ...draft, order: discounted, onConfirm });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Request confirmation' });
		expect(status).toHaveTextContent('Confirmation blocked');
		expect(screen.getByText('L-2')).toBeInTheDocument();
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onConfirm).not.toHaveBeenCalled();

		await rerender({ access: { ...access, canConfirmBelowCost: true } });
		expect(status).toHaveTextContent('authorized to confirm below cost');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledExactlyOnceWith({
			orderId: 'SO-42', deliveryId: 'DL-12', invoiceId: 'INV-5'
		});
		expect(status).toHaveTextContent('Confirmation requested.');
		expect(button).toBeDisabled();

		await rerender({ access });
		expect(status).toHaveTextContent('Confirmation blocked');
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledTimes(1);
	});

	it('keeps mismatched fulfillment and revoked company data opaque', async () => {
		const { container, rerender } = render(SalesOrderConfirmation, draft);
		const status = screen.getByRole('status');
		await rerender({ fulfillment: { ...fulfillment, orderId: 'SO-99' } });
		expect(status).toHaveTextContent('check the delivery link');
		expect(container).not.toHaveTextContent(/SO-99|DL-12|INV-5/);
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ fulfillment, access: { ...access, companyId: 'other' } });
		expect(status).toHaveTextContent('unavailable');
		expect(container).not.toHaveTextContent(/SO-42|DL-12|INV-5|USD/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('updates the live message, date, currency and controls in place across locales', async () => {
		render(SalesOrderConfirmation, { ...draft, order: discounted });
		const region = screen.getByRole('region', { name: 'Sales order confirmation' });
		const status = screen.getByRole('status');
		for (const [language, message, button] of [
			['en', 'Confirmation blocked', 'Check order'],
			['zh', '请您将各行售价提高', '检查订单'],
			['de', 'Bitte erhöhen Sie die Preise', 'Auftrag prüfen']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(message);
			expect(screen.getByRole('button', { name: button })).toBeDisabled();
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(screen.getByText(date.format(Date.UTC(2028, 1, 29)))).toHaveAttribute('datetime', '2028-02-29');
			expect(region).toHaveTextContent(language === 'de' ? '11,98' : '11.98');
		}
	});

	it('prevents duplicate submissions and ignores late completion after a price change', async () => {
		let finish!: () => void;
		const pending = new Promise<void>(resolve => { finish = resolve; });
		const onConfirm = vi.fn(() => pending);
		const { rerender } = render(SalesOrderConfirmation, { ...draft, onConfirm });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Requesting confirmation');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onConfirm).toHaveBeenCalledTimes(1);
		setLocale('de');
		await tick();
		expect(status).toHaveTextContent('Bestätigung wird angefordert');
		expect(button).toBeDisabled();
		setLocale('en');
		await rerender({ order: discounted });
		finish();
		await pending;
		await tick();
		expect(status).toHaveTextContent('Confirmation blocked');
		expect(button).toBeDisabled();
	});

	it('allows a retry after a failed handoff without showing private error details', async () => {
		const onConfirm = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private error'))
			.mockResolvedValueOnce(undefined);
		render(SalesOrderConfirmation, { ...draft, onConfirm });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('The request failed');
		expect(status).not.toHaveTextContent('private error');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Confirmation requested.');
		expect(onConfirm).toHaveBeenCalledTimes(2);
	});
});
