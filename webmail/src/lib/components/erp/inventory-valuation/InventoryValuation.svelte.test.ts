import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import InventoryValuation from './InventoryValuation.svelte';

const request = vi.fn();

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', request.mockReset());
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(request).not.toHaveBeenCalled();
});

function quantityIn(group: string) {
	return within(screen.getByRole('group', { name: group })).getByLabelText('Quantity');
}

describe('inventory valuation preview', () => {
	it('renders nothing by default and withdraws the preview when disabled', async () => {
		const { container, rerender } = render(InventoryValuation);
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		expect(screen.getByRole('heading', { name: 'Inventory valuation' })).toBeInTheDocument();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
	});

	it('updates the same live status and journal when changing methods and costs', async () => {
		render(InventoryValuation, { enabled: true });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Ledger balanced');
		expect(status).toHaveTextContent(/Inventory value\s*480/);
		expect(status).toHaveTextContent(/Cost of goods sold\s*1,320/);
		expect(status).toHaveTextContent(/Debit\s*3,120\s*Credit\s*3,120/);
		const method = screen.getByRole('combobox', { name: 'Valuation method' });
		await fireEvent.change(method, { target: { value: 'avco' } });
		expect(status).toHaveTextContent(/Inventory value\s*360/);
		expect(status).toHaveTextContent(/Cost of goods sold\s*1,440/);
		await fireEvent.change(method, { target: { value: 'standard' } });
		expect(status).toHaveTextContent(/Inventory value\s*375/);
		expect(status).toHaveTextContent(/Debit\s*3,550\s*Credit\s*3,550/);
		const journal = screen.getByRole('region', { name: 'Perpetual ledger preview' });
		expect(within(journal).getAllByText('Purchase price variance')).toHaveLength(2);
		const cost = screen.getByLabelText('Standard unit cost');
		await fireEvent.input(cost, { target: { value: '1.5' } });
		expect(status).toHaveTextContent('Please enter a nonnegative standard cost');
		expect(cost).toHaveAttribute('aria-invalid', 'true');
		expect(screen.queryByRole('table')).toBeNull();
		await fireEvent.input(cost, { target: { value: '200' } });
		expect(status).toHaveTextContent(/Inventory value\s*600/);
		expect(screen.getByRole('status')).toBe(status);
	});

	it('links errors to their field, removes stale results and recovers on edit', async () => {
		render(InventoryValuation, { enabled: true });
		const status = screen.getByRole('status');
		const quantity = quantityIn('3 · Issue');
		await fireEvent.input(quantity, { target: { value: '16' } });
		expect(status).toHaveTextContent('Movement 3');
		expect(status).toHaveTextContent('exceeds the stock');
		expect(quantity).toHaveAttribute('aria-describedby', status.id);
		expect(quantity).toHaveAttribute('aria-invalid', 'true');
		expect(status).not.toHaveTextContent('Ledger balanced');
		expect(screen.queryByRole('table')).toBeNull();
		await fireEvent.input(quantity, { target: { value: '15' } });
		expect(status).toHaveTextContent(/Inventory value\s*0/);
		expect(quantity).toHaveAttribute('aria-invalid', 'false');
		expect(screen.getByRole('table')).toBeInTheDocument();
	});

	it('adds and removes movements, including a complete restart', async () => {
		render(InventoryValuation, { enabled: true });
		const status = screen.getByRole('status');
		for (const name of ['Remove · Issue 3', 'Remove · Receipt 2', 'Remove · Receipt 1']) {
			await fireEvent.click(screen.getByRole('button', { name }));
		}
		expect(status).toHaveTextContent('Please add a receipt');
		await fireEvent.click(screen.getByRole('button', { name: 'Add receipt' }));
		await fireEvent.input(screen.getByLabelText('Date (UTC)'), { target: { value: '2024-02-29' } });
		await fireEvent.input(quantityIn('1 · Receipt'), { target: { value: '2' } });
		await fireEvent.input(screen.getByLabelText('Actual unit cost'), {
			target: { value: '9007199254740993' }
		});
		expect(status).toHaveTextContent('18,014,398,509,481,986');
		await fireEvent.click(screen.getByRole('button', { name: 'Add issue' }));
		expect(status).toHaveTextContent('Please enter a positive whole quantity');
		await fireEvent.input(quantityIn('2 · Issue'), { target: { value: '1' } });
		expect(status).toHaveTextContent(/Inventory value\s*9,007,199,254,740,993/);
	});

	it('switches language, UTC dates and numbers without replacing the draft', async () => {
		render(InventoryValuation, { enabled: true });
		const region = screen.getByRole('region', { name: 'Inventory valuation' });
		const status = screen.getByRole('status');
		const quantity = quantityIn('3 · Issue');
		await fireEvent.input(quantity, { target: { value: '11' } });
		for (const [language, title, address, balance, amount] of [
			['zh', '存货计价', '您', '总账借贷平衡', '1,160'],
			['de', 'Bestandsbewertung', 'Sie', 'Hauptbuch ausgeglichen', '1.160'],
			['en', 'Inventory valuation', 'You', 'Ledger balanced', '1,160']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(title);
			expect(region).toHaveTextContent(address);
			expect(status).toHaveTextContent(balance);
			expect(status).toHaveTextContent(amount);
			expect(quantity).toBeInTheDocument();
			expect(quantity).toHaveValue('11');
			const date = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric'
			}).format(Date.UTC(2026, 0, 4));
			expect(within(screen.getByRole('table')).getAllByText(date)).toHaveLength(2);
		}
	});
});
