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

function granted(activeCompanyId = 'company-a', identityId = 'identity-a') {
	return {
		enabled: true,
		activeCompanyId,
		identityId,
		capability: { companyId: activeCompanyId, identityId, revoked: false }
	};
}

async function editDraft() {
	await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'standard' } });
	await fireEvent.input(screen.getByLabelText('Standard unit cost'), { target: { value: '98765' } });
	await fireEvent.input(quantityIn('1 · Receipt'), { target: { value: '42' } });
	await fireEvent.click(screen.getByRole('button', { name: 'Add issue' }));
	expect(screen.getByRole('status')).toHaveTextContent('Movement 4');
}

async function expectFreshDraft() {
	const method = screen.getByRole('combobox');
	expect(method).toHaveValue('fifo');
	expect(screen.getAllByRole('group')).toHaveLength(3);
	expect(quantityIn('1 · Receipt')).toHaveValue('10');
	expect(screen.getByRole('status')).toHaveTextContent(/Inventory value\s*480/);
	expect(screen.getByRole('table')).toBeInTheDocument();
	await fireEvent.change(method, { target: { value: 'standard' } });
	expect(screen.getByLabelText('Standard unit cost')).toHaveValue('125');
}

describe('inventory valuation preview', () => {
	it('fails closed without a matching active company, identity and capability', async () => {
		const { container, rerender } = render(InventoryValuation);
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		expect(container.childElementCount).toBe(0);
		for (const props of [
			{ ...granted(), capability: null },
			{ ...granted(), activeCompanyId: null },
			{ ...granted(), identityId: null },
			granted('  '),
			granted('company-a', ''),
			{ ...granted(), activeCompanyId: 'company-b' },
			{ ...granted(), identityId: 'identity-b' }
		]) {
			await rerender(props);
			expect(container.childElementCount).toBe(0);
		}
	});

	it('wraps the preview in a card inside the localized section', () => {
		render(InventoryValuation, granted());
		const section = screen.getByRole('region', { name: 'Inventory valuation' });
		expect(section.tagName).toBe('SECTION');
		expect(section).toHaveAttribute('lang', 'en');
		const card = section.firstElementChild;
		expect(card).toHaveClass('card');
		expect(card).toContainElement(screen.getByRole('heading', { name: 'Inventory valuation' }));
		expect(card).toContainElement(screen.getByRole('status'));
		expect(card).toContainElement(screen.getByRole('table'));
	});

	it('preserves the draft and controls when an equivalent capability replaces the original', async () => {
		const props = granted();
		const { rerender } = render(InventoryValuation, props);
		await editDraft();
		const quantity = quantityIn('1 · Receipt');

		await rerender({ capability: { ...props.capability } });

		expect(screen.getByRole('combobox')).toHaveValue('standard');
		expect(screen.getByLabelText('Standard unit cost')).toHaveValue('98765');
		expect(quantityIn('1 · Receipt')).toBe(quantity);
		expect(quantity).toHaveValue('42');
		expect(screen.getByRole('group', { name: '4 · Issue' })).toBeInTheDocument();
		expect(screen.getByRole('status')).toHaveTextContent('Movement 4');
	});

	it('discards all edits before re-enabling the same session', async () => {
		const { container, rerender } = render(InventoryValuation, granted());
		await editDraft();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		await expectFreshDraft();
	});

	it('withdraws the draft while the capability belongs to the previous company', async () => {
		const { container, rerender } = render(InventoryValuation, granted());
		await editDraft();
		await rerender({ activeCompanyId: 'company-b' });
		expect(container.childElementCount).toBe(0);
		await rerender({ capability: granted('company-b').capability });
		await expectFreshDraft();
	});

	it.each([
		{ field: 'company', next: granted('company-b') },
		{ field: 'identity', next: granted('company-a', 'identity-b') }
	])('resets the draft on a direct $field switch and on return', async ({ next }) => {
		const { rerender } = render(InventoryValuation, granted());
		await editDraft();
		await rerender(next);
		await expectFreshDraft();
		await rerender(granted());
		await expectFreshDraft();
	});

	it('replaces revoked content with only an opaque localized status until regranted', async () => {
		const { capability } = granted();
		const { container, rerender } = render(InventoryValuation, granted());
		await editDraft();
		await rerender({ capability: { ...capability, revoked: true } });
		for (const [language, message] of [
			['en', 'Content unavailable.'],
			['zh', '内容不可用。'],
			['de', 'Inhalt nicht verfügbar.']
		] as const) {
			setLocale(language);
			await tick();
			const status = screen.getByRole('status');
			expect(container.childElementCount).toBe(1);
			expect(container.firstElementChild).toBe(status);
			expect(status.childElementCount).toBe(0);
			expect(status).toHaveAttribute('lang', language);
			expect(status.textContent).toBe(message);
			expect(container.innerHTML).not.toMatch(/company-a|identity-a|98765/);
		}
		setLocale('en');
		await rerender({ capability });
		await expectFreshDraft();
	});

	it('updates the same live status and journal when changing methods and costs', async () => {
		render(InventoryValuation, granted());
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
		render(InventoryValuation, granted());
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
		render(InventoryValuation, granted());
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
		render(InventoryValuation, granted());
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
