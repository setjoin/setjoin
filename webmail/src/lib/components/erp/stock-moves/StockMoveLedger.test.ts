import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import StockMoveLedger from './StockMoveLedger.svelte';

const requests = vi.fn();

beforeEach(() => {
	requests.mockClear();
	vi.stubGlobal('fetch', requests);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
	expect(requests).not.toHaveBeenCalled();
});

async function enter(name: string, value: string) {
	await fireEvent.input(screen.getByRole('textbox', { name }), { target: { value } });
}

async function selectKind(value: string) {
	await fireEvent.change(screen.getByRole('combobox', { name: 'Move type' }), { target: { value } });
}

async function post() {
	await fireEvent.click(screen.getByRole('button', { name: 'Post move' }));
}

async function receive(quantity = '8') {
	await enter('Move reference', 'R1');
	await enter('SKU', 'P1');
	await enter('Quantity', quantity);
	await enter('Destination location', 'A');
	await post();
}

function rows(name: string) {
	const table = within(screen.getByRole('region', { name }));
	return table.getAllByRole('row').slice(1).map((row) =>
		within(row).getAllByRole('cell').map((cell) => cell.textContent)
	);
}

describe('StockMoveLedger', () => {
	it('renders nothing by default and clears the preview on disable', async () => {
		const { container, rerender } = render(StockMoveLedger);
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		await receive();
		expect(rows('Posted moves')).toHaveLength(1);
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.getByRole('textbox', { name: 'SKU' })).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent(/^$/);
	});

	it('announces validation, posting, retry and conflict in the same live region', async () => {
		render(StockMoveLedger, { enabled: true });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		await post();
		expect(status).toHaveTextContent('Please enter a move reference.');
		await receive('0');
		expect(status).toHaveTextContent('positive whole number');
		expect(screen.queryByRole('table')).toBeNull();

		await enter('Quantity', '8');
		await post();
		expect(status).toHaveTextContent('Move posted.');
		await post();
		expect(status).toHaveTextContent('Already posted');
		await enter('Quantity', '9');
		await post();
		expect(status).toHaveTextContent('reference belongs to another move');
		expect(rows('Available stock')).toEqual([['P1', 'A', '8']]);
		expect(rows('Posted moves')).toHaveLength(1);
	});

	it('rejects overdrafts, transfers between locations and delivers once at the stock limit', async () => {
		render(StockMoveLedger, { enabled: true });
		const status = screen.getByRole('status');
		await receive();
		await selectKind('transfer');
		expect(status).toHaveTextContent(/^$/);
		await enter('Move reference', 'T1');
		await enter('Source location', 'A');
		expect(screen.getByRole('textbox', { name: 'Source location' })).toHaveAccessibleDescription('Available stock · 8');
		await post();
		expect(status).toHaveTextContent('different destination');
		await enter('Destination location', 'B');
		await enter('Quantity', '9');
		await post();
		expect(status).toHaveTextContent('Insufficient stock');
		expect(rows('Available stock')).toEqual([['P1', 'A', '8']]);

		await enter('Quantity', '3');
		await post();
		expect(rows('Available stock')).toEqual([['P1', 'A', '5'], ['P1', 'B', '3']]);
		expect(screen.getByRole('textbox', { name: 'Source location' })).toHaveAccessibleDescription('Available stock · 5');
		await selectKind('delivery');
		expect(screen.queryByRole('textbox', { name: 'Destination location' })).toBeNull();
		await enter('Move reference', 'D1');
		await enter('Source location', 'B');
		await post();
		expect(status).toHaveTextContent('Move posted.');
		await post();
		expect(status).toHaveTextContent('Already posted');
		await enter('Move reference', 'D2');
		await post();
		expect(status).toHaveTextContent('Insufficient stock');
		expect(rows('Available stock')).toEqual([['P1', 'A', '5'], ['P1', 'B', '0']]);
		expect(rows('Posted moves').map((row) => row.slice(0, 6))).toEqual([
			['D1', 'Delivery', 'P1', 'B', '—', '3'],
			['T1', 'Internal transfer', 'P1', 'A', 'B', '3'],
			['R1', 'Receipt', 'P1', '—', 'A', '8']
		]);
	});

	it('updates language, status, formatted amounts and UTC times without losing the draft', async () => {
		const instant = Date.parse('2026-01-01T00:15:00Z');
		vi.spyOn(Date, 'now').mockReturnValue(instant);
		render(StockMoveLedger, { enabled: true });
		await receive('1200');
		const status = screen.getByRole('status');

		for (const [language, title, history, kind, amount, message, sku] of [
			['en', 'Stock move ledger', 'Posted moves', 'Receipt', '1,200', 'Move posted.', 'SKU'],
			['zh', '库存移动台账', '已过账记录', '入库', '1,200', '已过账。', '商品编码'],
			['de', 'Lagerjournal', 'Gebuchte Bewegungen', 'Wareneingang', '1.200', 'Bewegung gebucht.', 'Artikelnummer']
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('region', { name: title })).toHaveAttribute('lang', language);
			expect(status).toHaveTextContent(message);
			expect(screen.getByRole('textbox', { name: sku })).toHaveValue('P1');
			const timestamp = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(instant);
			expect(rows(history)).toEqual([['R1', kind, 'P1', '—', 'A', amount, timestamp]]);
		}
	});
});
