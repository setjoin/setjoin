import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import StockMoveLedger from './StockMoveLedger.svelte';
import * as stockMoves from './stockMoves';

const requests = vi.fn();

function access(activeCompanyId = 'company-a', actorId = 'actor-a') {
	return {
		enabled: true,
		activeCompanyId,
		actorId,
		grant: { companyId: activeCompanyId, actorId, canPost: true, revoked: false }
	};
}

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

function expectEmptyPreview() {
	expect(screen.getByRole('combobox', { name: 'Move type' })).toHaveValue('receipt');
	for (const field of screen.getAllByRole('textbox')) expect(field).toHaveValue('');
	expect(screen.getByRole('status')).toHaveTextContent(/^$/);
	expect(screen.queryByRole('table')).toBeNull();
	expect(screen.getByText('Please post a receipt to add stock.')).toBeInTheDocument();
}

describe('StockMoveLedger', () => {
	it('requires opt-in and an explicit grant for the active company and identity', async () => {
		const { container, rerender } = render(StockMoveLedger);
		expect(container.childElementCount).toBe(0);
		await rerender({ enabled: true });
		expect(container.childElementCount).toBe(0);
		const current = access();
		for (const invalid of [
			access('   '), access('company-a', ''),
			access('\u200b'), access('company-a', ' \u2060 '),
			{ ...current, activeCompanyId: null },
			{ ...current, actorId: null },
			{ ...current, activeCompanyId: 'company-b' },
			{ ...current, actorId: 'actor-b' },
			{ ...current, grant: null },
			{ ...current, grant: { ...current.grant, canPost: false } },
			{ ...current, enabled: false, grant: { ...current.grant, revoked: true } }
		]) {
			await rerender(invalid);
			expect(container.childElementCount).toBe(0);
		}
	});

	it('preserves the ledger and draft when the host refreshes an equivalent grant', async () => {
		const { rerender } = render(StockMoveLedger, access());
		await receive();
		await enter('Move reference', 'R2');
		await rerender(access());
		expect(rows('Available stock')).toEqual([['P1', 'A', '8']]);
		expect(screen.getByRole('textbox', { name: 'Move reference' })).toHaveValue('R2');
	});

	it.each([
		{ change: 'company', next: access('company-b') },
		{ change: 'identity', next: access('company-a', 'actor-b') }
	])('resets on a direct $change switch even when both grants allow posting', async ({ next }) => {
		const { rerender } = render(StockMoveLedger, access());
		await receive();
		await selectKind('transfer');
		await enter('Source location', 'A');
		await post();
		expect(screen.getByRole('status')).toHaveTextContent('different destination');
		const previousForm = screen.getByRole('form', { name: 'Post move' });

		await rerender(next);
		expectEmptyPreview();
		expect(previousForm).not.toBeInTheDocument();
		await fireEvent.submit(previousForm);
		expectEmptyPreview();
		await selectKind('delivery');
		expect(screen.getByRole('textbox', { name: 'Source location' })).toHaveValue('');
		await selectKind('receipt');
		await receive('3');
		expect(rows('Available stock')).toEqual([['P1', 'A', '3']]);
		await rerender(access());
		expectEmptyPreview();
	});

	it.each([
		{ change: 'disable', next: { ...access(), enabled: false } },
		{ change: 'capability loss', next: { ...access(), grant: { ...access().grant, canPost: false } } },
		{ change: 'grant removal', next: { ...access(), grant: null } }
	])('clears the preview on $change and starts empty on restoration', async ({ next }) => {
		const { container, rerender } = render(StockMoveLedger, access());
		await receive();
		expect(rows('Posted moves')).toHaveLength(1);
		const previousForm = screen.getByRole('form', { name: 'Post move' });
		const submit = vi.spyOn(stockMoves, 'postStockMove');
		await rerender(next);
		expect(container.childElementCount).toBe(0);
		await fireEvent.submit(previousForm);
		expect(submit).not.toHaveBeenCalled();
		await rerender(access());
		expectEmptyPreview();
	});

	it('replaces revoked content with only a localized tombstone and discards the ledger', async () => {
		const { container, rerender } = render(StockMoveLedger, access());
		await receive();
		expect(rows('Available stock')).toEqual([['P1', 'A', '8']]);
		const previousForm = screen.getByRole('form', { name: 'Post move' });
		const submit = vi.spyOn(stockMoves, 'postStockMove');
		await rerender({ ...access(), grant: { ...access().grant, revoked: true } });
		await fireEvent.submit(previousForm);
		expect(submit).not.toHaveBeenCalled();

		for (const [language, message] of [
			['en', 'This content is unavailable.'],
			['zh', '此内容不可用。'],
			['de', 'Dieser Inhalt ist nicht verfügbar.']
		] as const) {
			setLocale(language);
			await tick();
			const section = screen.getByRole('region', { name: message });
			expect(section).toHaveAttribute('lang', language);
			expect(section.firstElementChild).toHaveClass('card');
			expect(screen.getByRole('status')).toHaveTextContent(message);
			expect(container.textContent?.trim()).toBe(message);
			expect(container.querySelector('form, input, button, table')).toBeNull();
			expect(container.innerHTML).not.toMatch(/company-a|actor-a|P1|R1|Stock move ledger/);
		}
		setLocale('en');
		await rerender(access());
		expectEmptyPreview();
	});

	it('announces validation, posting, retry and conflict in the same live region', async () => {
		render(StockMoveLedger, access());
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

	it('rejects an invisible destination without moving stock or consuming the transfer reference', async () => {
		render(StockMoveLedger, access());
		await receive();
		await selectKind('transfer');
		await enter('Move reference', 'T1');
		await enter('Source location', 'A');
		await enter('Destination location', ' \u200b ');
		await post();
		expect(screen.getByRole('status')).toHaveTextContent('Please enter the locations required for this move.');
		expect(screen.getByRole('textbox', { name: 'Destination location' })).toHaveAttribute('aria-invalid', 'true');
		expect(rows('Available stock')).toEqual([['P1', 'A', '8']]);
		expect(rows('Posted moves')).toHaveLength(1);

		await enter('Destination location', 'B');
		await post();
		expect(screen.getByRole('status')).toHaveTextContent('Move posted.');
		expect(rows('Available stock')).toEqual([['P1', 'A', '0'], ['P1', 'B', '8']]);
		expect(rows('Posted moves').map((row) => row[0])).toEqual(['T1', 'R1']);
	});

	it('rejects overdrafts, transfers between locations and delivers once at the stock limit', async () => {
		render(StockMoveLedger, access());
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
		render(StockMoveLedger, access());
		await receive('1200');
		const status = screen.getByRole('status');

		for (const [language, title, history, kind, amount, message, sku] of [
			['en', 'Stock move ledger', 'Posted moves', 'Receipt', '1,200', 'Move posted.', 'SKU'],
			['zh', '库存移动台账', '已过账记录', '入库', '1,200', '已过账。', '商品编码'],
			['de', 'Lagerjournal', 'Gebuchte Bewegungen', 'Wareneingang', '1.200', 'Bewegung gebucht.', 'Artikelnummer']
		] as const) {
			setLocale(language);
			await tick();
			const section = screen.getByRole('region', { name: title });
			expect(section.tagName).toBe('SECTION');
			expect(section).toHaveAttribute('lang', language);
			const card = section.firstElementChild;
			expect(card).toHaveClass('card');
			expect(card).toContainElement(screen.getByRole('heading', { name: title, level: 2 }));
			expect(card).toContainElement(status);
			expect(card).toContainElement(screen.getByRole('region', { name: history }));
			expect(status).toHaveTextContent(message);
			expect(screen.getByRole('textbox', { name: sku })).toHaveValue('P1');
			const timestamp = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(instant);
			expect(rows(history)).toEqual([['R1', kind, 'P1', '—', 'A', amount, timestamp]]);
		}
	});
});
