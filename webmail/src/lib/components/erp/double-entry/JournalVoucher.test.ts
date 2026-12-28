import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import JournalVoucher from './JournalVoucher.svelte';
import type { Voucher } from './voucher';

const draft: Voucher = Object.freeze({
	reference: 'JV-27', date: '2026-01-01', currency: 'CNY', status: 'draft',
	lines: Object.freeze([
		Object.freeze({ account: '1001', debit: '125', credit: '' }),
		Object.freeze({ account: '4001', debit: '', credit: '125' })
	])
});
const posted: Voucher = Object.freeze({ ...draft, status: 'posted' });
const request = vi.fn();

beforeEach(() => {
	request.mockClear();
	vi.stubGlobal('fetch', request);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(request).not.toHaveBeenCalled();
});

function field(name: string) {
	return screen.getByRole('textbox', { name });
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

function entries(name: string) {
	const table = screen.getByRole('table', { name });
	return within(table).getAllByRole('row').slice(1).map(row =>
		within(row).getAllByRole('cell').map(cell => cell.textContent?.trim())
	);
}

describe('journal voucher', () => {
	it('renders nothing by default and drops unsaved changes on withdrawal', async () => {
		const view = render(JournalVoucher, { props: { voucher: draft } });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true });
		await fireEvent.input(field('Account 1'), { target: { value: '2002' } });
		await view.rerender({ enabled: false });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true });
		expect(field('Account 1')).toHaveValue('1001');
	});

	it('updates a persistent live status and admits only an exact positive balance to preview', async () => {
		render(JournalVoucher, { props: { enabled: true, voucher: draft } });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Balanced · 125');
		const preview = button('Preview voucher');
		await fireEvent.input(field('Debit 1'), { target: { value: '9007199254740993' } });
		await fireEvent.input(field('Credit 2'), { target: { value: '9007199254740992' } });
		expect(status).toHaveTextContent(/^Credit shortfall 1$/);
		expect(preview).toBeDisabled();
		await fireEvent.input(field('Credit 2'), { target: { value: '1.25' } });
		expect(field('Credit 2')).toHaveAttribute('aria-invalid', 'true');
		expect(field('Debit 2')).not.toHaveAttribute('aria-invalid', 'true');
		expect(status).toHaveTextContent('Line 2 · Please use digits only');
		expect(screen.queryByText('Total')).toBeNull();
		expect(preview).toBeDisabled();
		await fireEvent.input(field('Credit 2'), { target: { value: '9007199254740993' } });
		expect(status).toHaveTextContent('Balanced · 9,007,199,254,740,993');
		expect(preview).toBeEnabled();
		await fireEvent.click(preview);
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(entries('Draft preview')[0]).toEqual(['1001', '9,007,199,254,740,993', '0']);
		await fireEvent.click(button('Edit draft'));
		expect(field('Debit 1')).toHaveValue('9007199254740993');
		expect(draft.lines[0].debit).toBe('125');
	});

	it('starts an empty draft with two lines and supports splitting and removing entries', async () => {
		render(JournalVoucher, { props: { enabled: true, voucher: { ...draft, lines: [] } } });
		expect(button('Remove line 1')).toBeDisabled();
		expect(button('Preview voucher')).toBeDisabled();
		await fireEvent.click(button('Add line'));
		expect(field('Account 3')).toHaveFocus();
		for (const [name, value] of Object.entries({
			'Account 1': '1001', 'Debit 1': '120',
			'Account 2': '4001', 'Credit 2': '100',
			'Account 3': '4002', 'Credit 3': '20'
		})) {
			await fireEvent.input(field(name), { target: { value } });
		}
		expect(button('Preview voucher')).toBeEnabled();
		await fireEvent.click(button('Remove line 2'));
		expect(field('Account 2')).toHaveFocus();
		expect(field('Account 2')).toHaveValue('4002');
		expect(screen.getByRole('status')).toHaveTextContent('Credit shortfall 100');
		expect(button('Preview voucher')).toBeDisabled();
	});

	it('replaces local edits with the posted snapshot and only previews separate reversals', async () => {
		const view = render(JournalVoucher, { props: { enabled: true, voucher: draft } });
		await fireEvent.input(field('Debit 1'), { target: { value: '300' } });
		await view.rerender({ voucher: posted });
		expect(screen.getByText('Posted · Read only')).toBeVisible();
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		const original = [['1001', '125', '0'], ['4001', '0', '125'], ['125', '125']];
		expect(entries('Journal voucher')).toEqual(original);
		const method = screen.getByRole('combobox', { name: 'Reversal preview' });
		await fireEvent.change(method, { target: { value: 'red-storno' } });
		expect(entries('Red storno (China)')).toEqual([
			['1001', '-125', '0'], ['4001', '0', '-125'], ['-125', '-125']
		]);
		expect(screen.getByRole('status')).toHaveTextContent('Red storno (China)');
		await fireEvent.change(method, { target: { value: 'credit-note' } });
		expect(entries('Credit note (international)')).toEqual([
			['1001', '0', '125'], ['4001', '125', '0'], ['125', '125']
		]);
		expect(entries('Journal voucher')).toEqual(original);
		await fireEvent.change(method, { target: { value: '' } });
		expect(screen.getAllByRole('table')).toHaveLength(1);
	});

	it('keeps invalid posted entries locked and suppresses reversal controls', () => {
		const voucher = { ...posted, lines: [posted.lines[0]] };
		render(JournalVoucher, { props: { enabled: true, voucher } });
		expect(screen.getByRole('status')).toHaveTextContent('Reversal preview is unavailable');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('switches languages in place with UTC calendar dates and exact localized totals', async () => {
		render(JournalVoucher, { props: { enabled: true, voucher: draft } });
		const status = screen.getByRole('status');
		const input = field('Debit 1');
		await fireEvent.input(input, { target: { value: '1375' } });
		for (const [language, title, label, difference, address] of [
			['zh', '记账凭证', '借方 1', '贷方差额 1,250', '请您'],
			['de', 'Buchungsbeleg', 'Soll 1', 'Fehlbetrag im Haben 1.250', 'Geben Sie'],
			['en', 'Journal voucher', 'Debit 1', 'Credit shortfall 1,250', 'Please enter']
		] as const) {
			setLocale(language);
			await tick();
			const region = screen.getByRole('region', { name: title + ' JV-27' });
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveTextContent(address);
			expect(field(label)).toBe(input);
			expect(input).toHaveValue('1375');
			expect(status).toHaveTextContent(difference);
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(region.querySelector('time')).toHaveTextContent(date.format(Date.UTC(2026, 0, 1)));
		}
	});
});
