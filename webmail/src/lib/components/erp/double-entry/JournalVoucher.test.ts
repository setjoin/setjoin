import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import JournalVoucher from './JournalVoucher.svelte';
import type { CompanyAccess, Voucher } from './voucher';

const company = { status: 'active', companyId: 'company-a', identityId: 'user-a' } as const;
const otherCompany = { ...company, companyId: 'company-b' };
const otherIdentity = { ...company, identityId: 'user-b' };
const revoked: CompanyAccess = { status: 'revoked' };
const access = { enabled: true, company };
const draft: Voucher = Object.freeze({
	companyId: company.companyId,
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
	it('hides vouchers without a matching company and an active identity', async () => {
		const view = render(JournalVoucher, { props: { enabled: true, voucher: draft } });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ company: otherCompany });
		expect(view.container.childElementCount).toBe(0);
		await view.rerender({ company: { ...company, identityId: ' ' } });
		expect(view.container.childElementCount).toBe(0);
		await view.rerender({
			company: { ...company, companyId: ' ' }, voucher: { ...draft, companyId: ' ' }
		});
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
	});

	it.each(['status', 'companyId', 'identityId'])('discards edits when access inherits %s', async key => {
		const view = render(JournalVoucher, { props: { ...access, voucher: draft } });
		await fireEvent.input(field('Account 1'), { target: { value: '2002' } });
		const partial = { ...company };
		Object.setPrototypeOf(partial, company);
		Reflect.deleteProperty(partial, key);
		await view.rerender({ company: partial });
		expect(view.container.childElementCount).toBe(0);
		await view.rerender({ company });
		expect(field('Account 1')).toHaveValue('1001');
	});

	it.each([
		[' \u0085\ud800 ', '\u200b\u2800'],
		['\ufff9\ufffa\ufffb', '\ufffb']
	])('withholds the snapshot for blank Unicode scope %j / %j and discards prior edits', async (identityId, companyId) => {
		const view = render(JournalVoucher, { props: { ...access, voucher: draft } });
		await fireEvent.input(field('Account 1'), { target: { value: '2002' } });
		await view.rerender({ company: { ...company, identityId } });
		expect(view.container.childElementCount).toBe(0);
		await view.rerender({ company });
		expect(field('Account 1')).toHaveValue('1001');

		await view.rerender({ company: { ...company, companyId }, voucher: { ...draft, companyId } });
		expect(view.container.childElementCount).toBe(0);
	});

	it('drops the preview on an invalid calendar day and restores only the original draft', async () => {
		const voucher = { ...draft, date: '2024-02-29' };
		const view = render(JournalVoucher, { props: { ...access, voucher } });
		expect(view.container.querySelector('time')).toHaveAttribute('datetime', voucher.date);
		await fireEvent.input(field('Account 1'), { target: { value: '2002' } });
		await fireEvent.click(button('Preview voucher'));
		expect(entries('Draft preview')[0][0]).toBe('2002');
		await view.rerender({ voucher: { ...draft, date: '2026-02-29' } });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ voucher });
		expect(field('Account 1')).toHaveValue('1001');
	});

	it.each([{ account: '10\n01' }, { debit: '1\r25' }, { credit: '\r\n' }])(
		'withholds a draft when a single-line input would silently change %j', patch => {
			const lines = [{ ...draft.lines[0], ...patch }, draft.lines[1]];
			const view = render(JournalVoucher, { props: { ...access, voucher: { ...draft, lines } } });
			expect(view.container.childElementCount).toBe(0);
			expect(view.container.textContent).toBe('');
		}
	);

	it.each([
		['paste', 'clipboardData'],
		['drop', 'dataTransfer']
	])('blocks multiline %s before a single-line field can merge separate values', (eventType, property) => {
		render(JournalVoucher, { props: { ...access, voucher: draft } });
		function transfer(name: string, text: string) {
			const event = new Event(eventType, { bubbles: true, cancelable: true });
			Object.defineProperty(event, property, {
				value: { getData: (type: string) => type === 'text/plain' ? text : '' }
			});
			field(name).dispatchEvent(event);
			return event.defaultPrevented;
		}
		expect(transfer('Debit 1', '1\n25')).toBe(true);
		expect(transfer('Credit 2', '12\r5')).toBe(true);
		expect(transfer('Account 1', '10\r\n01')).toBe(true);
		expect(transfer('Debit 1', '125')).toBe(false);
	});

	it('withholds malformed postings and clears any selected reversal', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: posted } });
		const sparse = [...posted.lines];
		sparse.length = 3;
		for (const invalid of [
			{ date: '2026-04-31' }, { reference: ' ' }, { currency: '' }, { lines: sparse },
			{ lines: [{ ...posted.lines[0], credit: null }, posted.lines[1]] },
			{ lines: null }
		]) {
			await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'credit-note' } });
			expect(screen.getAllByRole('table')).toHaveLength(2);
			await view.rerender({ voucher: { ...posted, ...invalid } as Voucher });
			expect(view.container.childElementCount).toBe(0);
			expect(view.container.textContent).toBe('');
			await view.rerender({ voucher: posted });
			expect(screen.getByRole('combobox')).toHaveValue('');
			expect(screen.getAllByRole('table')).toHaveLength(1);
		}
	});

	it('renders nothing by default and drops unsaved changes on capability withdrawal', async () => {
		const view = render(JournalVoucher, { props: { company, voucher: draft } });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true });
		await fireEvent.input(field('Account 1'), { target: { value: '2002' } });
		await view.rerender({ enabled: false });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true });
		expect(field('Account 1')).toHaveValue('1001');
		await view.rerender({ enabled: false, company: revoked });
		expect(view.container.childElementCount).toBe(0);
	});

	it('preserves focused edits and review across equivalent copies but resets on a line change', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: draft } });
		const account = field('Account 1');
		account.focus();
		await fireEvent.input(account, { target: { value: '2002' } });
		await view.rerender({
			company: { ...company }, voucher: { ...draft, lines: draft.lines.map(line => ({ ...line })) }
		});
		expect(field('Account 1')).toHaveFocus();
		expect(field('Account 1')).toHaveValue('2002');
		await fireEvent.click(button('Preview voucher'));
		await view.rerender({ voucher: { ...draft } });
		expect(entries('Draft preview')[0][0]).toBe('2002');

		const lines = [{ ...draft.lines[0], account: '3003' }, draft.lines[1]];
		await view.rerender({ voucher: { ...draft, lines } });
		expect(field('Account 1')).toHaveValue('3003');
	});

	it('keeps a reversal for an equivalent posting and clears it on an amount change', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: posted } });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'red-storno' } });
		await view.rerender({ voucher: { ...posted, lines: posted.lines.map(line => ({ ...line })) } });
		expect(screen.getByRole('combobox')).toHaveValue('red-storno');
		expect(entries('Red storno (China)')[0]).toEqual(['1001', '-125', '0']);

		const lines = [{ ...posted.lines[0], debit: '126' }, { ...posted.lines[1], credit: '126' }];
		await view.rerender({ voucher: { ...posted, lines } });
		expect(screen.getByRole('combobox')).toHaveValue('');
		expect(screen.getAllByRole('table')).toHaveLength(1);
		expect(entries('Journal voucher')[0]).toEqual(['1001', '126', '0']);
	});

	it('clears the reversal when a stale map masks a changed posting', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: posted } });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'credit-note' } });
		expect(screen.getAllByRole('table')).toHaveLength(2);
		const lines = [posted.lines[0], { ...posted.lines[1], credit: '124' }];
		Object.defineProperty(lines, 'map', { value: posted.lines.map.bind(posted.lines) });
		await view.rerender({ voucher: { ...posted, lines } });
		expect(entries('Journal voucher')[1]).toEqual(['4001', '0', '124']);
		expect(screen.getAllByRole('table')).toHaveLength(1);
		expect(screen.queryByRole('combobox')).toBeNull();
	});

	it('discards edits and draft preview when the company changes with the same snapshot', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: draft } });
		await fireEvent.input(field('Account 1'), { target: { value: '2002' } });
		await fireEvent.click(button('Preview voucher'));
		expect(entries('Draft preview')[0][0]).toBe('2002');
		await view.rerender({ company: otherCompany });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ company });
		expect(field('Account 1')).toHaveValue('1001');
		expect(screen.queryByRole('table', { name: 'Draft preview' })).toBeNull();

		await fireEvent.input(field('Account 1'), { target: { value: '3003' } });
		await view.rerender({
			company: otherCompany, voucher: { ...draft, companyId: otherCompany.companyId }
		});
		expect(field('Account 1')).toHaveValue('1001');
	});

	it('clears draft rows on identity change, loss of scope and revocation', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: draft } });
		await fireEvent.click(button('Add line'));
		expect(field('Account 3')).toBeVisible();
		await view.rerender({ company: otherIdentity });
		expect(screen.queryByRole('textbox', { name: 'Account 3' })).toBeNull();
		for (const withdrawn of [null, revoked]) {
			await fireEvent.input(field('Debit 1'), { target: { value: '87654' } });
			await view.rerender({ company: withdrawn });
			expect(screen.queryByRole('textbox')).toBeNull();
			expect(view.container.innerHTML).not.toContain('87654');
			if (withdrawn === null) expect(view.container.childElementCount).toBe(0);
			await view.rerender({ company: otherIdentity });
			expect(field('Debit 1')).toHaveValue('125');
		}
	});

	it('shows only an opaque localized tombstone on revocation, even with a retained posting', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: posted } });
		await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'red-storno' } });
		expect(screen.getAllByRole('table')).toHaveLength(2);
		await view.rerender({ company: revoked });
		const tombstone = view.container.innerHTML;
		expect(view.container.textContent?.trim()).toBe('Access is no longer available.');
		expect(view.container.querySelector('h2, h3, time, table, input, select, button')).toBeNull();
		for (const value of [company.companyId, company.identityId, posted.reference, posted.date,
			posted.currency, '1001', '4001', '125', 'red-storno']) {
			expect(tombstone).not.toContain(value);
		}
		await view.rerender({ voucher: null });
		expect(view.container.innerHTML).toBe(tombstone);
		for (const [language, message] of [
			['zh', '访问权限已撤销。'], ['de', 'Der Zugriff ist nicht mehr möglich.']
		] as const) {
			setLocale(language);
			await tick();
			const status = screen.getByRole('status');
			expect(status.closest('[lang]')).toHaveAttribute('lang', language);
			expect(status).toHaveTextContent(message);
		}
	});

	it('clears a reversal selection across company, identity and access changes', async () => {
		const view = render(JournalVoucher, { props: { ...access, voucher: posted } });
		for (const change of [
			{ company: otherCompany }, { company: otherIdentity }, { company: revoked }, { enabled: false }
		]) {
			await fireEvent.change(screen.getByRole('combobox'), { target: { value: 'credit-note' } });
			expect(screen.getAllByRole('table')).toHaveLength(2);
			await view.rerender(change);
			expect(screen.queryByRole('table', { name: 'Credit note (international)' })).toBeNull();
			await view.rerender(access);
			expect(screen.getByRole('combobox')).toHaveValue('');
			expect(screen.getAllByRole('table')).toHaveLength(1);
		}
	});

	it('updates a persistent live status and admits only an exact positive balance to preview', async () => {
		render(JournalVoucher, { props: { ...access, voucher: draft } });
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
		render(JournalVoucher, { props: { ...access, voucher: { ...draft, lines: [] } } });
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
		const view = render(JournalVoucher, { props: { ...access, voucher: draft } });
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
		render(JournalVoucher, { props: { ...access, voucher } });
		expect(screen.getByRole('status')).toHaveTextContent('Reversal preview is unavailable');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('combobox')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('switches languages in place with UTC calendar dates and exact localized totals', async () => {
		render(JournalVoucher, { props: { ...access, voucher: draft } });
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
