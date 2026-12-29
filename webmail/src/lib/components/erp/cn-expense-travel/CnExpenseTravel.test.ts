import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import CnExpenseTravel from './CnExpenseTravel.svelte';
import type { ClaimPreview, ExpenseSnapshot } from './validator';

const scope = { tenantId: 'tenant-a', companyId: 'company-a', identityId: 'viewer-a' };
const snapshot: ExpenseSnapshot = {
	...scope, kind: 'available', dailyLimitFen: 8000,
	usedFapiao: ['00123456789012345670'],
	charges: [{
		id: 'rail', reference: 'Rail ticket', transactionDate: '2028-02-29',
		amountFen: 12345, currency: 'CNY', status: 'posted'
	}]
};
const props = { enabled: true, canPreview: true, scope, snapshot };
const invoice = '00123456789012345678';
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

function show() {
	const onPreview = vi.fn<(claim: ClaimPreview) => void>();
	return { ...render(CnExpenseTravel, { ...props, onPreview }), onPreview };
}

const button = (name: string) => screen.getByRole('button', { name });
const status = () => screen.getByRole('status');
const preview = () => button('Preview reimbursement');
const input = (label: string, value: string) =>
	fireEvent.input(screen.getByLabelText(label), { target: { value } });

async function fillClaim() {
	await input('Departure date', '2028-02-28');
	await input('Return date', '2028-02-29');
	await input('Daily allowance (CNY)', '80');
	await input('Receipt amount (CNY)', '123.45');
	await input('Fapiao number', invoice);
	await fireEvent.change(screen.getByLabelText('Payment method'), { target: { value: 'rail' } });
}

function expectBlank() {
	expect(screen.getByLabelText('Departure date')).toHaveValue('');
	expect(screen.getByLabelText('Return date')).toHaveValue('');
	expect(screen.getByLabelText('Daily allowance (CNY)')).toHaveValue('');
	expect(screen.getByLabelText('Receipt amount (CNY)')).toHaveValue('');
	expect(screen.getByLabelText('Fapiao number')).toHaveValue('');
	expect(screen.getByLabelText('Payment method')).toHaveValue('');
	expect(screen.queryByText('Reimbursement')).toBeNull();
	expect(preview()).toBeDisabled();
}

describe('CN travel expense preview', () => {
	it('renders nothing by default, even with a permitted snapshot', async () => {
		const { container, rerender } = render(CnExpenseTravel, { canPreview: true, scope, snapshot });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		await fillClaim();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expectBlank();
	});

	it('announces blocking issues and only previews an exact card match within policy', async () => {
		const { container, onPreview, rerender } = show();
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveTextContent('Select valid travel dates');
		await fillClaim();
		await input('Daily allowance (CNY)', '80.01');
		expect(live).toHaveTextContent('company limit');
		expect(preview()).toBeDisabled();
		await input('Daily allowance (CNY)', '80');
		await input('Receipt amount (CNY)', '123.46');
		expect(live).toHaveTextContent('must match');
		expect(preview()).toBeDisabled();
		await input('Receipt amount (CNY)', '123.45');
		await input('Fapiao number', '001234567890-12345670');
		expect(live).toHaveTextContent('already in use');
		await fireEvent.click(preview());
		expect(onPreview).not.toHaveBeenCalled();
		await input('Fapiao number', invoice);
		expect(live).toHaveTextContent('ready to preview');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(1);
		expect(onPreview).toHaveBeenCalledWith({
			start: '2028-02-28', end: '2028-02-29', days: 2, dailyFen: 8000n, allowanceFen: 16000n,
			expensesFen: 12345n, cardFen: 12345n, reimbursementFen: 16000n,
			lines: [{ fapiao: invoice, amountFen: 12345n, chargeId: 'rail' }]
		});
		expect(live).toHaveTextContent('No claim was submitted');
		expect(preview()).toBeDisabled();
		expect(screen.getByText('Reimbursement')).toBeVisible();

		await rerender({ snapshot: { ...snapshot, charges: [] } });
		expect(live).toHaveTextContent('Select an unmatched corporate card charge');
		expect(screen.queryByText('Reimbursement')).toBeNull();
		expect(screen.queryByText(/Rail ticket/)).toBeNull();
		expect(container.innerHTML).not.toContain('"rail"');
		expect(screen.getByText('Unavailable charge')).toBeVisible();
		expect(preview()).toBeDisabled();
		await fireEvent.click(button('Paid personally'));
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenLastCalledWith(expect.objectContaining({ reimbursementFen: 28345n }));
	});

	it('discards a reviewed claim when a refresh loses the invoice history list', async () => {
		const { container, onPreview, rerender } = show();
		await fillClaim();
		await fireEvent.click(preview());
		expect(screen.getByText('Reimbursement')).toBeVisible();

		const incomplete = { ...snapshot, usedFapiao: '' } as unknown as ExpenseSnapshot;
		await rerender({ snapshot: incomplete });
		expect(container).toHaveTextContent(/^This preview is unavailable\.$/);
		expect(container.querySelector('input, select, button, section')).toBeNull();
		await rerender({ snapshot });
		expectBlank();
		expect(onPreview).toHaveBeenCalledTimes(1);
	});

	it('requires an explicit replacement when another posted charge has the same amount', async () => {
		const { rerender, onPreview } = show();
		await fillClaim();
		const charges = snapshot.charges.map((charge) => ({ ...charge, id: 'bus', reference: 'Bus ticket' }));
		await rerender({ snapshot: { ...snapshot, charges } });
		expect(preview()).toBeDisabled();
		expect(screen.getByLabelText('Payment method')).toHaveValue('');
		await fireEvent.change(screen.getByLabelText('Payment method'), { target: { value: 'bus' } });
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledWith(expect.objectContaining({
			lines: [{ fapiao: invoice, amountFen: 12345n, chargeId: 'bus' }]
		}));
	});

	it('detects duplicates across rows and keeps the surviving receipt selection', async () => {
		const { onPreview } = show();
		await fillClaim();
		await fireEvent.click(button('Add receipt'));
		const second = within(screen.getByRole('group', { name: 'Receipt 2' }));
		await fireEvent.input(second.getByLabelText('Receipt amount (CNY)'), { target: { value: '123.45' } });
		await fireEvent.input(second.getByLabelText('Fapiao number'), { target: { value: invoice } });
		expect(status()).toHaveTextContent(/Receipt 2.*already in use/);
		expect(preview()).toBeDisabled();
		const other = '00123456789012345679';
		await fireEvent.input(second.getByLabelText('Fapiao number'), { target: { value: other } });
		await fireEvent.change(second.getByLabelText('Payment method'), { target: { value: 'rail' } });
		expect(status()).toHaveTextContent('already linked');
		expect(preview()).toBeDisabled();
		await fireEvent.click(button('Remove receipt 1'));
		expect(screen.getByLabelText('Fapiao number')).toHaveValue(other);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledWith(expect.objectContaining({
			lines: [{ fapiao: other, amountFen: 12345n, chargeId: 'rail' }]
		}));
	});

	it.each(['tenantId', 'companyId', 'identityId'] as const)(
		'clears all fields on a direct %s switch even when both snapshots are available',
		async (key) => {
			const { rerender } = show();
			await fillClaim();
			await fireEvent.click(preview());
			const next = { ...scope, [key]: 'other' };
			await rerender({ scope: next, snapshot: { ...snapshot, ...next, charges: [] } });
			expectBlank();
			expect(screen.queryByText(/Rail ticket/)).toBeNull();
			await rerender({ scope, snapshot });
			expectBlank();
		}
	);

	it.each([
		{ canPreview: false },
		{ snapshot: { kind: 'revoked' } as const },
		{ scope: { ...scope, companyId: 'company-b' } }
	])('replaces the entire editor with an opaque tombstone and forgets drafts (%#)', async (change) => {
		const { container, rerender, onPreview } = show();
		await fillClaim();
		await fireEvent.click(button('Add receipt'));
		await rerender(change);
		expect(container).toHaveTextContent(/^This preview is unavailable\.$/);
		expect(status()).toHaveAttribute('lang', 'en');
		expect(container.querySelector('input, select, button, section')).toBeNull();
		expect(container.innerHTML).not.toMatch(/Rail ticket|company-a|viewer-a|001234567890/);
		await rerender(props);
		expectBlank();
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('preserves the last fen of a large receipt in the live total, breakdown and card option', async () => {
		const { container, onPreview, rerender } = show();
		const charges = snapshot.charges.map((charge) => ({ ...charge, amountFen: 8_000_000_000_000_001 }));
		await rerender({ snapshot: { ...snapshot, charges } });
		await input('Departure date', '2028-02-29');
		await input('Return date', '2028-02-29');
		await input('Daily allowance (CNY)', '0');
		await input('Receipt amount (CNY)', '80000000000000.01');
		await input('Fapiao number', invoice);
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledWith(expect.objectContaining({
			expensesFen: 8_000_000_000_000_001n, reimbursementFen: 8_000_000_000_000_001n
		}));
		for (const language of ['en', 'zh', 'de'] as const) {
			setLocale(language);
			await tick();
			const exact = language === 'de' ? '80.000.000.000.000,01' : '80,000,000,000,000.01';
			expect(status()).toHaveTextContent(exact);
			expect(container.querySelector('dd strong')).toHaveTextContent(exact);
			expect(screen.getByRole('option', { name: /Rail ticket/ })).toHaveTextContent(exact);
		}
	});

	it('shows a negative deduction for a one-fen card charge', async () => {
		const { rerender } = show();
		const charges = snapshot.charges.map((charge) => ({ ...charge, amountFen: 1 }));
		await rerender({ snapshot: { ...snapshot, charges } });
		await fillClaim();
		await input('Receipt amount (CNY)', '0.01');
		await fireEvent.click(preview());
		const deduction = new Intl.NumberFormat(localeCode(), { style: 'currency', currency: 'CNY' })
			.format(-0.01);
		expect(screen.getByText('Less corporate card payments').nextElementSibling?.textContent).toBe(deduction);
	});

	it('updates the section, title, live status, UTC dates and CNY amounts without clearing the claim', async () => {
		show();
		await fillClaim();
		const field = screen.getByLabelText('Fapiao number');
		for (const [language, title, label, ready] of [
			['en', 'Travel expenses in China', 'Fapiao number', 'ready to preview'],
			['zh', '中国差旅报销', '发票号码', '您可以预览'],
			['de', 'Reisekosten in China', 'Fapiao-Nummer', 'Sie können']
		] as const) {
			setLocale(language);
			await tick();
			const section = screen.getByRole('region', { name: title });
			expect(section).toHaveAttribute('lang', language);
			expect(within(section).getByRole('heading', { name: title })).toBeVisible();
			expect(screen.getByLabelText(label)).toBe(field);
			expect(field).toHaveValue(invoice);
			expect(status()).toHaveTextContent(ready);
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' })
				.format(Date.UTC(2028, 1, 29));
			const price = new Intl.NumberFormat(localeCode(), { style: 'currency', currency: 'CNY' })
				.format(123.45);
			const option = screen.getByRole('option', { name: /Rail ticket/ });
			expect(option.textContent).toContain(date);
			expect(option.textContent).toContain(price);
			expect(screen.getByRole('combobox')).toHaveValue('rail');
		}
	});
});
