import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { localeCode, setLocale } from '$lib/i18n';
import VendorBillsPanel from './VendorBillsPanel.svelte';
import type { VendorBillAccess, VendorBillContext } from './vendorBills';

const voucher = { id: 82, sha256: 'ab19'.repeat(16) };
const access: VendorBillAccess = { identityId: 'U1', activeCompanyId: 'C1', revoked: false };
const context: VendorBillContext = {
	identityId: 'U1',
	companyId: 'C1',
	vendorId: 'V1',
	vendorName: 'Example Trading',
	currency: 'EUR',
	existing: [
		{ kind: 'bill', invoiceNumber: 'INV-10' },
		{ kind: 'debitNote', invoiceNumber: 'DN-11' },
	],
	voucher,
};

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
});

afterEach(() => {
	try {
		expect(globalThis.fetch).not.toHaveBeenCalled();
	} finally {
		vi.unstubAllGlobals();
		setLocale('en');
	}
});

async function completeDraft() {
	await fireEvent.input(screen.getByLabelText('Invoice number'), { target: { value: 'INV-12' } });
	await fireEvent.input(screen.getByLabelText('Issue date'), { target: { value: '2024-02-29' } });
	await fireEvent.input(screen.getByLabelText('Amount (EUR)'), { target: { value: '95.50' } });
}

describe('VendorBillsPanel', () => {
	it('renders nothing by default and clears edits when the gate closes', async () => {
		const { container, rerender } = render(VendorBillsPanel, { props: { access, context } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true, context });
		await completeDraft();
		await rerender({ enabled: false, context });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true, context });
		expect(screen.getByLabelText('Invoice number')).toHaveValue('');
	});

	it('keeps the live region in place as duplicate numbers block and release the preview', async () => {
		render(VendorBillsPanel, { props: { enabled: true, access, context } });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Preview voucher link' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Please enter a valid document number.');
		expect(button).toBeDisabled();
		await completeDraft();
		expect(button).toBeEnabled();
		const number = screen.getByLabelText('Invoice number');
		await fireEvent.input(number, { target: { value: ' inv-10 ' } });
		expect(number).toHaveAttribute('aria-invalid', 'true');
		expect(number).toHaveAccessibleDescription(/already uses that number/);
		expect(status).toHaveTextContent('already uses that number');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(number).toBeVisible();
		await fireEvent.input(number, { target: { value: 'INV-12' } });
		expect(status).toHaveTextContent('You can preview');
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Nothing has been posted.');
		expect(screen.getByText('Version 82')).toBeVisible();
		expect(screen.getByText(voucher.sha256)).toBeVisible();
		expect(screen.getByText('INV-12')).toBeVisible();
		expect(screen.getByText('95.50 EUR')).toBeVisible();
		expect(screen.queryByRole('textbox')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Return to draft' }));
		expect(screen.getByLabelText('Invoice number')).toHaveValue('INV-12');
	});

	it.each(['0.001', '1,230'])('blocks excess EUR precision for %s and accepts an exact correction', async amount => {
		render(VendorBillsPanel, { props: { enabled: true, access, context } });
		await completeDraft();
		const input = screen.getByLabelText('Amount (EUR)');
		const button = screen.getByRole('button', { name: 'Preview voucher link' });
		await fireEvent.input(input, { target: { value: amount } });
		expect(input).toHaveAttribute('aria-invalid', 'true');
		expect(input).toHaveAccessibleDescription(/too many decimal places/);
		expect(button).toBeDisabled();
		await fireEvent.input(input, { target: { value: '9007199254740993,01' } });
		expect(input).toHaveAttribute('aria-invalid', 'false');
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(screen.getByText('9007199254740993.01 EUR')).toBeVisible();
	});

	it('offers only bills as debit note originals and rechecks a refreshed number index', async () => {
		const { rerender } = render(VendorBillsPanel, { props: { enabled: true, access, context } });
		await completeDraft();
		await fireEvent.change(screen.getByLabelText('Document type'), { target: { value: 'debitNote' } });
		const original = screen.getByLabelText('Original vendor bill');
		const status = screen.getByRole('status');
		expect(screen.queryByRole('option', { name: 'DN-11' })).toBeNull();
		expect(status).toHaveTextContent('Please select the vendor bill');
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.change(original, { target: { value: 'INV-10' } });
		await fireEvent.input(screen.getByLabelText('Debit note number'), { target: { value: 'DN-12' } });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByText('Debit note')).toBeVisible();
		expect(screen.getByText('INV-10')).toBeVisible();
		await rerender({ context: {
			...context, existing: [...context.existing, { kind: 'debitNote', invoiceNumber: 'dn-12' }],
		} });
		expect(status).toHaveTextContent('already uses that number');
		expect(screen.getByLabelText('Debit note number')).toHaveValue('DN-12');
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('switches languages in place, including errors and the UTC calendar day', async () => {
		const { rerender } = render(VendorBillsPanel, { props: { enabled: true, access, context } });
		const panel = screen.getByRole('region', { name: 'Vendor bills and debit notes' });
		const status = screen.getByRole('status');
		expect(panel).toHaveAttribute('lang', 'en');
		await completeDraft();
		const number = screen.getByLabelText('Invoice number');
		await fireEvent.input(number, { target: { value: 'DN-11' } });
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(status).toHaveTextContent('请您输入其他编号');
		expect(screen.getByLabelText('发票号码')).toBe(number);
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(status).toHaveTextContent('Geben Sie eine andere Nummer ein.');
		expect(screen.getByLabelText('Rechnungsnummer')).toHaveValue('DN-11');
		await fireEvent.input(number, { target: { value: 'INV-12' } });
		await fireEvent.click(screen.getByRole('button', { name: 'Belegverknüpfung prüfen' }));
		expect(screen.getByText('95,50 EUR')).toBeVisible();
		for (const language of ['de', 'zh', 'en'] as const) {
			setLocale(language);
			await tick();
			const day = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'long' })
				.format(Date.UTC(2024, 1, 29));
			expect(screen.getByText(day)).toHaveAttribute('datetime', '2024-02-29');
			expect(screen.getByText(language === 'de' ? '95,50 EUR' : '95.50 EUR')).toBeVisible();
			expect(screen.getByRole('status')).toBe(status);
			expect(screen.getByText(voucher.sha256)).toBeVisible();
		}

		await rerender({ context: {
			...context, existing: [...context.existing, { kind: 'bill', invoiceNumber: 'INV-13' }],
		} });
		expect(screen.getByLabelText('Invoice number')).toHaveValue('INV-12');
		expect(screen.getByRole('button', { name: 'Preview voucher link' })).toBeEnabled();
	});

	it('discards edits on a direct identity switch within the same company and voucher version', async () => {
		const { rerender } = render(VendorBillsPanel, { props: { enabled: true, access, context } });
		await completeDraft();
		await fireEvent.change(screen.getByLabelText('Document type'), { target: { value: 'debitNote' } });
		await fireEvent.change(screen.getByLabelText('Original vendor bill'), { target: { value: 'INV-10' } });
		expect(screen.getByRole('button')).toBeEnabled();
		const identityId = 'U2';
		await rerender({ access: { ...access, identityId }, context: { ...context, identityId } });
		expect(screen.getByLabelText('Document type')).toHaveValue('bill');
		expect(screen.getByLabelText('Invoice number')).toHaveValue('');
		expect(screen.getByLabelText('Issue date')).toHaveValue('');
		expect(screen.getByLabelText('Amount (EUR)')).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
		await fireEvent.change(screen.getByLabelText('Document type'), { target: { value: 'debitNote' } });
		expect(screen.getByLabelText('Original vendor bill')).toHaveValue('');
	});

	it.each([
		{ reason: 'revoked', grant: { ...access, revoked: true } },
		{ reason: 'another active company', grant: { ...access, activeCompanyId: 'C2' } },
		{ reason: 'another identity', grant: { ...access, identityId: 'U2' } },
		{ reason: 'no live access', grant: null },
	])('shows only an opaque tombstone for a retained snapshot with $reason', async ({ grant }) => {
		const { rerender, container } = render(VendorBillsPanel, { props: { enabled: true, access, context } });
		await completeDraft();
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByText('INV-12')).toBeVisible();
		expect(screen.getByText(voucher.sha256)).toBeVisible();
		await rerender({ access: grant });
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		expect(container.innerHTML).not.toContain(voucher.sha256);
		expect(container.innerHTML).not.toMatch(/Example Trading|INV-1[02]|Version 82|95\.50|EUR|2024-02-29/);
		expect(container.querySelector('input, select, button, code, time')).toBeNull();
		await rerender({ access });
		expect(screen.getByLabelText('Invoice number')).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it('withdraws all metadata and actions when access or the digest is lost', async () => {
		const { rerender, container } = render(VendorBillsPanel, { props: { enabled: true, access, context } });
		await completeDraft();
		await fireEvent.click(screen.getByRole('button'));
		const status = screen.getByRole('status');
		for (const snapshot of [null, { ...context, voucher: null },
			{ ...context, voucher: { ...voucher, sha256: 'invalid' } }]) {
			await rerender({ context: snapshot });
			expect(status).toHaveTextContent('unavailable');
			expect(container.innerHTML).not.toContain(voucher.sha256);
			expect(container.innerHTML).not.toMatch(/Example Trading|INV-12|Version 82|invalid/);
			expect(screen.queryByRole('button')).toBeNull();
			expect(screen.queryByRole('textbox')).toBeNull();
		}
		await rerender({ context });
		expect(screen.getByLabelText('Invoice number')).toHaveValue('');
	});

	it.each([
		{ companyId: 'C2' }, { vendorId: 'V2' }, { voucher: { ...voucher, id: 83 } },
		{ voucher: { ...voucher, sha256: 'b'.repeat(64) } },
	])('never carries a preview to a changed scope or version %j', async change => {
		const { rerender } = render(VendorBillsPanel, { props: { enabled: true, access, context } });
		await completeDraft();
		await fireEvent.click(screen.getByRole('button'));
		const next = { ...context, ...change };
		await rerender({ access: { ...access, activeCompanyId: next.companyId }, context: next });
		expect(screen.getByLabelText('Invoice number')).toHaveValue('');
		expect(screen.getByRole('button')).toBeDisabled();
		expect(screen.queryByText('INV-12')).toBeNull();
	});
});
