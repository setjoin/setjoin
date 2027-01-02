import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { locale, localeCode } from '$lib/i18n';
import CnEinvoiceBank from './CnEinvoiceBank.svelte';
import type { InvoicePreview, Snapshot } from './validator';

const scope = { tenantId: 'tenant', companyId: 'east', identityId: 'reviewer' };
const number = '00123456789012345678';
const checkedAtMs = Date.UTC(2026, 11, 31, 23, 47);
const snapshot = {
	kind: 'available', scope,
	originals: [
		{ number, vatRate: 9, redLetterStatus: 'eligible' },
		{ number: '00123456789012345679', vatRate: 0, redLetterStatus: 'pending' }
	],
	bank: { status: 'connected', checkedAtMs }
} satisfies Snapshot;
const props = { enabled: true, canPreview: true, scope, snapshot };
const status = () => screen.getByRole('status');
const field = (name: string) => screen.getByRole('combobox', { name });
const preview = () => screen.getByRole('button', { name: 'Preview details' });

async function choose(name: string, value: string) {
	await fireEvent.change(field(name), { target: { value } });
}

async function selectRed() {
	await choose('Document type', 'red');
	await choose('Original blue-letter invoice', number);
	await choose('Reason for correction', 'discount');
}

function expectCleanDraft() {
	expect(field('Document type')).toHaveValue('blue');
	expect(field('VAT rate')).toHaveValue('');
	expect(screen.getAllByRole('combobox')).toHaveLength(2);
	expect(status()).toHaveTextContent('Please select a VAT rate.');
	expect(preview()).toBeDisabled();
}

function expectTombstone() {
	expect(status()).toHaveTextContent(/^This preview is unavailable\.$/);
	expect(screen.queryByRole('heading')).toBeNull();
	expect(screen.queryByRole('combobox')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
	expect(document.body.innerHTML).not.toContain(number);
	expect(document.body).not.toHaveTextContent(/Connected|UTC|discount/i);
}

const network = vi.fn();
beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	locale.set('en');
});

afterEach(() => {
	locale.set('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('CN digital e-invoice and bank preview', () => {
	it('renders nothing by default and requires an explicit capability when enabled', async () => {
		const { container, rerender } = render(CnEinvoiceBank, { scope, snapshot });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true });
		expectTombstone();
		await rerender({ canPreview: true });
		expectCleanDraft();
		await choose('VAT rate', '13');
		await rerender({ enabled: false });
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expectCleanDraft();
	});

	it('announces a zero-rated blue preview and clears the selection on request', async () => {
		const onPreview = vi.fn<(value: InvoicePreview) => void>();
		render(CnEinvoiceBank, { ...props, onPreview });
		expectCleanDraft();
		expect(status()).toHaveAttribute('aria-live', 'polite');
		expect(within(field('VAT rate')).getAllByRole('option').map(option => option.textContent))
			.toEqual(['Please select', '13%', '9%', '6%', '0%']);
		await fireEvent.click(preview());
		expect(onPreview).not.toHaveBeenCalled();
		await choose('VAT rate', '0');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({ kind: 'blue', vatRate: 0 });
		expect(status()).toHaveTextContent('Preview ready · Blue-letter e-invoice · 0%');
		await fireEvent.click(screen.getByRole('button', { name: 'Clear' }));
		expectCleanDraft();
	});

	it('uses the original VAT and reason and blocks duplicate red-letter information', async () => {
		const onPreview = vi.fn<(value: InvoicePreview) => void>();
		render(CnEinvoiceBank, { ...props, onPreview });
		await choose('VAT rate', '13');
		await selectRed();
		expect(field('VAT rate')).toBeDisabled();
		expect(field('VAT rate')).toHaveValue('9');
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			kind: 'red', originalNumber: number, vatRate: 9, reason: 'discount'
		});
		expect(status()).toHaveTextContent(number);
		await choose('Original blue-letter invoice', snapshot.originals[1].number);
		expect(status()).toHaveTextContent('Awaiting confirmation');
		expect(field('Reason for correction')).toHaveValue('');
		expect(field('Reason for correction')).toBeDisabled();
		expect(field('VAT rate')).toHaveValue('0');
		expect(preview()).toBeDisabled();
		await choose('Document type', 'blue');
		expectCleanDraft();
	});

	it('shows an empty original list and a missing bank check without implying success', async () => {
		render(CnEinvoiceBank, {
			...props, snapshot: { ...snapshot, originals: [], bank: { status: 'error', checkedAtMs: null } }
		});
		await choose('Document type', 'red');
		expect(status()).toHaveTextContent('There are no original invoices to select.');
		expect(preview()).toBeDisabled();
		expect(screen.getByText('Connection failed')).toBeVisible();
		expect(screen.getByText('Check time unavailable')).toBeVisible();
	});

	it('keeps drafts across live language changes and formats the bank timestamp in UTC', async () => {
		render(CnEinvoiceBank, props);
		await selectRed();
		for (const [language, title, bank, vat, reason] of [
			['en', 'Digital e-invoice preview', 'Bank–enterprise direct connection', 'VAT rate', 'Sales discount'],
			['zh', '数电票预览', '银企直联', '增值税税率', '销售折让'],
			['de', 'Vorschau der digitalen E-Rechnung', 'Direktverbindung zur Bank', 'Umsatzsteuersatz', 'Preisnachlass']
		] as const) {
			locale.set(language);
			await tick();
			for (const name of [title, bank]) {
				const section = screen.getByRole('region', { name });
				expect(section).toHaveAttribute('lang', language);
				expect(within(section).getByRole('heading', { name })).toBeVisible();
			}
			expect(field(vat)).toHaveValue('9');
			expect(status()).toHaveTextContent(reason);
			const timestamp = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(checkedAtMs);
			expect(screen.getByText(/UTC/).textContent).toContain(`${timestamp} UTC`);
		}
	});

	it('keeps a draft on bank refresh and discards it if the original is withdrawn', async () => {
		const { rerender } = render(CnEinvoiceBank, props);
		await selectRed();
		await rerender({ snapshot: { ...snapshot, bank: { status: 'disconnected', checkedAtMs } } });
		expect(screen.getByText('Disconnected')).toBeVisible();
		expect(status()).toHaveTextContent(number);
		await rerender({ snapshot: { ...snapshot, originals: [] } });
		expectCleanDraft();
		expect(document.body.innerHTML).not.toContain(number);
	});

	it('keeps the pending preview locked when a bank refresh only reorders the originals', async () => {
		const response = Promise.withResolvers<void>();
		const onPreview = vi.fn(() => response.promise);
		const { rerender } = render(CnEinvoiceBank, { ...props, onPreview });
		await selectRed();
		await fireEvent.click(preview());

		const originals = [...snapshot.originals].reverse();
		await rerender({
			snapshot: { ...snapshot, originals, bank: { status: 'pending', checkedAtMs: null } }
		});
		expect(screen.getByText('Connection pending')).toBeVisible();
		expect(originals[0].number).toBe(snapshot.originals[1].number);
		expect(status()).toHaveTextContent('Preparing the preview');
		expect(field('Original blue-letter invoice')).toHaveValue(number);
		expect(field('Reason for correction')).toHaveValue('discount');
		expect(preview()).toBeDisabled();
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(1);

		response.resolve();
		await response.promise;
		await tick();
		expect(status()).toHaveTextContent('Preview ready · Red-letter information · 9%');
		expect(status()).toHaveTextContent(number);
		expect(status()).toHaveTextContent('Sales discount');

		await rerender({
			snapshot: { ...snapshot, originals: [{ ...originals[0], redLetterStatus: 'issued' }, originals[1]] }
		});
		expectCleanDraft();
	});

	it('replaces revoked and unauthorized projections with the same opaque tombstone', async () => {
		const { rerender } = render(CnEinvoiceBank, props);
		await selectRed();
		await rerender({ snapshot: { kind: 'revoked' } });
		expectTombstone();
		await rerender({ snapshot });
		expectCleanDraft();
		await selectRed();
		await rerender({ canPreview: false });
		expectTombstone();
		await rerender({ canPreview: true });
		expectCleanDraft();
	});

	it.each(['tenantId', 'companyId', 'identityId'] as const)('resets on an atomic %s switch', async key => {
		const { rerender } = render(CnEinvoiceBank, props);
		await selectRed();
		const next = { ...scope, [key]: 'other' };
		await rerender({ scope: next, snapshot: { ...snapshot, scope: next } });
		expectCleanDraft();
		await rerender({ snapshot });
		expectTombstone();
	});

	it('locks a pending preview and ignores a late response after switching companies', async () => {
		const response = Promise.withResolvers<void>();
		const onPreview = vi.fn(() => response.promise);
		const { rerender } = render(CnEinvoiceBank, { ...props, onPreview });
		await selectRed();
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent('Preparing the preview');
		expect(preview()).toBeDisabled();
		await fireEvent.click(preview());
		expect(onPreview).toHaveBeenCalledTimes(1);
		const next = { ...scope, companyId: 'west' };
		await rerender({ scope: next, snapshot: { ...snapshot, scope: next } });
		await choose('VAT rate', '6');
		response.resolve();
		await response.promise;
		await tick();
		expect(status()).toHaveTextContent(/^Blue-letter e-invoice · 6%$/);
	});

	it('keeps the draft for retry and never echoes a callback error', async () => {
		const onPreview = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('opaque detail')).mockResolvedValue(undefined);
		render(CnEinvoiceBank, { ...props, onPreview });
		await choose('VAT rate', '13');
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent('The preview failed.');
		expect(document.body).not.toHaveTextContent('opaque detail');
		await fireEvent.click(preview());
		expect(status()).toHaveTextContent('Preview ready');
	});
});
