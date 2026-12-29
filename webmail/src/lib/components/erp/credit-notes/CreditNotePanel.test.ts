import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import CreditNotePanel from './CreditNotePanel.svelte';
import type { CreditNote, OriginalInvoice } from './reconciliation';

const session = { tenantId: 'acme', activeCompanyId: 'north', identityId: 'user-a' };
const invoice: OriginalInvoice = {
	id: 'INV-42', tenantId: 'acme', companyId: 'north', identityId: 'user-a', currency: 'EUR', issuedOn: '2026-01-02',
	totalMinor: 12_000n, appliedMinor: 8_875n
};
const creditNote: CreditNote = {
	id: 'CN-17', tenantId: 'acme', companyId: 'north', identityId: 'user-a', currency: 'EUR', originalInvoiceId: invoice.id,
	amountMinor: 6_000n, refundedMinor: 2_000n, receiptStatus: 'pending'
};
const props = { enabled: true, session, invoice, creditNote };
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

function enter(value: string) {
	return fireEvent.input(screen.getByRole('textbox'), { target: { value } });
}

function expectUnavailable() {
	const panel = screen.getByRole('region', { name: 'Credit note reconciliation' });
	expect(screen.getByRole('status')).toHaveTextContent('unavailable');
	expect(screen.queryByRole('textbox')).toBeNull();
	expect(screen.queryByRole('button')).toBeNull();
	expect(panel).not.toHaveTextContent(/INV-42|CN-17|Pending|PdfSet|EUR|Jan 2|Total refund/);
	expect(panel.querySelector('time')).toBeNull();
}

async function startDraft() {
	await enter('12.50');
	await fireEvent.click(screen.getByRole('button', { name: 'Add to preview' }));
	await enter('3.25');
	expect(screen.getByRole('status')).toHaveTextContent(/Total refund in preview\s*EUR\s*12\.50/);
	expect(screen.getByRole('textbox')).toHaveValue('3.25');
}

function expectFreshDraft() {
	expect(screen.getByRole('textbox')).toHaveValue('');
	expect(screen.getByRole('status')).toHaveTextContent(/Maximum refund\s*EUR\s*31\.25/);
	expect(screen.getByRole('status')).not.toHaveTextContent('Total refund in preview');
	expect(screen.getByRole('button', { name: 'Reset preview' })).toBeDisabled();
}

describe('CreditNotePanel', () => {
	it('renders nothing by default and discards the preview when access is removed', async () => {
		const view = render(CreditNotePanel, { session, invoice, creditNote });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender(props);
		await startDraft();
		await view.rerender({ ...props, enabled: false });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender(props);
		expectFreshDraft();
	});

	it('requires an authenticated session even when both records agree and capability is enabled', async () => {
		const view = render(CreditNotePanel, { enabled: true, invoice, creditNote });
		expectUnavailable();
		for (const scope of [
			{ ...session, tenantId: 'other' }, { ...session, activeCompanyId: '' }, { ...session, identityId: ' ' }
		]) {
			await view.rerender({ ...props, session: scope });
			expectUnavailable();
		}
	});

	it.each([
		['active company', { ...session, activeCompanyId: 'south' }],
		['identity', { ...session, identityId: 'user-b' }]
	] as const)('conceals stale records and clears the draft on an enabled %s switch', async (_, next) => {
		const view = render(CreditNotePanel, { ...props });
		await startDraft();
		await view.rerender({ ...props, session: next });
		expectUnavailable();
		await view.rerender(props);
		expectFreshDraft();

		// A replacement snapshot may arrive in the same update, with identical document IDs.
		await startDraft();
		const scope = { companyId: next.activeCompanyId, identityId: next.identityId };
		await view.rerender({
			...props, session: next, invoice: { ...invoice, ...scope }, creditNote: { ...creditNote, ...scope }
		});
		expectFreshDraft();
	});

	it('conceals revoked or malformed snapshots and never restores an old draft', async () => {
		const view = render(CreditNotePanel, { ...props });
		for (const change of [
			{ session: { revoked: true } },
			{ invoice: { revoked: true } },
			{ creditNote: { ...creditNote, revoked: true } },
			{ creditNote: { ...creditNote, receiptStatus: 'revoked' } },
			{ session: { ...session, revoked: null as unknown as false } },
			{ creditNote: { ...creditNote, receiptStatus: 'unknown' as CreditNote['receiptStatus'] } }
		] as const) {
			await startDraft();
			await view.rerender({ ...props, ...change });
			expectUnavailable();
			await view.rerender(props);
			expectFreshDraft();
		}
	});

	it('formats and accumulates exact cents even when whole currency units exceed safe integers', async () => {
		const totalMinor = 900_719_925_474_099_305n;
		render(CreditNotePanel, {
			...props,
			invoice: { ...invoice, totalMinor, appliedMinor: 0n },
			creditNote: { ...creditNote, amountMinor: totalMinor, refundedMinor: 0n }
		});
		const status = screen.getByRole('status');
		const add = screen.getByRole('button', { name: 'Add to preview' });
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*9,007,199,254,740,993\.05/);
		await enter('9007199254740993.06');
		expect(status).toHaveTextContent('exceeds the available balance');
		expect(add).toBeDisabled();
		await enter('9007199254740993.04');
		await fireEvent.click(add);
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*0\.01/);
		expect(status).toHaveTextContent(/Total refund in preview\s*EUR\s*9,007,199,254,740,993\.04/);
		await enter('0.01');
		await fireEvent.click(add);
		expect(status).toHaveTextContent(/Total refund in preview\s*EUR\s*9,007,199,254,740,993\.05/);
		expect(screen.getByRole('textbox')).toBeDisabled();
	});

	it('announces errors, partial refunds, the exact cap and reset in one persistent status', async () => {
		render(CreditNotePanel, props);
		const status = screen.getByRole('status');
		const input = screen.getByRole('textbox', { name: 'Refund amount (EUR)' });
		const add = screen.getByRole('button', { name: 'Add to preview' });
		const reset = screen.getByRole('button', { name: 'Reset preview' });
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(input).toHaveAttribute('aria-describedby', status.id);
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*31\.25/);
		expect(add).toBeDisabled();
		expect(reset).toBeDisabled();
		expect(screen.getByText('INV-42')).toBeVisible();
		expect(screen.getByText('CN-17')).toBeVisible();
		expect(screen.getByText('Pending')).toBeVisible();

		await enter('10.001');
		expect(status).toHaveTextContent('up to two decimal places');
		expect(input).toHaveAttribute('aria-invalid', 'true');
		expect(add).toBeDisabled();
		await enter('10.01');
		expect(status).toHaveTextContent('You can add this refund');
		expect(add).toBeEnabled();
		await fireEvent.click(add);
		expect(input).toHaveValue('');
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*21\.24/);
		expect(status).toHaveTextContent(/Total refund in preview\s*EUR\s*10\.01/);
		expect(screen.getByText(/EUR\s*29\.99/)).toBeVisible();

		await enter('21.25');
		expect(status).toHaveTextContent('exceeds the available balance');
		expect(add).toBeDisabled();
		await fireEvent.click(add);
		expect(status).toHaveTextContent(/EUR\s*21\.24/);
		await enter('21.24');
		await fireEvent.click(add);
		expect(status).toHaveTextContent('No refundable balance remains.');
		expect(status).toHaveTextContent(/Total refund in preview\s*EUR\s*31\.25/);
		expect(input).toBeDisabled();
		expect(add).toBeDisabled();
		expect(screen.getByText('Pending')).toBeVisible();

		await fireEvent.click(reset);
		expect(input).toBeEnabled();
		expect(status).toHaveTextContent(/Maximum refund\s*EUR\s*31\.25/);
		expect(status).not.toHaveTextContent('Total refund in preview');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('switches language, UTC date, currency and receipt copy without losing the entry', async () => {
		render(CreditNotePanel, props);
		const panel = screen.getByRole('region', { name: 'Credit note reconciliation' });
		const status = screen.getByRole('status');
		const input = screen.getByRole('textbox');
		expect(panel).toHaveAttribute('lang', 'en');
		expect(screen.getByText('Jan 2, 2026')).toHaveAttribute('datetime', '2026-01-02');
		await enter('31,26');
		expect(status).toHaveTextContent('exceeds the available balance');

		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('heading', { name: '贷项通知单核销' })).toBeVisible();
		expect(screen.getByText('2026年1月2日')).toBeVisible();
		expect(screen.getByText('处理中')).toBeVisible();
		expect(status).toHaveTextContent('请您调低金额');
		expect(input).toHaveValue('31,26');

		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(screen.getByText('02.01.2026')).toBeVisible();
		expect(screen.getByText('Ausstehend')).toBeVisible();
		expect(status).toHaveTextContent('Bitte verringern Sie den Betrag');
		expect(status).toHaveTextContent(/31,25\s*EUR/);
		expect(screen.getByRole('textbox', { name: 'Erstattungsbetrag (EUR)' })).toBe(input);
		await enter('31,25');
		await fireEvent.click(screen.getByRole('button', { name: 'Zur Vorschau hinzufügen' }));
		expect(status).toHaveTextContent('Es steht kein Betrag mehr');
		setLocale('en');
		await tick();
		expect(status).toHaveTextContent('No refundable balance remains.');
	});

	it('updates PdfSet status only from the supplied note', async () => {
		const view = render(CreditNotePanel, { ...props });
		for (const [receiptStatus, label] of [
			['ready', 'Ready'], ['failed', 'Failed'], ['none', 'Not issued']
		] as const) {
			await view.rerender({ ...props, creditNote: { ...creditNote, receiptStatus } });
			expect(screen.getByText(label)).toBeVisible();
			expect(screen.getByText('PdfSet receipt')).toBeVisible();
			expect(screen.getByRole('status')).toHaveTextContent(/EUR\s*31\.25/);
		}
	});

	it('drops stale entries and conceals metadata for mismatched or revoked records', async () => {
		const view = render(CreditNotePanel, { ...props });
		await enter('20');
		await view.rerender({ ...props, invoice: { ...invoice, appliedMinor: 11_999n } });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent(/EUR\s*0\.01/);
		for (const changed of [{ ...creditNote, originalInvoiceId: 'INV-41' }, null]) {
			await view.rerender({ ...props, creditNote: changed });
			expectUnavailable();
		}
	});
});
