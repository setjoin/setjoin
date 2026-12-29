import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { SvelteDate } from 'svelte/reactivity';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import VendorPaymentRunPreview from './VendorPaymentRunPreview.svelte';
import type { VendorPaymentAccess, VendorPaymentRun } from './vendorPaymentRun';

const access: VendorPaymentAccess = {
	activeCompanyId: 'company-1', identityId: 'viewer-1', capabilityVersion: 'v1',
	canViewPayments: true, revoked: false
};
const run: VendorPaymentRun = {
	companyId: 'company-1', identityId: 'viewer-1', capabilityVersion: 'v1', revoked: false,
	runId: 'RUN-42', paymentDate: '2028-03-01', currency: 'EUR',
	preparerId: 'user-1', releaserId: 'user-2', declaredTotalMinor: '900719925474099301',
	payments: [
		{ vendorName: 'Acorn', invoiceId: 'INV-1', amountMinor: '900719925474099300', currency: 'EUR' },
		{ vendorName: 'Oak', invoiceId: 'INV-2', amountMinor: '1', currency: 'EUR' }
	]
};
const active = { enabled: true, access, run };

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

function expectedDate() {
	return new Intl.DateTimeFormat(localeCode(), {
		timeZone: 'UTC', year: 'numeric', month: 'short', day: 'numeric'
	}).format(new SvelteDate('2028-03-01T00:00:00Z'));
}

function expectTombstone(container: Element, message = 'This item is unavailable.') {
	const region = screen.getByRole('region', { name: message });
	expect(region.firstElementChild).toHaveClass('card');
	expect(screen.getByRole('status')).toHaveTextContent(message);
	expect(container.textContent?.trim()).toBe(message);
	expect(container.innerHTML).not.toMatch(/RUN-42|INV-|Acorn|Oak|user-|company-|viewer-|2028|EUR|Check passed/);
	expect(screen.queryByRole('button')).toBeNull();
	expect(screen.queryByRole('table')).toBeNull();
}

describe('VendorPaymentRunPreview', () => {
	it('renders nothing by default and forgets the result when disabled', async () => {
		const view = render(VendorPaymentRunPreview, { access, run });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender(active);
		await fireEvent.click(screen.getByRole('button', { name: 'Check release' }));
		expect(screen.getByRole('status')).toHaveTextContent('Check passed');
		await view.rerender({ ...active, enabled: false });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender(active);
		expect(screen.getByRole('status')).toHaveTextContent('Please review');
	});

	it.each(['', ' ', '\u200B\u2060'])('denies missing access and matching blank scope %j', async blank => {
		const view = render(VendorPaymentRunPreview, { enabled: true, run });
		expectTombstone(view.container);
		await view.rerender({
			enabled: true, access: { ...access, activeCompanyId: blank }, run: { ...run, companyId: blank }
		});
		expectTombstone(view.container);
		for (const key of ['identityId', 'capabilityVersion'] as const) {
			await view.rerender({
				enabled: true, access: { ...access, [key]: blank }, run: { ...run, [key]: blank }
			});
			expectTombstone(view.container);
		}
	});

	it.each([
		{ change: 'revocation', next: { ...access, revoked: true } },
		{ change: 'company switch', next: { ...access, activeCompanyId: 'company-2' } },
		{ change: 'identity switch', next: { ...access, identityId: 'viewer-2' } },
		{ change: 'capability loss', next: { ...access, canViewPayments: false } },
		{ change: 'capability replacement', next: { ...access, capabilityVersion: 'v2' } },
		{ change: 'sign-out', next: null }
	])('replaces a checked stale run with an opaque tombstone on $change', async ({ next }) => {
		const view = render(VendorPaymentRunPreview, { ...active });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('Check passed');
		await view.rerender({ ...active, access: next });
		expectTombstone(view.container);
		const restored = { ...access, capabilityVersion: 'v3' };
		await view.rerender({ ...active, access: restored });
		expectTombstone(view.container);
		await view.rerender({
			enabled: true, access: restored, run: { ...run, capabilityVersion: restored.capabilityVersion }
		});
		expect(screen.getByRole('status')).toHaveTextContent('Please review');
	});

	it('accepts a metadata-free revocation and keeps the tombstone opaque across locales', async () => {
		const view = render(VendorPaymentRunPreview, { ...active });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('Check passed');
		const revoked = { ...run, revoked: true } as const;
		await view.rerender({ ...active, run: revoked });
		expectTombstone(view.container);
		await view.rerender({ ...active, run: { revoked: true } });
		expectTombstone(view.container);
		setLocale('zh');
		await tick();
		expectTombstone(view.container, '此项目不可用。');
		setLocale('de');
		await tick();
		expectTombstone(view.container, 'Dieser Eintrag ist nicht verfügbar.');
	});

	it('requires a fresh check even when the new scope has the same run ID and payments', async () => {
		const view = render(VendorPaymentRunPreview, { ...active });
		await fireEvent.click(screen.getByRole('button'));
		expect(screen.getByRole('status')).toHaveTextContent('Check passed');
		await view.rerender({
			enabled: true,
			access: { ...access, activeCompanyId: 'company-2' },
			run: { ...run, companyId: 'company-2' }
		});
		expect(screen.getByRole('status')).toHaveTextContent('Please review');
		expect(screen.getByRole('table')).toHaveTextContent('Acorn');
	});

	it('shows exact amounts and announces both blockers in the same live region', async () => {
		const view = render(VendorPaymentRunPreview, { ...active });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Please review');
		expect(screen.getByText('Preview only. This check cannot release payments.')).toBeVisible();
		const payments = screen.getByRole('region', { name: 'Vendor payments' });
		expect(payments).toHaveTextContent('Acorn');
		expect(payments).toHaveTextContent('INV-2');
		expect(payments).toHaveTextContent('EUR 9,007,199,254,740,993.00');
		expect(payments).toHaveTextContent('EUR 0.01');
		expect(screen.getAllByText('EUR 9,007,199,254,740,993.01')).toHaveLength(2);
		const button = screen.getByRole('button', { name: 'Check release' });
		expect(button).toHaveAttribute('type', 'button');
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Check passed');
		await view.rerender({
			...active,
			run: { ...run, releaserId: 'USER-1', declaredTotalMinor: '900719925474099300' }
		});
		expect(status).toHaveTextContent('Please review');
		await fireEvent.click(button);
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Release blocked');
		expect(status).toHaveTextContent('do not add up');
		expect(status).toHaveTextContent('preparer cannot release');
		expect(status).not.toHaveTextContent('Check passed');
	});

	it('updates the checked result, date and table in place across EN, ZH and DE', async () => {
		render(VendorPaymentRunPreview, {
			...active, run: { ...run, releaserId: run.preparerId }
		});
		const region = screen.getByRole('region', { name: 'Vendor payment run' });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		expect(region.tagName).toBe('SECTION');
		expect(region).toHaveAttribute('aria-label', 'Vendor payment run');
		expect(region.firstElementChild).toHaveClass('card');
		expect(region.firstElementChild).toContainElement(button);
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByText(expectedDate())).toHaveAttribute('datetime', run.paymentDate);
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Please select a different releaser');

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAttribute('aria-label', '供应商批量付款');
		expect(screen.getByRole('columnheader', { name: '供应商' })).toBeVisible();
		expect(screen.getByText(expectedDate())).toBeVisible();
		expect(button).toHaveAccessibleName('检查放行条件');
		expect(status).toHaveTextContent('请您另选放行人');

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAttribute('aria-label', 'Zahlungslauf für Lieferanten');
		expect(screen.getByRole('columnheader', { name: 'Lieferant' })).toBeVisible();
		expect(screen.getByText(expectedDate())).toBeVisible();
		expect(screen.getAllByText('9.007.199.254.740.993,01 EUR')).toHaveLength(2);
		expect(button).toHaveAccessibleName('Freigabe prüfen');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Bitte wählen Sie eine andere Person');
	});

	it.each([
		['JPY', 'JPY 123'],
		['KWD', 'KWD 0.123']
	])('uses the minor unit for %s', (currency, formatted) => {
		render(VendorPaymentRunPreview, { ...active, run: {
			...run, currency, declaredTotalMinor: '123',
			payments: [{ ...run.payments[0], currency, amountMinor: '123' }]
		} });
		expect(screen.getByRole('table')).toHaveTextContent(formatted);
	});

	it('withdraws details and the check action for empty or invalid snapshots', async () => {
		const view = render(VendorPaymentRunPreview, { ...active });
		const status = screen.getByRole('status');
		await view.rerender({ ...active, run: { ...run, payments: [] } });
		expect(status).toHaveTextContent('This run contains no payments');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ ...active, run: null });
		expect(status).toHaveTextContent('Release blocked');
		expect(screen.queryByText(run.runId)).toBeNull();
	});
});
