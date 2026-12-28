import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import VendorPaymentRunPreview from './VendorPaymentRunPreview.svelte';
import type { VendorPaymentRun } from './vendorPaymentRun';

const run: VendorPaymentRun = {
	runId: 'RUN-42', paymentDate: '2028-03-01', currency: 'EUR',
	preparerId: 'user-1', releaserId: 'user-2', declaredTotalMinor: '900719925474099301',
	payments: [
		{ vendorName: 'Acorn', invoiceId: 'INV-1', amountMinor: '900719925474099300', currency: 'EUR' },
		{ vendorName: 'Oak', invoiceId: 'INV-2', amountMinor: '1', currency: 'EUR' }
	]
};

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
	}).format(new Date('2028-03-01T00:00:00Z'));
}

describe('VendorPaymentRunPreview', () => {
	it('renders nothing by default and removes the checked run when access is withdrawn', async () => {
		const view = render(VendorPaymentRunPreview, { run });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true, run });
		await fireEvent.click(screen.getByRole('button', { name: 'Check release' }));
		expect(screen.getByRole('status')).toHaveTextContent('Check passed');
		await view.rerender({ enabled: false, run });
		expect(view.container.childElementCount).toBe(0);
		expect(view.container.textContent).toBe('');
		await view.rerender({ enabled: true, run });
		expect(screen.getByRole('status')).toHaveTextContent('Please review');
	});

	it('shows exact amounts and announces both blockers in the same live region', async () => {
		const view = render(VendorPaymentRunPreview, { enabled: true, run });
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
			enabled: true,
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
			enabled: true, run: { ...run, releaserId: run.preparerId }
		});
		const region = screen.getByRole('region', { name: 'Vendor payment run' });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button');
		expect(region).toHaveAttribute('lang', 'en');
		expect(screen.getByText(expectedDate())).toHaveAttribute('datetime', run.paymentDate);
		await fireEvent.click(button);
		expect(status).toHaveTextContent('Please select a different releaser');

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(screen.getByRole('columnheader', { name: '供应商' })).toBeVisible();
		expect(screen.getByText(expectedDate())).toBeVisible();
		expect(button).toHaveAccessibleName('检查放行条件');
		expect(status).toHaveTextContent('请您另选放行人');

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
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
		render(VendorPaymentRunPreview, { enabled: true, run: {
			...run, currency, declaredTotalMinor: '123',
			payments: [{ ...run.payments[0], currency, amountMinor: '123' }]
		} });
		expect(screen.getByRole('table')).toHaveTextContent(formatted);
	});

	it('withdraws details and the check action for empty or invalid snapshots', async () => {
		const view = render(VendorPaymentRunPreview, { enabled: true, run });
		const status = screen.getByRole('status');
		await view.rerender({ enabled: true, run: { ...run, payments: [] } });
		expect(status).toHaveTextContent('This run contains no payments');
		expect(screen.queryByRole('table')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await view.rerender({ enabled: true, run: null });
		expect(status).toHaveTextContent('Release blocked');
		expect(screen.queryByText(run.runId)).toBeNull();
	});
});
