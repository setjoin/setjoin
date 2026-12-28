import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import PurchaseOrderBudget from './PurchaseOrderBudget.svelte';
import type { PurchaseOrderPolicy } from './purchaseOrder';

const policy: PurchaseOrderPolicy = {
	requesterUserId: 7,
	asOfMs: Date.UTC(2026, 11, 31, 23, 55),
	budgetCapMinor: 125_000,
	currency: 'EUR',
	tiers: [
		{ upToMinor: 50_000, approverUserId: 8, approverName: 'Morgan' },
		{ upToMinor: 125_000, approverUserId: 9, approverName: 'Lin' }
	]
};

const network = vi.fn<typeof fetch>();

beforeEach(() => {
	vi.stubGlobal('fetch', network.mockClear());
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('purchase order budget preview', () => {
	it('renders nothing by default and discards the draft when access is withdrawn', async () => {
		const { container, rerender } = render(PurchaseOrderBudget, { props: { policy } });
		expect(container).toBeEmptyDOMElement();
		await rerender({ enabled: true });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '20' } });
		expect(screen.getByRole('status')).toHaveTextContent('Morgan');
		await rerender({ enabled: false });
		expect(container).toBeEmptyDOMElement();
		await rerender({ enabled: true });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('Please enter');
	});

	it('announces the selected reviewer, exact cap and blocking errors in one live region', async () => {
		render(PurchaseOrderBudget, { props: { enabled: true, policy } });
		const input = screen.getByRole('textbox', { name: 'Order total (EUR)' });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(input).toHaveAttribute('aria-describedby', status.id);
		expect(screen.getByRole('list', { name: 'Review levels in Approvals' })).toBeVisible();
		expect(screen.getByText(/Preview only/)).toBeVisible();

		await fireEvent.input(input, { target: { value: '500' } });
		expect(status).toHaveTextContent(/Morgan.*750\.00/);
		expect(screen.getByRole('listitem', { current: 'step' })).toHaveTextContent('Morgan');

		await fireEvent.input(input, { target: { value: '500.01' } });
		expect(status).toHaveTextContent(/Lin.*749\.99/);
		expect(screen.getByRole('listitem', { current: 'step' })).toHaveTextContent('Lin');

		await fireEvent.input(input, { target: { value: '1250' } });
		expect(status).toHaveTextContent(/Lin.*EUR 0\.00/);
		await fireEvent.input(input, { target: { value: '1250.01' } });
		expect(status).toHaveTextContent(/exceeds the budget cap by EUR 0\.01/);
		expect(input).toBeInvalid();
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();

		await fireEvent.input(input, { target: { value: '1.999' } });
		expect(status).toHaveTextContent('two decimal places');
		await fireEvent.input(input, { target: { value: '10' } });
		expect(input).toBeValid();
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('Morgan');
	});

	it('excludes the requester and clears stale routes on policy withdrawal', async () => {
		const { rerender } = render(PurchaseOrderBudget, {
			props: { enabled: true, policy: { ...policy, requesterUserId: 9 }, initialTotal: '600' }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('The requester cannot approve this order');
		expect(screen.queryByText('Lin')).toBeNull();
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '10' } });
		expect(status).toHaveTextContent('Morgan');
		await rerender({ policy: null });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('unavailable');
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.queryByText(/Morgan/)).toBeNull();
	});

	it('switches copy, UTC dates and amounts in place without reinterpreting a decimal comma', async () => {
		render(PurchaseOrderBudget, { props: { enabled: true, policy } });
		const region = screen.getByRole('region', { name: 'Purchase order budget' });
		const status = screen.getByRole('status');
		const input = screen.getByRole('textbox');
		await fireEvent.input(input, { target: { value: '1250,01' } });

		for (const [language, title, label, message] of [
			['en', 'Purchase order budget', 'Order total', /0\.01.*Please reduce/],
			['zh', '采购订单预算', '订单总额', /0\.01。请您降低/],
			['de', 'Budget für die Bestellung', 'Bestellsumme', /0,01.*Bitte reduzieren Sie/]
		] as const) {
			setLocale(language);
			await tick();
			expect(screen.getByRole('region', { name: title })).toBe(region);
			expect(region).toHaveAttribute('lang', language);
			expect(screen.getByRole('textbox', { name: `${label} (EUR)` })).toBe(input);
			expect(input).toHaveValue('1250,01');
			expect(screen.getByRole('status')).toBe(status);
			expect(status).toHaveTextContent(message);
			const date = new Intl.DateTimeFormat(localeCode(), {
				timeZone: 'UTC', dateStyle: 'medium', timeStyle: 'short', hourCycle: 'h23'
			}).format(policy.asOfMs);
			expect(screen.getByText(`${date} UTC`)).toBeVisible();
		}
	});
});
