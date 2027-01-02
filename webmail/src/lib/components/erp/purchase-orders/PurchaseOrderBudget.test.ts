import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import PurchaseOrderBudget from './PurchaseOrderBudget.svelte';
import type { PurchaseOrderPolicy } from './purchaseOrder';

const context = { enabled: true, activeCompanyId: 'company-a', authenticatedUserId: 7, revoked: false };
const policy: PurchaseOrderPolicy = {
	companyId: 'company-a',
	requesterUserId: 7,
	asOfMs: Date.UTC(2026, 11, 31, 23, 55),
	budgetCapMinor: 125_000n,
	currency: 'EUR',
	tiers: [
		{ upToMinor: 50_000n, approverUserId: 8, approverName: 'Morgan' },
		{ upToMinor: 125_000n, approverUserId: 9, approverName: 'Lin' }
	]
};

const network = vi.fn<typeof fetch>();

function expectTombstone() {
	expect(screen.getByRole('status').textContent).toBe('This preview is unavailable.');
	expect(screen.queryByRole('textbox')).toBeNull();
	expect(screen.queryByRole('list')).toBeNull();
	expect(screen.queryByText(/Morgan|Lin|EUR|UTC|Budget cap/)).toBeNull();
}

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
		const { container, rerender } = render(PurchaseOrderBudget, {
			props: { ...context, enabled: undefined, policy, initialTotal: '600' }
		});
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('textbox')).toHaveValue('');
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '20' } });
		expect(screen.getByRole('status')).toHaveTextContent('Morgan');
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('Please enter');
	});

	it.each([
		['company switch', { activeCompanyId: 'company-b' }],
		['identity change', { authenticatedUserId: 11 }],
		['sign out', { authenticatedUserId: null }],
		['explicit revocation', { revoked: true }]
	] as const)('replaces a stale policy with an opaque tombstone on %s', async (_, change) => {
		const { rerender } = render(PurchaseOrderBudget, {
			props: { ...context, policy, initialTotal: '600' }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Lin');
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '20' } });
		expect(status).toHaveTextContent('Morgan');

		await rerender(change);
		expect(screen.getByRole('status')).toBe(status);
		expectTombstone();
		await rerender(context);
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(status).toHaveTextContent('Please enter');
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();
	});

	it('withdraws the preview and draft if a reviewer can reorder the balance text', async () => {
		const { rerender } = render(PurchaseOrderBudget, {
			props: { ...context, policy, initialTotal: '600' }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(/Lin.*650\.00/);
		await rerender({
			policy: { ...policy, tiers: [{ upToMinor: 125_000n, approverUserId: 9, approverName: 'Lin\u202e' }] }
		});
		expect(status).toHaveTextContent('The budget or approval rules are unavailable');
		expect(status.textContent).not.toMatch(/Lin|650\.00|\u202e/);
		expect(screen.queryByRole('textbox')).toBeNull();
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ policy });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(status).toHaveTextContent('Please enter');
	});

	it('keeps a cached policy hidden until every live access field is resolved', async () => {
		const { rerender } = render(PurchaseOrderBudget, { props: { enabled: true, policy } });
		expectTombstone();
		await rerender({ activeCompanyId: 'company-a' });
		expectTombstone();
		await rerender({ authenticatedUserId: 7 });
		expectTombstone();
		await rerender({ revoked: false });
		expect(screen.getByRole('textbox')).toHaveValue('');
	});

	it('refreshes the matrix and status together when an edit reads a newer policy', async () => {
		let reviewer = { approverUserId: 9, approverName: 'Lin' };
		const livePolicy = {
			...policy,
			get tiers() {
				return [{ upToMinor: 125_000n, ...reviewer }];
			}
		};
		render(PurchaseOrderBudget, {
			props: { ...context, policy: livePolicy, initialTotal: '600' }
		});
		expect(screen.getByRole('listitem', { current: 'step' })).toHaveTextContent('Lin');

		reviewer = { approverUserId: 8, approverName: 'Morgan' };
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '601' } });
		expect(screen.getByRole('status')).toHaveTextContent(/Morgan.*649\.00/);
		expect(screen.getByRole('listitem', { current: 'step' })).toHaveTextContent('Morgan');
		expect(screen.queryByText('Lin')).toBeNull();
	});

	it('preserves edits across equivalent policy refreshes and rechecks the current reviewer', async () => {
		const { rerender } = render(PurchaseOrderBudget, {
			props: { ...context, policy, initialTotal: '20' }
		});
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '500,01' } });
		await rerender({ policy: { ...policy, tiers: policy.tiers.map((tier) => ({ ...tier })) } });
		expect(screen.getByRole('textbox')).toHaveValue('500,01');
		expect(screen.getByRole('status')).toHaveTextContent(/Lin.*749\.99/);

		await rerender({
			policy: { ...policy, tiers: [{ upToMinor: 125_000n, approverUserId: 7, approverName: 'Pat' }] }
		});
		expect(screen.getByRole('textbox')).toHaveValue('500,01');
		expect(screen.getByRole('status')).toHaveTextContent('The requester cannot approve this order');
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();
	});

	it('clears edits even when a matching replacement policy arrives with the new context', async () => {
		const { rerender } = render(PurchaseOrderBudget, {
			props: { ...context, policy, initialTotal: '600' }
		});
		const nextCompany = { ...policy, companyId: 'company-b' };
		await rerender({ activeCompanyId: 'company-b', policy: nextCompany });
		expect(screen.getByRole('textbox')).toHaveValue('');
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '20' } });
		await rerender({ authenticatedUserId: 8, policy: { ...nextCompany, requesterUserId: 8 } });
		expect(screen.getByRole('textbox')).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('Please enter');
		expect(screen.queryByText(/Morgan/)).toBeNull();
	});

	it('clears the amount and reviewer when the policy currency changes in place', async () => {
		const currency = writable<PurchaseOrderPolicy['currency']>('EUR');
		const liveCurrency = fromStore(currency);
		const livePolicy = {
			...policy,
			get currency() {
				return liveCurrency.current;
			}
		};
		render(PurchaseOrderBudget, { props: { ...context, policy: livePolicy } });
		await fireEvent.input(screen.getByRole('textbox'), { target: { value: '600' } });
		expect(screen.getByRole('status')).toHaveTextContent(/Lin.*EUR 650\.00/);

		currency.set('USD');
		await tick();
		expect(screen.getByRole('textbox', { name: 'Order total (USD)' })).toHaveValue('');
		expect(screen.getByRole('status')).toHaveTextContent('Please enter');
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();
	});

	it('keeps separate amounts in an initial draft visibly invalid', () => {
		render(PurchaseOrderBudget, { props: { ...context, policy, initialTotal: '12\r\n34' } });
		const input = screen.getByRole('textbox');
		expect(input).toHaveValue('12 34');
		expect(input).toBeInvalid();
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();
	});

	it('prevents a multiline paste from joining digits and routing a different amount', async () => {
		render(PurchaseOrderBudget, { props: { ...context, policy, initialTotal: '100.5' } });
		const input = screen.getByRole<HTMLInputElement>('textbox');
		expect(screen.getByRole('status')).toHaveTextContent('Morgan');
		input.setSelectionRange(1, 3);
		const paste = Object.assign(new Event('paste', { bubbles: true, cancelable: true }), {
			clipboardData: { getData: () => '2\n34' }
		});
		await fireEvent(input, paste);
		expect(paste.defaultPrevented).toBe(true);
		expect(input).toHaveValue('12 34.5');
		expect(input.selectionStart).toBe(5);
		expect(input.selectionEnd).toBe(5);
		expect(input).toBeInvalid();
		expect(screen.getByRole('status')).toHaveTextContent('two decimal places');
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();
	});

	it.each(['6\n00', '6\r00', '6\r\n00'])('blocks a multiline drop of %j before digits can merge', async (text) => {
		render(PurchaseOrderBudget, { props: { ...context, policy, initialTotal: '100' } });
		const input = screen.getByRole('textbox');
		const drop = Object.assign(new Event('drop', { bubbles: true, cancelable: true }), {
			dataTransfer: { getData: (type: string) => type === 'text/plain' ? text : '' }
		});
		await fireEvent(input, drop);
		expect(drop.defaultPrevented).toBe(true);
		expect(input).toHaveValue('100');
		expect(screen.getByRole('listitem', { current: 'step' })).toHaveTextContent('Morgan');
	});

	it('leaves single-line drops to the browser', async () => {
		render(PurchaseOrderBudget, { props: { ...context, policy } });
		const drop = Object.assign(new Event('drop', { bubbles: true, cancelable: true }), {
			dataTransfer: { getData: () => '600.25' }
		});
		await fireEvent(screen.getByRole('textbox'), drop);
		expect(drop.defaultPrevented).toBe(false);
	});

	it('formats large caps and distinguishes adjacent tier and budget boundaries to the cent', async () => {
		const cap = 900_719_925_474_099_301n;
		render(PurchaseOrderBudget, {
			props: {
				...context,
				policy: {
					...policy, budgetCapMinor: cap,
					tiers: [
						{ upToMinor: cap - 1n, approverUserId: 8, approverName: 'Morgan' },
						{ upToMinor: cap, approverUserId: 9, approverName: 'Lin' }
					]
				}
			}
		});
		expect(screen.getByText('EUR 9,007,199,254,740,993.01')).toBeVisible();
		const input = screen.getByRole('textbox');
		const status = screen.getByRole('status');
		await fireEvent.input(input, { target: { value: '9007199254740993.00' } });
		expect(status).toHaveTextContent(/Morgan.*EUR 0\.01/);
		await fireEvent.input(input, { target: { value: '9007199254740993,01' } });
		expect(status).toHaveTextContent(/Lin.*EUR 0\.00/);
		await fireEvent.input(input, { target: { value: '9007199254740993.02' } });
		expect(status).toHaveTextContent(/exceeds the budget cap by EUR 0\.01/);
		expect(input).toBeInvalid();
	});

	it('announces the selected reviewer, exact cap and blocking errors in one live region', async () => {
		render(PurchaseOrderBudget, { props: { ...context, policy } });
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
			props: { ...context, authenticatedUserId: 9, policy: { ...policy, requesterUserId: 9 }, initialTotal: '600' }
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
		render(PurchaseOrderBudget, { props: { ...context, policy } });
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
