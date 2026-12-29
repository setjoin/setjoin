import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import GroupConsolidationPreview from './GroupConsolidationPreview.svelte';
import { copy } from './copy';
import { balance, scope, snapshot } from './fixtures';

const props = { enabled: true, scope, snapshot };
const network = vi.fn();

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
});

afterEach(() => {
	cleanup();
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('GroupConsolidationPreview', () => {
	it('renders nothing by default and withdraws the whole card when disabled', async () => {
		const { container, rerender } = render(GroupConsolidationPreview, { props: { scope, snapshot } });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('table')).toBeVisible();
		await rerender({ enabled: false });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('never shows protected data without the exact read-only grant and current scope', async () => {
		const { rerender, container } = render(GroupConsolidationPreview, {
			props: { ...props, scope: { ...scope, role: 'admin' } }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(copy.en.unavailable);
		expect(container).not.toHaveTextContent(balance.reference);
		for (const replacement of [
			{ ...scope, readOnly: false },
			{ ...scope, role: 'accountant' },
			{ ...scope, activeCompanyId: 'West' },
			{ ...scope, scopeKey: 'group-v2' },
			{ ...scope, tenantId: 'tenant-b' },
			{ ...scope, companyIds: ['North', 'West'] },
			null
		]) {
			await rerender({ scope });
			expect(status).toHaveTextContent(copy.en.matched);
			expect(screen.getByText(balance.reference)).toBeVisible();
			await rerender({ scope: replacement });
			expect(status).toHaveTextContent(copy.en.unavailable);
			expect(container).not.toHaveTextContent(/North|South|IC-101|EUR|2028/);
			expect(screen.queryByRole('table')).toBeNull();
		}
	});

	it.each([
		{
			reason: 'an out-of-scope counterparty',
			currency: snapshot.currency,
			balances: [balance, { ...balance, reference: 'IC-102', debtorId: 'East' }]
		},
		{ reason: 'a duplicate reference', currency: snapshot.currency, balances: [balance, balance] },
		{ reason: 'a currency without minor units', currency: 'XDR', balances: [{ ...balance, currency: 'XDR' }] }
	])('withdraws all balances when a replacement contains $reason', async ({ currency, balances }) => {
		const { rerender, container } = render(GroupConsolidationPreview, { props });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(copy.en.matched);
		await rerender({ snapshot: { ...snapshot, currency, balances } });
		expect(status).toHaveTextContent(copy.en.unavailable);
		expect(screen.queryByRole('table')).toBeNull();
		expect(container).not.toHaveTextContent(/North|South|East|IC-10|EUR|XDR|2028/);
	});

	it('announces review, corrections, empty results and withdrawal in the same live region', async () => {
		const { rerender } = render(GroupConsolidationPreview, { props });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('EUR 1,234.56');
		const other = { ...balance, reference: 'IC-102', receivableMinor: 100, payableMinor: 99 };
		await rerender({ snapshot: { ...snapshot, balances: [balance, other] } });
		expect(status).toHaveTextContent(copy.en.review);
		expect(status).toHaveTextContent('EUR 1,234.56');
		expect(within(screen.getByRole('row', { name: /IC-102/ })).getByText(copy.en.unmatched))
			.toBeVisible();
		await rerender({ snapshot: { ...snapshot, balances: [balance, { ...other, payableMinor: 100 }] } });
		expect(status).toHaveTextContent(copy.en.matched);
		expect(status).toHaveTextContent('EUR 1,235.56');
		await rerender({ snapshot: { ...snapshot, balances: [] } });
		expect(status).toHaveTextContent(copy.en.empty);
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ snapshot: null });
		expect(status).toHaveTextContent(copy.en.unavailable);
		expect(screen.getByRole('status')).toBe(status);
	});

	it('keeps the heading, table, date, money and live text localized in place', async () => {
		render(GroupConsolidationPreview, { props });
		const region = screen.getByRole('region', { name: copy.en.title });
		const status = within(region).getByRole('status');
		expect(region).toHaveAttribute('lang', 'en');
		expect(within(region).getByRole('heading', { name: copy.en.title })).toBeVisible();
		expect(status).toHaveTextContent('February 29, 2028');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('checkbox')).toBeNull();
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName(copy.zh.title);
		expect(within(region).getByRole('heading', { name: copy.zh.title })).toBeVisible();
		expect(region).toHaveTextContent('您');
		expect(status).toHaveTextContent('2028年2月29日');
		expect(status).toHaveTextContent(copy.zh.matched);
		expect(screen.getByRole('columnheader', { name: copy.zh.elimination })).toBeVisible();
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName(copy.de.title);
		expect(within(region).getByRole('heading', { name: copy.de.title })).toBeVisible();
		expect(region).toHaveTextContent('Sie');
		expect(status).toHaveTextContent('29. Februar 2028');
		expect(status).toHaveTextContent('1.234,56 EUR');
		expect(status).toHaveTextContent(copy.de.matched);
		expect(screen.getByRole('region', { name: copy.de.table })).toHaveAttribute('tabindex', '0');
		expect(screen.getByRole('columnheader', { name: copy.de.elimination })).toBeVisible();
	});

	it('keeps both matches visible and announces the exact total above the safe integer limit', () => {
		const max = Number.MAX_SAFE_INTEGER;
		const large = { ...balance, receivableMinor: max, payableMinor: max };
		const small = { ...balance, reference: 'IC-102', receivableMinor: 2, payableMinor: 2 };
		render(GroupConsolidationPreview, {
			props: { ...props, snapshot: { ...snapshot, balances: [large, small] } }
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(copy.en.matched);
		expect(status).toHaveTextContent('EUR 90,071,992,547,409.93');
		expect(screen.getByRole('row', { name: /IC-101/ })).toBeVisible();
		expect(screen.getByRole('row', { name: /IC-102/ })).toBeVisible();
	});

	it.each([
		['JPY', 1234, 'JPY 1,234'],
		['PKR', 1234, 'PKR 12.34'],
		['IQD', 1234, 'IQD 1.234'],
		['KWD', 1234, 'KWD 1.234'],
		['EUR', Number.MAX_SAFE_INTEGER, 'EUR 90,071,992,547,409.91']
	] as const)('preserves minor units in %s', (currency, minor, expected) => {
		const row = { ...balance, currency, receivableMinor: minor, payableMinor: minor };
		render(GroupConsolidationPreview, {
			props: { ...props, snapshot: { ...snapshot, currency, balances: [row] } }
		});
		expect(within(screen.getByRole('status')).getByText(expected)).toBeVisible();
		const rowView = within(screen.getByRole('row', { name: /IC-101/ }));
		expect(rowView.getAllByText(expected)).toHaveLength(3);
	});
});
