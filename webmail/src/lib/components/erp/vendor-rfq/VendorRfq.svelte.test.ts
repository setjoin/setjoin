import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import VendorRfq from './VendorRfq.svelte';
import { bid, scope, snapshot, vendor } from './vendorRfq.fixtures';

const network = vi.fn();
const status = () => screen.getByRole('status');
const region = (name: string) => screen.getByRole('region', { name });
const search = () => screen.getByRole('searchbox');

function props() {
	return {
		enabled: true,
		scope,
		snapshot: snapshot([
			vendor(),
			vendor({ id: 'V-2', name: 'Elm', contact: 'Wu',
				bid: { ...bid, unitPriceMinor: 1, validThrough: '2026-04-30' } }),
			vendor({ id: 'V-3', name: 'Lime', contact: 'Tan',
				bid: { ...bid, unitPriceMinor: 2, complete: false } })
		])
	};
}

beforeEach(() => {
	network.mockClear();
	vi.stubGlobal('fetch', network);
	setLocale('en');
});

afterEach(() => {
	setLocale('en');
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('VendorRfq', () => {
	it('renders nothing by default and retires all content on revocation', async () => {
		const { container, rerender } = render(VendorRfq, { scope, snapshot: snapshot() });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender(props());
		await fireEvent.input(search(), { target: { value: 'Atlas' } });
		await rerender({ ...props(), enabled: false });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('status')).toBeNull();
		await rerender(props());
		expect(search()).toHaveValue('');
	});

	it('shows catalog and bid amounts only where comparable and never offers an award', () => {
		render(VendorRfq, props());
		const directory = region('Vendor directory and catalog prices');
		expect(directory).toHaveAttribute('tabindex', '0');
		const atlas = within(directory).getByRole('row', { name: /Atlas/ });
		expect(atlas).toHaveTextContent('Lee');
		expect(atlas).toHaveTextContent('EUR 12.50');
		const bids = within(region('Bid evaluation'));
		const current = bids.getByRole('row', { name: /Atlas/ });
		expect(current).toHaveTextContent('EUR 12.50');
		expect(current).toHaveTextContent('EUR 11.99');
		expect(current).toHaveTextContent('-EUR 0.51');
		expect(current).toHaveTextContent('EUR 119.90');
		expect(current).toHaveTextContent('May 1, 2026');
		const stale = bids.getByRole('row', { name: /Elm/ });
		const incomplete = bids.getByRole('row', { name: /Lime/ });
		expect(stale).toHaveTextContent('Expired');
		expect(incomplete).toHaveTextContent('Incomplete or invalid');
		for (const row of [stale, incomplete]) {
			expect(within(row).getAllByRole('cell', { name: /EUR/ })).toHaveLength(1);
			expect(row).toHaveTextContent('EUR 12.50');
		}
		expect(screen.getByText(/No contract is awarded automatically/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('radio')).toBeNull();
	});

	it('filters both tables and announces results and expiry changes in the same live region', async () => {
		const { rerender } = render(VendorRfq, props());
		const live = status();
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveAttribute('aria-atomic', 'true');
		expect(live).toHaveTextContent('Vendors shown: 3 of 3. Bids available for review: 1.');
		await fireEvent.input(search(), { target: { value: ' wu ' } });
		expect(live).toHaveTextContent('Vendors shown: 1 of 3. Bids available for review: 0.');
		expect(screen.getAllByText('Elm')).toHaveLength(2);
		expect(screen.queryByText('Atlas')).toBeNull();
		await fireEvent.input(search(), { target: { value: 'unknown' } });
		expect(live).toHaveTextContent('No vendors match');
		expect(screen.queryByRole('table')).toBeNull();
		await fireEvent.input(search(), { target: { value: 'v-1' } });
		expect(live).toHaveTextContent('Bids available for review: 1.');
		await rerender({ ...props(), snapshot: { ...props().snapshot, asOf: '2026-05-02' } });
		expect(status()).toBe(live);
		expect(live).toHaveTextContent('Bids available for review: 0.');
		expect(region('Bid evaluation')).not.toHaveTextContent('EUR 119.90');
		expect(region('Bid evaluation')).toHaveTextContent('Expired');
	});

	it('changes language, dates, amounts and live feedback in place', async () => {
		render(VendorRfq, props());
		const panel = region('Request for quotation');
		const live = status();
		expect(panel).toHaveAttribute('lang', 'en');
		await fireEvent.input(search(), { target: { value: 'Atlas' } });
		setLocale('zh');
		await tick();
		expect(panel).toHaveAttribute('lang', 'zh');
		expect(panel).toHaveTextContent('请您逐一审核报价');
		expect(region('报价评估')).toHaveTextContent('2026年5月1日');
		expect(live).toHaveTextContent('可审核的报价有 1 份');
		setLocale('de');
		await tick();
		expect(panel).toHaveAttribute('lang', 'de');
		expect(panel).toHaveTextContent('Bitte prüfen Sie jedes Angebot');
		expect(region('Angebotsbewertung')).toHaveTextContent('119,90 EUR');
		expect(live).toHaveTextContent('Angebote zur Prüfung: 1.');
		expect(search()).toHaveValue('Atlas');
		expect(status()).toBe(live);
	});

	it('conceals foreign metadata, distinguishes empty results and clears the previous company filter', async () => {
		const { container, rerender } = render(VendorRfq, props());
		await fireEvent.input(search(), { target: { value: 'Atlas' } });
		const other = { ...scope, companyId: 'company-b' };
		await rerender({ ...props(), scope: other });
		expect(status()).toHaveTextContent('The request is unavailable');
		expect(container).not.toHaveTextContent(/RFQ-42|P-12|Atlas|Lee/);
		await rerender({ ...props(), scope: other, snapshot: { ...snapshot(), ...other } });
		expect(status()).toHaveTextContent('There are no vendors');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ ...props(), scope: other,
			snapshot: { ...snapshot([vendor({ ...other, name: 'Birch' })]), ...other } });
		expect(search()).toHaveValue('');
		expect(region('Bid evaluation')).toHaveTextContent('Birch');
	});
});
