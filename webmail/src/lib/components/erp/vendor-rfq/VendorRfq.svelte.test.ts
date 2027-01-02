import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import VendorRfq from './VendorRfq.svelte';
import { bid, catalog, scope, snapshot, vendor } from './vendorRfq.fixtures';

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
				bid: { ...bid, unitPriceMinor: 1n, validThrough: '2026-04-30' } }),
			vendor({ id: 'V-3', name: 'Lime', contact: 'Tan',
				bid: { ...bid, unitPriceMinor: 2n, complete: false } })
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
	it('renders nothing by default and retires all content when disabled', async () => {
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

	it('wraps the heading, live status and both tables in the localized section’s Card', () => {
		render(VendorRfq, props());
		const panel = region('Request for quotation');
		expect(panel.tagName).toBe('SECTION');
		expect(panel).toHaveAttribute('lang', 'en');
		const card = panel.firstElementChild;
		expect(card).toHaveClass('card');
		expect(card).toContainElement(screen.getByRole('heading', { level: 2, name: /RFQ-42/ }));
		expect(card).toContainElement(status());
		expect(card).toContainElement(region('Bid evaluation'));
		expect(card).toContainElement(region('Vendor directory and catalog prices'));
	});

	it('shows exact amounts for a current bid beyond the safe integer range', async () => {
		render(VendorRfq, { enabled: true, scope, snapshot: snapshot([vendor({
			catalog: { ...catalog, unitPriceMinor: 9_007_199_254_740_994n },
			bid: { ...bid, unitPriceMinor: 9_007_199_254_740_993n }
		})]) });
		const bids = region('Bid evaluation');
		expect(status()).toHaveTextContent('Bids available for review: 1.');
		expect(bids).toHaveTextContent('EUR 90,071,992,547,409.94');
		expect(bids).toHaveTextContent('EUR 90,071,992,547,409.93');
		expect(bids).toHaveTextContent('-EUR 0.01');
		expect(bids).toHaveTextContent('EUR 900,719,925,474,099.30');
		setLocale('de');
		await tick();
		expect(bids).toHaveTextContent('900.719.925.474.099,30 EUR');
	});

	it.each([
		{ currency: 'JPY', scale: 1n, unitEnd: ',001', totalEnd: ',010' },
		{ currency: 'EUR', scale: 100n, unitEnd: ',000.01', totalEnd: ',000.10' },
		{ currency: 'KWD', scale: 1000n, unitEnd: ',000.001', totalEnd: ',000.010' }
	])('keeps $currency minor units exact beyond the finite number range', ({ currency, scale, unitEnd, totalEnd }) => {
		const unitPriceMinor = 10n ** 309n * scale + 1n;
		const entry = vendor({ catalog: null, bid: { ...bid, currency, unitPriceMinor } });
		render(VendorRfq, { enabled: true, scope, snapshot: { ...snapshot([entry]), currency } });
		const bids = region('Bid evaluation');
		const groups = ',000'.repeat(102);
		expect(bids).toHaveTextContent(`${currency} 1${groups}${unitEnd}`);
		expect(bids).toHaveTextContent(`${currency} 10${groups}${totalEnd}`);
		expect(bids).not.toHaveTextContent('∞');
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

	it.each([
		{ term: 'Lee', change: { contact: undefined } },
		{ term: 'Atlas', change: { name: 'Birch' } }
	])('clears a removed search value ($term) even when the vendor ID stays the same', async ({ term, change }) => {
		const { rerender } = render(VendorRfq, { enabled: true, scope, snapshot: snapshot() });
		await fireEvent.input(search(), { target: { value: term } });
		expect(search()).toHaveValue(term);
		await rerender({ snapshot: snapshot([vendor(change)]) });
		expect(search()).toHaveValue('');
		expect(screen.getAllByText('V-1')).toHaveLength(2);
		expect(screen.queryByText(term)).toBeNull();
		expect(status()).toHaveTextContent('Vendors shown: 1 of 1.');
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

	it.each([
		{ companyId: 'company-b' }, { identityId: 'buyer-b' }, { capabilityId: 'review-b' }
	])('clears the filter on a direct authorized switch to %o with identical row IDs', async change => {
		const { rerender } = render(VendorRfq, { enabled: true, scope, snapshot: snapshot() });
		await fireEvent.input(search(), { target: { value: 'Lee' } });
		const next = { ...scope, ...change };
		await rerender({ scope: next, snapshot: { ...snapshot([vendor({
			...next, name: 'Birch', contact: 'Kim'
		})]), ...next } });
		expect(search()).toHaveValue('');
		expect(region('Bid evaluation')).toHaveTextContent('Birch');
		expect(region('Vendor directory and catalog prices')).not.toHaveTextContent(/Atlas|Lee/);
	});

	it.each([
		{ identityId: 'buyer-b' }, { capabilityId: 'review-b' },
		{ identityId: '' }, { capabilityId: ' ' }, { canReview: false }
	])('hides stale metadata and vendors on access change %o', async change => {
		const { container, rerender } = render(VendorRfq, props());
		await fireEvent.input(search(), { target: { value: 'Atlas' } });
		await rerender({ scope: { ...scope, ...change } });
		expect(status()).toHaveTextContent('The request is unavailable');
		expect(container.innerHTML).not.toMatch(/RFQ-42|P-12|Atlas|Lee|V-1|EUR/);
		expect(screen.queryByRole('searchbox')).toBeNull();
		await rerender({ scope, snapshot: snapshot([vendor(change)]) });
		expect(status()).toHaveTextContent('There are no vendors');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender(props());
		expect(search()).toHaveValue('');
	});

	it('replaces session and RFQ revocations with the same opaque localized tombstone', async () => {
		const { container, rerender } = render(VendorRfq, props());
		const live = status();
		for (const change of [
			{ scope: { ...scope, revoked: true } },
			{ snapshot: { ...snapshot(), revoked: true } },
			{ snapshot: { ...scope, revoked: true } as const }
		]) {
			await fireEvent.input(search(), { target: { value: 'Atlas' } });
			await rerender(change);
			expect(status()).toBe(live);
			expect(live).toHaveTextContent(/^Access has been revoked\.$/);
			expect(container.innerHTML).not.toMatch(/RFQ-42|P-12|Atlas|Lee|V-1|EUR|2026-05-01|buyer-a|review-a/);
			expect(screen.queryByRole('table')).toBeNull();
			expect(screen.queryByRole('searchbox')).toBeNull();
			await rerender(props());
			expect(search()).toHaveValue('');
		}
		await rerender({ scope: { ...scope, revoked: true } });
		setLocale('zh');
		await tick();
		expect(live).toHaveTextContent('访问权限已撤销。');
		setLocale('de');
		await tick();
		const panel = region('Angebotsanfrage');
		expect(live).toHaveTextContent(/^Der Zugriff wurde entzogen\.$/);
		expect(panel).not.toHaveTextContent('Bitte prüfen Sie jedes Angebot');
		await rerender(props());
		expect(panel).toHaveTextContent('Bitte prüfen Sie jedes Angebot. Der Zuschlag erfolgt nicht automatisch.');
		expect(panel).not.toHaveTextContent('Der Zugriff wurde entzogen.');
	});

	it('excludes revoked vendors from metadata, search and counts while retaining authorized bids', async () => {
		const { container, rerender } = render(VendorRfq, props());
		await fireEvent.input(search(), { target: { value: 'Lee' } });
		const revoked = vendor({ revoked: true, bid: { ...bid, unitPriceMinor: 9876n } });
		const visible = vendor({ id: 'V-2', name: 'Elm', contact: 'Wu' });
		await rerender({ snapshot: snapshot([revoked, visible]) });
		expect(search()).toHaveValue('');
		expect(status()).toHaveTextContent('Vendors shown: 1 of 1. Bids available for review: 1.');
		expect(status()).toHaveTextContent('Access has been revoked.');
		expect(container.innerHTML).not.toMatch(/Atlas|Lee|V-1|98\.76|987\.60/);
		expect(screen.getAllByText('Elm')).toHaveLength(2);
		await fireEvent.input(search(), { target: { value: 'Atlas' } });
		expect(status()).toHaveTextContent('No vendors match');
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ snapshot: snapshot([{ ...scope, revoked: true }]) });
		expect(status()).toHaveTextContent(/^Access has been revoked\.$/);
		expect(screen.queryByRole('searchbox')).toBeNull();
		expect(screen.queryByRole('table')).toBeNull();
		await rerender({ snapshot: snapshot([vendor(), revoked]) });
		expect(status()).toHaveTextContent('The request is unavailable');
		expect(container.innerHTML).not.toMatch(/RFQ-42|Atlas|Lee|V-1/);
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
