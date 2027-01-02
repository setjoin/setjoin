import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import LotExpirySelector from './LotExpirySelector.svelte';
import type { TrackedStock } from './lotExpiry';

const scope = { companyId: 'company-a', identityId: 'picker-a' };
const session = { activeCompanyId: scope.companyId, identityId: scope.identityId };
const access = { ...session, enabled: true };
const lot: TrackedStock = {
	...scope, revoked: false, tracking: 'lot', number: 'L-1', available: 4, expiresOn: '2028-02-29',
};
const serial: TrackedStock = { ...lot, tracking: 'serial', number: 'S-2', available: 1, expiresOn: '2028-03-01' };
const expired = { ...lot, number: 'L-0', expiresOn: '2028-02-28' };
const stock = [serial, expired, lot];
const network = vi.fn();

beforeEach(() => {
	vi.stubGlobal('fetch', network.mockClear());
	vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
	vi.setSystemTime(Date.parse('2028-02-29T23:59:59.999Z'));
});

afterEach(() => {
	cleanup();
	vi.useRealTimers();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(network).not.toHaveBeenCalled();
});

describe('LotExpirySelector', () => {
	it('omits stock and controls by default and clears the selection on revocation', async () => {
		const onPick = vi.fn();
		const { container, rerender } = render(LotExpirySelector, { ...session, stock, onPick });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		await rerender({ enabled: true });
		await fireEvent.click(screen.getByRole('button', { name: 'Select Serial number S-2' }));
		expect(screen.getByRole('status')).toHaveTextContent('Selected for picking');
		await rerender({ enabled: false });
		expect(container.textContent).toBe('');
		await rerender({ enabled: true });
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*L-1/);
		expect(onPick).toHaveBeenCalledTimes(1);
	});

	it('requires both a valid active company and a signed-in identity even when enabled', async () => {
		const { container, rerender } = render(LotExpirySelector, { enabled: true, stock });
		expect(container.textContent).toBe('');
		for (const missing of [null, '', ' ', ' padded ']) {
			await rerender({ ...session, activeCompanyId: missing });
			expect(screen.queryByRole('region')).toBeNull();
			await rerender({ ...session, identityId: missing });
			expect(screen.queryByRole('region')).toBeNull();
		}
		await rerender(session);
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*L-1/);
	});

	it.each([
		{ field: 'company', change: { activeCompanyId: 'company-b' }, record: { companyId: 'company-b' } },
		{ field: 'identity', change: { identityId: 'picker-b' }, record: { identityId: 'picker-b' } },
	])('isolates retained stock and resets the pick across a $field switch', async ({ change, record }) => {
		const onPick = vi.fn();
		const other = { ...lot, ...record, number: 'L-9' };
		const { container, rerender } = render(LotExpirySelector, { ...access, stock: [...stock, other], onPick });
		expect(container.innerHTML).not.toContain('L-9');
		const button = screen.getByRole('button', { name: 'Select Serial number S-2' });
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-pressed', 'true');

		await rerender(change);
		expect(container.innerHTML).not.toMatch(/S-2|L-1|L-0/);
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*L-9/);
		expect(screen.getByRole('button')).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.click(button);
		await rerender(session);
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*L-1/);
		expect(screen.getByRole('button', { name: 'Select Serial number S-2' })).toHaveAttribute('aria-pressed', 'false');
		expect(onPick).toHaveBeenCalledTimes(1);
	});

	it.each([
		{ field: 'company', change: { activeCompanyId: 'company-b' }, record: { companyId: 'company-b' } },
		{ field: 'identity', change: { identityId: 'picker-b' }, record: { identityId: 'picker-b' } },
	])('retires a same-number control on a $field switch', async ({ change, record }) => {
		const onPick = vi.fn();
		const other = { ...lot, ...record };
		const { rerender } = render(LotExpirySelector, { ...access, stock: [lot, other], onPick });
		const previous = screen.getByRole('button', { name: 'Select Lot L-1' });
		await rerender(change);
		const current = screen.getByRole('button', { name: 'Select Lot L-1' });
		expect(previous).not.toBeInTheDocument();
		await fireEvent.click(previous);
		expect(onPick).not.toHaveBeenCalled();
		expect(current).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.click(current);
		expect(onPick).toHaveBeenCalledTimes(1);
		expect(onPick).toHaveBeenCalledWith(other);
	});

	it.each([
		{ field: 'number', replacement: { ...serial, number: 'S-3' }, name: 'Select Serial number S-3' },
		{ field: 'tracking', replacement: { ...serial, tracking: 'lot' as const }, name: 'Select Lot S-2' },
	])('never transfers a click or selection when a retained record changes $field', async ({ replacement, name }) => {
		const onPick = vi.fn();
		let current = serial;
		const retained = Object.freeze({
			...serial,
			get number() { return current.number; },
			get tracking() { return current.tracking; },
		});
		const { rerender } = render(LotExpirySelector, { ...access, stock: [retained], onPick });
		const previous = screen.getByRole('button', { name: 'Select Serial number S-2' });
		current = replacement;
		await fireEvent.click(previous);
		expect(onPick).not.toHaveBeenCalled();
		const button = screen.getByRole('button', { name });
		expect(button).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.click(button);
		expect(button).toHaveAttribute('aria-pressed', 'true');
		expect(onPick).toHaveBeenCalledTimes(1);
		expect(onPick).toHaveBeenCalledWith(replacement);

		current = serial;
		await rerender({ stock: [retained] });
		expect(screen.getByRole('button', { name: 'Select Serial number S-2' })).toHaveAttribute('aria-pressed', 'false');
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*S-2/);
		expect(onPick).toHaveBeenCalledTimes(1);
	});

	it('rechecks revocation on click before a retained row has been redrawn', async () => {
		const onPick = vi.fn();
		let revoked = false;
		const retained = Object.freeze({ ...lot, get revoked() { return revoked; } });
		const { rerender } = render(LotExpirySelector, { ...access, stock: [retained], onPick });
		const button = screen.getByRole('button');
		revoked = true;
		await fireEvent.click(button);
		expect(onPick).not.toHaveBeenCalled();
		await rerender({ stock: [retained] });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByText('Access revoked.')).toBeVisible();
	});

	it.each([lot, serial])('refuses a $tracking pick if an expired row now shares its number', async item => {
		const onPick = vi.fn();
		let number = 'OLD';
		const retained = Object.freeze({ ...item, expiresOn: expired.expiresOn, get number() { return number; } });
		render(LotExpirySelector, { ...access, stock: [retained, item], onPick });
		const name = item.tracking === 'lot' ? 'Select Lot L-1' : 'Select Serial number S-2';
		const button = screen.getByRole('button', { name });
		expect(button).toBeEnabled();

		number = item.number;
		await fireEvent.click(button);
		expect(onPick).not.toHaveBeenCalled();
		expect(screen.getByRole('status')).toHaveTextContent('unique');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('rechecks a retained lot when reservations consume its last units before a pick', async () => {
		const onPick = vi.fn();
		let reserved = 0;
		const retained = Object.freeze({ ...lot, get available() { return lot.available - reserved; } });
		const { rerender } = render(LotExpirySelector, { ...access, stock: [retained, serial], onPick });
		const button = screen.getByRole('button', { name: 'Select Lot L-1' });
		expect(button).toHaveAccessibleDescription(/Available 4/);

		reserved = 4;
		await fireEvent.click(button);
		expect(onPick).not.toHaveBeenCalled();
		expect(button).toBeDisabled();
		expect(button).toHaveAccessibleDescription(/Available 0.*Out of stock/);
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*S-2/);

		reserved = 1;
		await rerender({ stock: [serial, retained] });
		expect(button).toBeEnabled();
		expect(button).toHaveAccessibleDescription(/Available 3/);
		await fireEvent.click(button);
		expect(onPick).toHaveBeenCalledTimes(1);
		expect(onPick).toHaveBeenCalledWith(retained);
		expect(button).toHaveAttribute('aria-pressed', 'true');
	});

	it('replaces revoked stock with opaque tombstones and never restores the old pick', async () => {
		const onPick = vi.fn();
		const privateLot = { ...lot, number: 'L-789', available: 9182.5 };
		const { container, rerender } = render(LotExpirySelector, { ...access, stock: [privateLot, serial], onPick });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Select Lot L-789' });
		await fireEvent.click(button);
		expect(status).toHaveTextContent(/Selected for picking.*L-789/);
		const revoked = { ...privateLot, revoked: true } as const;
		await rerender({ stock: [revoked, serial] });
		expect(container.innerHTML).not.toMatch(/L-789|9,?182|2028-02-29|February 29/);
		expect(screen.getByText('Access revoked.').tagName).toBe('LI');
		expect(status).toHaveTextContent(/Recommended.*S-2/);
		expect(screen.getByRole('button')).toHaveAccessibleName('Select Serial number S-2');
		await fireEvent.click(button);
		await rerender({ stock: [revoked, { ...serial, revoked: true }] });
		expect(screen.getAllByText('Access revoked.')).toHaveLength(2);
		expect(screen.queryByRole('button')).toBeNull();
		expect(container.innerHTML).not.toMatch(/L-789|S-2|Serial number|2028/);
		expect(status).toHaveTextContent('No stock is eligible');
		await rerender({ stock: [privateLot, serial] });
		expect(status).toHaveTextContent(/Recommended.*L-789/);
		expect(screen.getByRole('button', { name: 'Select Lot L-789' })).toHaveAttribute('aria-pressed', 'false');
		expect(onPick).toHaveBeenCalledTimes(1);
	});

	it('recommends FEFO, blocks expired stock and announces explicit picks in place', async () => {
		const onPick = vi.fn();
		render(LotExpirySelector, { ...access, stock, onPick });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent(/Recommended.*Lot L-1.*February 29, 2028/);
		const [first, second, last] = screen.getAllByRole('button');
		expect(first).toHaveAccessibleName('Select Lot L-1');
		expect(second).toHaveAccessibleName('Select Serial number S-2');
		expect(last).toHaveAccessibleName('Select Lot L-0');
		expect(last).toHaveAccessibleDescription(/February 28, 2028.*Expired/);
		expect(last).toBeDisabled();
		expect(screen.getByText('Expired')).toBeVisible();
		await fireEvent.click(last);
		expect(onPick).not.toHaveBeenCalled();

		await fireEvent.click(second);
		expect(onPick).toHaveBeenCalledWith(serial);
		expect(second).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(/Selected for picking.*S-2/);
		await fireEvent.click(second);
		expect(onPick).toHaveBeenCalledTimes(1);
		await fireEvent.click(first);
		expect(onPick).toHaveBeenLastCalledWith(lot);
		expect(second).toHaveAttribute('aria-pressed', 'false');
		expect(status).toHaveTextContent(/Selected for picking.*L-1/);
	});

	it('updates the same status for empty, ambiguous and entirely blocked stock', async () => {
		const onPick = vi.fn();
		const { rerender } = render(LotExpirySelector, { ...access, onPick });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('No stock to display');
		await rerender({ stock: [serial, serial] });
		expect(status).toHaveTextContent('unique');
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ stock: [
			expired, { ...lot, expiresOn: '2028-02-30' }, { ...serial, available: 2 },
			{ ...lot, number: 'L-3', available: 0 },
		] });
		expect(status).toHaveTextContent('No stock is eligible');
		for (const reason of ['Expired', 'Invalid expiry date', 'Invalid quantity', 'Out of stock']) {
			expect(screen.getByText(reason)).toBeVisible();
		}
		for (const button of screen.getAllByRole('button')) {
			expect(button).toBeDisabled();
			await fireEvent.click(button);
		}
		expect(onPick).not.toHaveBeenCalled();
	});

	it('switches the selected item, date and action copy between locales without remounting', async () => {
		render(LotExpirySelector, { ...access, stock: [...stock, { ...scope, revoked: true }] });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Select Lot L-1' });
		await fireEvent.click(button);
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveAttribute('aria-label', 'Lot and serial selection');
		expect(region).not.toHaveAttribute('aria-labelledby');
		const card = region.firstElementChild;
		expect(card).toHaveClass('card');
		expect(card).toContainElement(screen.getByRole('heading', { name: 'Lot and serial selection' }));
		expect(card).toContainElement(status);
		expect(card).toContainElement(button);
		expect(screen.getByText('Access revoked.')).toBeVisible();
		expect(status).toHaveTextContent('February 29, 2028');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAttribute('aria-label', '选择批次或序列号');
		expect(screen.getByText('访问权限已撤销。')).toBeVisible();
		expect(region).toHaveTextContent('请您');
		expect(status).toHaveTextContent(/已选定.*批号 L-1.*2028年2月29日/);
		expect(button).toHaveAccessibleName('选择 批号 L-1');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAttribute('aria-label', 'Chargen und Seriennummern auswählen');
		expect(screen.getByText('Zugriff entzogen.')).toBeVisible();
		expect(region).toHaveTextContent('Kommissionieren Sie');
		expect(status).toHaveTextContent(/ausgewählt.*Charge L-1.*29\. Februar 2028/);
		expect(button).toHaveAccessibleName('Auswählen Charge L-1');
		expect(button).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('withdraws a selection at UTC midnight and recommends the next eligible item', async () => {
		const onPick = vi.fn();
		render(LotExpirySelector, { ...access, stock, onPick });
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Select Lot L-1' });
		await fireEvent.click(button);
		expect(status).toHaveTextContent(/Selected for picking.*L-1/);
		await vi.advanceTimersByTimeAsync(1);
		await tick();
		expect(button).toBeDisabled();
		expect(button).toHaveAttribute('aria-pressed', 'false');
		expect(status).toHaveTextContent(/Recommended.*S-2/);
		expect(onPick).toHaveBeenCalledTimes(1);
	});

	it('breaks FEFO ties by tracking type and never substitutes the next pick on a stale click', async () => {
		const onPick = vi.fn();
		const tied = { ...serial, number: lot.number, expiresOn: lot.expiresOn };
		const next = { ...lot, number: 'A', expiresOn: serial.expiresOn };
		render(LotExpirySelector, { ...access, stock: [next, tied, lot], onPick });
		const [first, second, third] = screen.getAllByRole('button');
		expect(first).toHaveAccessibleName('Select Lot L-1');
		expect(second).toHaveAccessibleName('Select Serial number L-1');
		expect(second).toBeEnabled();
		expect(third).toHaveAccessibleName('Select Lot A');
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*Lot L-1/);

		vi.setSystemTime(Date.parse('2028-03-01T00:00:00Z'));
		await fireEvent.click(second);
		expect(onPick).not.toHaveBeenCalled();
		expect(first).toBeDisabled();
		expect(second).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent(/Recommended.*Lot A/);
		expect(third).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.click(third);
		expect(onPick).toHaveBeenCalledTimes(1);
		expect(onPick).toHaveBeenCalledWith(next);
	});

	it('rechecks expiry on click even when the midnight timer has not fired', async () => {
		const onPick = vi.fn();
		render(LotExpirySelector, { ...access, stock: [lot], onPick });
		const button = screen.getByRole('button');
		expect(button).toBeEnabled();
		vi.setSystemTime(Date.parse('2028-03-01T00:00:00Z'));
		await fireEvent.click(button);
		expect(onPick).not.toHaveBeenCalled();
		expect(button).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('No stock is eligible');
	});
});
