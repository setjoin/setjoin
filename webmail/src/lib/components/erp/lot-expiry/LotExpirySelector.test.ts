import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { setLocale } from '$lib/i18n';
import LotExpirySelector from './LotExpirySelector.svelte';
import type { TrackedStock } from './lotExpiry';

const lot: TrackedStock = { tracking: 'lot', number: 'L-1', available: 4, expiresOn: '2028-02-29' };
const serial: TrackedStock = { tracking: 'serial', number: 'S-2', available: 1, expiresOn: '2028-03-01' };
const expired = { ...lot, number: 'L-0', expiresOn: '2028-02-28' };
const stock = [serial, expired, lot];
const network = vi.fn();

beforeEach(() => {
	vi.stubGlobal('fetch', network.mockClear());
	vi.useFakeTimers({ toFake: ['Date', 'setTimeout', 'clearTimeout'] });
	vi.setSystemTime(new Date('2028-02-29T23:59:59.999Z'));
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
		const { container, rerender } = render(LotExpirySelector, { stock, onPick });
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

	it('recommends FEFO, blocks expired stock and announces explicit picks in place', async () => {
		const onPick = vi.fn();
		render(LotExpirySelector, { enabled: true, stock, onPick });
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
		const { rerender } = render(LotExpirySelector, { enabled: true, onPick });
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
		render(LotExpirySelector, { enabled: true, stock });
		const region = screen.getByRole('region');
		const status = screen.getByRole('status');
		const button = screen.getByRole('button', { name: 'Select Lot L-1' });
		await fireEvent.click(button);
		expect(region).toHaveAttribute('lang', 'en');
		expect(status).toHaveTextContent('February 29, 2028');
		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveTextContent('请您');
		expect(status).toHaveTextContent(/已选定.*批号 L-1.*2028年2月29日/);
		expect(button).toHaveAccessibleName('选择 批号 L-1');
		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveTextContent('Kommissionieren Sie');
		expect(status).toHaveTextContent(/ausgewählt.*Charge L-1.*29\. Februar 2028/);
		expect(button).toHaveAccessibleName('Auswählen Charge L-1');
		expect(button).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByRole('status')).toBe(status);
	});

	it('withdraws a selection at UTC midnight and recommends the next eligible item', async () => {
		const onPick = vi.fn();
		render(LotExpirySelector, { enabled: true, stock, onPick });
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

	it('rechecks expiry on click even when the midnight timer has not fired', async () => {
		const onPick = vi.fn();
		render(LotExpirySelector, { enabled: true, stock: [lot], onPick });
		const button = screen.getByRole('button');
		expect(button).toBeEnabled();
		vi.setSystemTime(new Date('2028-03-01T00:00:00Z'));
		await fireEvent.click(button);
		expect(onPick).not.toHaveBeenCalled();
		expect(button).toBeDisabled();
		expect(screen.getByRole('status')).toHaveTextContent('No stock is eligible');
	});
});
