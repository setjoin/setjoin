import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { localeCode, setLocale } from '$lib/i18n';
import SubscriptionPreview from './SubscriptionPreview.svelte';
import type { PreviewEvent, SubscriptionSnapshot } from './subscription';

const identity = { tenantId: 'tenant-a', companyId: 'company-a', identityId: 'user-a' };
const scope = { ...identity, canPreview: true, revoked: false };
const subscription: SubscriptionSnapshot = {
	...identity, revoked: false, status: 'active', cadence: 'monthly', anchor: '2028-04-01', periodIndex: 0,
	currency: 'EUR', priceMinor: 1000n, failedPayments: 0, pauseAfter: 2
};
const request = vi.fn();
const button = (name: string) => screen.getByRole('button', { name });

function setup(overrides: Partial<SubscriptionSnapshot> = {}) {
	const onPreview = vi.fn<(event: PreviewEvent) => void>();
	const view = render(SubscriptionPreview, {
		enabled: true, scope, subscription: { ...subscription, ...overrides }, onPreview
	});
	return { ...view, onPreview };
}

async function draftChange() {
	await fireEvent.input(screen.getByLabelText('New price in minor units'), { target: { value: '499' } });
	await fireEvent.input(screen.getByLabelText('Effective date (UTC)'), { target: { value: '2028-04-16' } });
	expect(button('Change price')).toBeEnabled();
}

function expectNoPreview(container: Element) {
	expect(container.childElementCount).toBe(0);
	expect(container.textContent).toBe('');
}

function expectOriginalPreview() {
	const live = screen.getByRole('status');
	expect(live).toHaveTextContent('Active');
	expect(live).toHaveTextContent('0 / 2');
	expect(live).not.toHaveTextContent(/adjustment/i);
	expect(screen.getByLabelText('New price in minor units')).toHaveValue('1000');
	expect(screen.getByLabelText('Effective date (UTC)')).toHaveValue('2028-04-01');
	expect(button('Change price')).toBeDisabled();
}

beforeEach(() => {
	setLocale('en');
	vi.stubGlobal('fetch', request.mockClear());
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(request).not.toHaveBeenCalled();
});

describe('SubscriptionPreview', () => {
	it('stays absent by default and across missing or mismatched session scope', async () => {
		const { container, rerender } = render(SubscriptionPreview, { scope, subscription });
		expectNoPreview(container);
		await rerender({ enabled: true, scope: null });
		expectNoPreview(container);
		await rerender({ scope: { ...scope, companyId: 'company-b' } });
		expectNoPreview(container);
		await rerender({ scope: { ...scope, tenantId: 'tenant-b' } });
		expectNoPreview(container);
		await rerender({ scope: { ...scope, identityId: 'user-b' } });
		expectNoPreview(container);
		await rerender({ scope: { ...scope, identityId: '' }, subscription: { ...subscription, identityId: '' } });
		expectNoPreview(container);
	});

	it.each([
		{ identityId: 'user-b' }, { companyId: 'company-b' }, { tenantId: 'tenant-b' }
	])('isolates drafts on a direct scope switch with identical billing data %o', async keys => {
		const { rerender, onPreview } = setup();
		await fireEvent.click(button('Simulate failed payment'));
		await draftChange();
		await rerender({ scope: { ...scope, ...keys }, subscription: { ...subscription, ...keys } });
		expectOriginalPreview();
		await draftChange();
		await fireEvent.click(button('Change price'));
		expect(screen.getByRole('status')).toHaveTextContent('Last adjustment');
		await rerender({ scope, subscription });
		expectOriginalPreview();
		expect(onPreview.mock.calls.map(([event]) => event.action)).toEqual(['fail', 'changePrice']);
	});

	it('discards drafts when the identity stops matching or the capability is withdrawn', async () => {
		const { container, rerender, onPreview } = setup();
		for (const denied of [{ ...scope, identityId: 'user-b' }, { ...scope, canPreview: false }]) {
			await draftChange();
			await rerender({ scope: denied });
			expectNoPreview(container);
			await rerender({ scope });
			expectOriginalPreview();
		}
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('replaces a live preview with an opaque tombstone on session or record revocation', async () => {
		const { container, rerender, onPreview } = setup();
		for (const revoked of [
			{ scope: { ...scope, revoked: true } },
			{ subscription: { ...subscription, revoked: true as const } },
			{ subscription: { ...identity, revoked: true as const } }
		]) {
			await draftChange();
			await rerender(revoked);
			const message = 'This item is unavailable.';
			expect(screen.getByRole('region', { name: message })).toHaveAttribute('lang', 'en');
			expect(screen.getByRole('status')).toHaveTextContent(message);
			expect(container.textContent?.trim()).toBe(message);
			expect(container.querySelector('input, button, time, dl')).toBeNull();
			expect(container.innerHTML).not.toMatch(/tenant-a|company-a|user-a|EUR|2028|1000|499/);
			await rerender({ scope, subscription });
			expectOriginalPreview();
		}
		expect(onPreview).not.toHaveBeenCalled();
	});

	it('hides even the tombstone outside the enabled, entitled scope', async () => {
		const { container, rerender } = render(SubscriptionPreview, {
			scope, subscription: { ...identity, revoked: true }
		});
		expectNoPreview(container);
		await rerender({ enabled: true, scope: { ...scope, canPreview: false } });
		expectNoPreview(container);
		await rerender({ scope: { ...scope, identityId: 'user-b' } });
		expectNoPreview(container);
	});

	it('announces the lifecycle, advances dates and leaves cancellation terminal until reset', async () => {
		const { onPreview } = setup({ status: 'draft' });
		const live = screen.getByRole('status');
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live).toHaveTextContent('Draft');
		await fireEvent.click(button('Activate'));
		expect(live).toHaveTextContent('Active');
		await fireEvent.click(button('Renew'));
		expect(live).toHaveTextContent('Jun 1, 2028');
		await fireEvent.click(button('Pause'));
		expect(live).toHaveTextContent('Paused');
		expect(screen.queryByRole('button', { name: 'Renew' })).toBeNull();
		await fireEvent.click(button('Resume'));
		expect(live).toHaveTextContent('Active');
		await fireEvent.click(button('Cancel subscription'));
		expect(live).toHaveTextContent('Cancelled');
		expect(screen.getAllByRole('button')).toEqual([button('Reset preview')]);
		await fireEvent.click(button('Reset preview'));
		expect(live).toHaveTextContent('Draft');
		expect(onPreview.mock.calls.map(([event]) => event.action))
			.toEqual(['activate', 'renew', 'pause', 'resume', 'cancel']);
	});

	it('keeps the applied price and terminal cancellation independent of callback edits', async () => {
		const { onPreview } = setup();
		onPreview.mockImplementation(event => {
			if (event.action === 'changePrice') {
				Object.assign(event.next, { priceMinor: 700n });
				Object.assign(event.proration, { adjustmentMinor: 0n });
			} else if (event.action === 'cancel') {
				event.next = { ...event.next, status: 'active' };
			}
		});
		await draftChange();
		await fireEvent.click(button('Change price'));
		expect(screen.getByLabelText('New price in minor units')).toHaveValue('499');
		expect(screen.getByRole('status')).toHaveTextContent('Last adjustment in minor units · EUR -251');
		await fireEvent.click(button('Cancel subscription'));
		expect(screen.getByRole('status')).toHaveTextContent('Cancelled');
		expect(screen.getAllByRole('button')).toEqual([button('Reset preview')]);
		expect(onPreview.mock.calls.map(([event]) => event.action)).toEqual(['changePrice', 'cancel']);
	});

	it('blocks resumption and billing at the failure limit until the balance is settled', async () => {
		const { onPreview } = setup();
		const live = screen.getByRole('status');
		await fireEvent.click(button('Simulate failed payment'));
		expect(live).toHaveTextContent('1 / 2');
		await fireEvent.click(button('Simulate failed payment'));
		expect(live).toHaveTextContent('2 / 2');
		expect(live).toHaveTextContent('Billing is paused');
		expect(button('Resume')).toBeDisabled();
		expect(screen.queryByRole('button', { name: 'Renew' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Change price' })).toBeNull();
		await fireEvent.click(button('Resume'));
		expect(onPreview).toHaveBeenCalledTimes(2);
		await fireEvent.click(button('Settle balance'));
		expect(live).toHaveTextContent('Paused');
		expect(live).toHaveTextContent('0 / 2');
		expect(button('Resume')).toBeEnabled();
		await fireEvent.click(button('Resume'));
		expect(live).toHaveTextContent('Active');
	});

	it('rejects malformed edits and delivers the displayed credit before resetting the inputs', async () => {
		const { onPreview } = setup();
		const live = screen.getByRole('status');
		const price = screen.getByLabelText('New price in minor units');
		const day = screen.getByLabelText('Effective date (UTC)');
		await fireEvent.input(price, { target: { value: '1.5' } });
		expect(price).toHaveAttribute('aria-invalid', 'true');
		expect(live).toHaveTextContent('whole number');
		expect(button('Change price')).toBeDisabled();
		await fireEvent.input(price, { target: { value: '499' } });
		await fireEvent.input(day, { target: { value: '2028-03-31' } });
		expect(day).toHaveAttribute('aria-invalid', 'true');
		expect(button('Change price')).toBeDisabled();
		expect(onPreview).not.toHaveBeenCalled();
		await fireEvent.input(day, { target: { value: '2028-04-16' } });
		expect(live).toHaveTextContent('15 / 30');
		expect(live).toHaveTextContent('EUR -251');
		await fireEvent.click(button('Change price'));
		expect(onPreview).toHaveBeenCalledExactlyOnceWith({
			action: 'changePrice',
			next: expect.objectContaining({ priceMinor: 499n, priceSince: '2028-04-16' }),
			proration: {
				priceMinor: 499n, effectiveOn: '2028-04-16', remainingDays: 15,
				totalDays: 30, adjustmentMinor: -251n
			}
		});
		expect(live).toHaveTextContent('Last adjustment in minor units · EUR -251');
		expect(button('Change price')).toBeDisabled();
	});

	it('preserves the quote while switching the section, heading, dates and numbers live', async () => {
		setup();
		const region = screen.getByRole('region', { name: 'Subscription preview' });
		const live = within(region).getByRole('status');
		const price = screen.getByLabelText('New price in minor units');
		await fireEvent.input(price, { target: { value: '9007199254741993' } });
		for (const [language, title, formal] of [
			['en', 'Subscription preview', 'You can'],
			['zh', '订阅预览', '您可以'],
			['de', 'Abonnementvorschau', 'Sie können']
		] as const) {
			setLocale(language);
			await tick();
			expect(region).toHaveAttribute('lang', language);
			expect(region).toHaveAccessibleName(title);
			expect(within(region).getByRole('heading', { name: title })).toBeVisible();
			expect(region).toHaveTextContent(formal);
			const date = new Intl.DateTimeFormat(localeCode(), { timeZone: 'UTC', dateStyle: 'medium' });
			expect(live).toHaveTextContent(date.format(Date.parse('2028-04-01')));
			expect(live).toHaveTextContent(new Intl.NumberFormat(localeCode()).format(9007199254740993n));
			expect(price).toHaveValue('9007199254741993');
		}
	});

	it('drops local edits when access is withdrawn or a new snapshot arrives', async () => {
		const { rerender, onPreview } = setup();
		await fireEvent.input(screen.getByLabelText('New price in minor units'), { target: { value: '499' } });
		await rerender({ enabled: false });
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true });
		expect(screen.getByLabelText('New price in minor units')).toHaveValue('1000');
		await fireEvent.click(button('Pause'));
		await rerender({ subscription: { ...subscription, priceMinor: 2500n } });
		expect(screen.getByLabelText('New price in minor units')).toHaveValue('2500');
		expect(onPreview).toHaveBeenCalledTimes(1);
	});
});
