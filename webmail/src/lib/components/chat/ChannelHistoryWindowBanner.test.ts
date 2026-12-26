import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import ChannelHistoryWindowBanner from './ChannelHistoryWindowBanner.svelte';

const historyWindow = {
	joinedAt: '2026-02-03T08:15:00Z',
	visibleFrom: '2026-02-04T09:30:00Z',
	hiddenPriorCount: 17,
	ownerCount: 1,
	memberCount: 8,
	guestCount: 2,
};

function getBanner() {
	return screen.getByRole('region', { name: 'Private channel history' });
}

function getManageButton() {
	return screen.getByRole('button', { name: 'Manage members' });
}

function valueFor(label: string) {
	const term = within(getBanner()).getByText(label, { selector: 'dt' });
	return term.nextElementSibling;
}

describe('ChannelHistoryWindowBanner', () => {
	it('explains the privacy rule and announces the supplied cutoff separately from the join time', () => {
		render(ChannelHistoryWindowBanner, { props: historyWindow });
		const banner = getBanner();
		expect(banner).toHaveTextContent('messages sent before you joined are hidden');
		const status = within(banner).getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status.querySelectorAll('time')).toHaveLength(2);
		const joined = valueFor('You joined')?.querySelector('time');
		const visible = valueFor('History visible from')?.querySelector('time');
		expect(joined).toHaveAttribute('datetime', historyWindow.joinedAt);
		expect(visible).toHaveAttribute('datetime', historyWindow.visibleFrom);
		expect(visible?.textContent).not.toBe(joined?.textContent);
		expect(valueFor('Earlier messages hidden')).toHaveTextContent(/^17$/);
		expect(valueFor('Owners')).toHaveTextContent(/^1$/);
		expect(valueFor('Members')).toHaveTextContent(/^8$/);
		expect(valueFor('Guests')).toHaveTextContent(/^2$/);
	});

	it('updates the same live region and preserves zero counts', async () => {
		const { rerender } = render(ChannelHistoryWindowBanner, { props: historyWindow });
		const status = screen.getByRole('status');
		await rerender({ visibleFrom: historyWindow.joinedAt, hiddenPriorCount: 0, guestCount: 0 });
		expect(screen.getByRole('status')).toBe(status);
		expect(valueFor('History visible from')?.querySelector('time')).toHaveAttribute('datetime', historyWindow.joinedAt);
		expect(valueFor('Earlier messages hidden')).toHaveTextContent(/^0$/);
		expect(valueFor('Guests')).toHaveTextContent(/^0$/);
	});

	it('does not substitute the join time for an unavailable cutoff', () => {
		render(ChannelHistoryWindowBanner, { props: { ...historyWindow, visibleFrom: '' } });
		expect(valueFor('History visible from')).toHaveTextContent('Unavailable');
		expect(screen.getByRole('status').querySelectorAll('time')).toHaveLength(1);
	});

	it('requires both permission and a callback, and recovers focus on permission loss', async () => {
		const onManageMembers = vi.fn();
		const { rerender } = render(ChannelHistoryWindowBanner, {
			props: { ...historyWindow, canManageMembers: true },
		});
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ canManageMembers: false, onManageMembers });
		expect(screen.queryByRole('button')).toBeNull();
		await rerender({ canManageMembers: true });
		const button = getManageButton();
		expect(button).toHaveAttribute('type', 'button');
		expect(button.tabIndex).toBe(0);
		button.focus();
		await fireEvent.click(button);
		expect(onManageMembers).toHaveBeenCalledTimes(1);
		await rerender({ canManageMembers: false });
		expect(screen.queryByRole('button')).toBeNull();
		expect(getBanner()).toHaveFocus();
		await fireEvent.click(button);
		expect(onManageMembers).toHaveBeenCalledTimes(1);
	});

	it('returns focus to the banner on Escape without opening management', async () => {
		const onManageMembers = vi.fn();
		render(ChannelHistoryWindowBanner, {
			props: { ...historyWindow, canManageMembers: true, onManageMembers },
		});
		const button = getManageButton();
		button.focus();
		await fireEvent.keyDown(button, { key: 'Escape' });
		expect(getBanner()).toHaveFocus();
		expect(onManageMembers).not.toHaveBeenCalled();
	});

	it('renders nothing when revoked, including after a previously authorized view', async () => {
		const onManageMembers = vi.fn();
		const { container, rerender } = render(ChannelHistoryWindowBanner, {
			props: { ...historyWindow, canManageMembers: true, onManageMembers, revoked: true },
		});
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		await rerender({ revoked: false });
		const button = getManageButton();
		button.focus();
		await rerender({ revoked: true });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('region')).toBeNull();
		expect(screen.queryByRole('status')).toBeNull();
		await fireEvent.click(button);
		expect(onManageMembers).not.toHaveBeenCalled();
	});

	it('updates the region and action labels on a live locale switch', async () => {
		render(ChannelHistoryWindowBanner, {
			props: { ...historyWindow, hiddenPriorCount: 1234, canManageMembers: true, onManageMembers: vi.fn() },
		});
		const button = getManageButton();
		expect(screen.getByRole('status')).toHaveTextContent('1,234');
		try {
			setLocale('zh');
			await tick();
			expect(screen.getByRole('region', { name: '私密频道历史记录' })).toBeInTheDocument();
			expect(screen.getByRole('button', { name: '管理成员' })).toBe(button);
			setLocale('de');
			await tick();
			expect(screen.getByRole('button', { name: 'Mitglieder verwalten' })).toBe(button);
			expect(screen.getByRole('status')).toHaveTextContent('1.234');
		} finally {
			setLocale('en');
		}
	});
});
