import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import GuestFederationBadgePanel from './GuestFederationBadgePanel.svelte';

const guest = {
	userId: 41,
	displayName: 'Alex Reed',
	domain: 'Partner.test',
	sinceJoinedAt: '2026-05-07T11:15:42+02:00',
	canDownload: false,
	canExport: true,
};

const room = {
	channelId: 12,
	channelName: 'Planning',
	guests: [guest],
	federatedDomains: ['studio.test'],
};

function revokeButton() {
	return screen.getByRole('button', { name: 'Revoke access for Alex Reed at partner.test' });
}

function confirmButton() {
	return screen.getByRole('button', { name: 'Confirm revocation' });
}

describe('GuestFederationBadgePanel', () => {
	it('keeps a pending invite separate from current internal access and clears the warning on refresh', async () => {
		const internal = { ...room, guests: [], federatedDomains: [] };
		const { rerender } = render(GuestFederationBadgePanel, {
			...internal,
			pendingInviteDomains: ['new.test', 'NEW.test', 'other.test'],
		});
		expect(screen.getByRole('region', { name: /Room access.*Planning/ })).toBeVisible();
		expect(screen.getByText('Internal')).toBeVisible();
		expect(screen.queryByRole('list')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent('Pending invitations (3)');
		expect(screen.getByRole('alert')).toHaveTextContent('sharing policy before granting access to new.test, other.test');
		await rerender({ ...internal, pendingInviteDomains: [] });
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('groups domains without inferring guest or federation status from a matching domain', () => {
		render(GuestFederationBadgePanel, {
			...room,
			federatedDomains: ['studio.test', ' partner.TEST ', 'STUDIO.test'],
		});
		const list = within(screen.getByRole('list', { name: 'External domains' }));
		expect(list.getAllByRole('listitem')).toHaveLength(2);
		expect(list.getByText('partner.test')).toBeVisible();
		expect(list.getByText('studio.test')).toBeVisible();
		expect(list.getAllByText('Federated')).toHaveLength(2);
		expect(list.getByText('Guest')).toBeVisible();
		expect(list.getByText(guest.displayName)).toBeVisible();
		expect(screen.getByText(/own retention policies/)).toBeVisible();
		expect(screen.queryByText('Internal')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('uses the visible domain fallback in the revoke button name for a blank domain', () => {
		render(GuestFederationBadgePanel, {
			...room,
			guests: [{ ...guest, domain: '   ' }],
			onRevokeGuest: vi.fn<() => Promise<void>>(),
		});
		expect(screen.getByText('Domain unavailable')).toBeVisible();
		expect(screen.getByRole('button')).toHaveAccessibleName('Revoke access for Alex Reed at Domain unavailable');
	});

	it('renders the exact join instant in UTC and only the capabilities disabled for each guest', () => {
		render(GuestFederationBadgePanel, {
			...room,
			federatedDomains: [],
			guests: [
				guest,
				{ ...guest, userId: 42, displayName: 'Blair', sinceJoinedAt: null, canDownload: true, canExport: false },
			],
		});
		expect(screen.getAllByRole('listitem')).toHaveLength(1);
		expect(screen.getAllByText('Guest')).toHaveLength(2);
		expect(screen.queryByText('Federated')).toBeNull();
		expect(screen.getByText(/History only since joining/)).toBeVisible();
		expect(screen.getByText(/May 7, 2026.*09:15:42 UTC/)).toHaveAttribute('datetime', guest.sinceJoinedAt);
		expect(screen.getByText('History start unavailable')).toBeVisible();
		expect(screen.getByText('Downloads are disabled by policy.')).toBeVisible();
		expect(screen.getByText('Exports are disabled by policy.')).toBeVisible();
	});

	it('reformats the join instant in UTC when the locale changes', async () => {
		render(GuestFederationBadgePanel, room);
		const joined = screen.getByText(/May 7, 2026.*09:15:42 UTC/);
		try {
			setLocale('de');
			await tick();
			expect(joined).toHaveTextContent(/07\.05\.2026.*09:15:42 UTC/);
			expect(joined).toHaveAttribute('datetime', guest.sinceJoinedAt);
		} finally {
			setLocale('en');
		}
	});

	it('translates the roster and an open confirmation in place without losing focus', async () => {
		const onRevokeGuest = vi.fn<() => Promise<void>>().mockResolvedValue(undefined);
		render(GuestFederationBadgePanel, { ...room, onRevokeGuest, pendingInviteDomains: ['new.test'] });
		const trigger = revokeButton();
		const status = screen.getByRole('status');
		try {
			setLocale('zh');
			await tick();
			expect(screen.getByRole('region', { name: '房间访问权限 · Planning' })).toBeVisible();
			expect(screen.getByRole('alert')).toHaveTextContent('待处理的邀请（1）');
			const list = within(screen.getByRole('list', { name: '外部域名' }));
			expect(list.getByText('访客')).toBeVisible();
			expect(list.getByText('联合')).toBeVisible();
			expect(list.getByText('策略禁止下载。')).toBeVisible();
			expect(trigger).toHaveAccessibleName('撤销访问权限（Alex Reed，partner.test）');
			expect(trigger).toHaveTextContent('撤销访问权限');
			await fireEvent.click(trigger);
			const group = screen.getByRole('group', { name: /要撤销 Alex Reed 的访问权限吗/ });
			const cancel = screen.getByRole('button', { name: '取消' });
			expect(cancel).toHaveFocus();

			setLocale('de');
			await tick();
			expect(screen.getByRole('list', { name: 'Externe Domains' })).toHaveTextContent('Föderiert');
			expect(screen.getByRole('alert')).toHaveTextContent('Ausstehende Einladungen (1)');
			expect(group).toHaveAccessibleName(/Zugriff für Alex Reed entziehen/);
			expect(group).toHaveTextContent('Der Gast verliert sofort den Zugriff auf Planning.');
			expect(cancel).toHaveAccessibleName('Abbrechen');
			expect(cancel).toHaveFocus();
			await fireEvent.click(screen.getByRole('button', { name: 'Entzug bestätigen' }));
			expect(status).toHaveTextContent('Zugriff für Alex Reed wurde entzogen.');

			setLocale('zh');
			await tick();
			expect(status).toHaveTextContent('已撤销 Alex Reed 的访问权限。');
			expect(onRevokeGuest).toHaveBeenCalledExactlyOnceWith(room.channelId, guest.userId);
		} finally {
			setLocale('en');
		}
	});

	it('updates policy restrictions without granting full history on a malformed timestamp', async () => {
		const { rerender } = render(GuestFederationBadgePanel, {
			...room,
			guests: [{ ...guest, sinceJoinedAt: 'invalid', canExport: false }],
		});
		expect(screen.getByText('History start unavailable')).toBeVisible();
		expect(screen.getByText('Downloads and exports are disabled by policy.')).toBeVisible();
		await rerender({ ...room, guests: [{ ...guest, canDownload: true }] });
		expect(screen.queryByText(/disabled by policy/)).toBeNull();
	});

	it('focuses Cancel and restores the trigger on Escape or cancellation without revoking', async () => {
		const onRevokeGuest = vi.fn<() => Promise<void>>();
		render(GuestFederationBadgePanel, { ...room, onRevokeGuest });
		const trigger = revokeButton();
		await fireEvent.click(trigger);
		expect(screen.getByRole('group', { name: /Revoke access for Alex Reed/ })).toHaveTextContent(
			'They will lose access to Planning immediately.',
		);
		expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
		confirmButton().focus();
		await fireEvent.keyDown(confirmButton(), { key: 'Escape' });
		expect(screen.queryByRole('group')).toBeNull();
		expect(trigger).toHaveFocus();
		await fireEvent.click(trigger);
		await fireEvent.click(screen.getByRole('button', { name: 'Cancel' }));
		expect(trigger).toHaveFocus();
		expect(onRevokeGuest).not.toHaveBeenCalled();
	});

	it('submits once, announces progress and preserves the receipt across a roster refresh', async () => {
		let finish!: () => void;
		const request = new Promise<void>((resolve) => { finish = resolve; });
		const onRevokeGuest = vi.fn(() => request);
		const { rerender } = render(GuestFederationBadgePanel, { ...room, onRevokeGuest });
		await fireEvent.click(revokeButton());
		expect(onRevokeGuest).not.toHaveBeenCalled();
		await fireEvent.click(confirmButton());
		expect(screen.getByRole('status')).toHaveTextContent('Revoking access for Alex Reed');
		expect(confirmButton()).toHaveAttribute('aria-disabled', 'true');
		expect(screen.getByRole('button', { name: 'Cancel' })).toBeDisabled();
		await fireEvent.keyDown(confirmButton(), { key: 'Escape' });
		await fireEvent.click(confirmButton());
		expect(onRevokeGuest).toHaveBeenCalledExactlyOnceWith(room.channelId, guest.userId);
		await rerender({ ...room, guests: [], onRevokeGuest });
		finish();
		await waitFor(() => expect(screen.getByRole('status')).toHaveTextContent('Access revoked for Alex Reed.'));
		expect(screen.getByRole('heading', { level: 2 })).toHaveFocus();
		expect(screen.queryByText('Guest')).toBeNull();
		expect(screen.getByText('Federated')).toBeVisible();
	});

	it('reports failure in the current room when the guest disappears during revocation', async () => {
		let fail!: (error: Error) => void;
		const request = new Promise<void>((_, reject) => { fail = reject; });
		const onRevokeGuest = vi.fn(() => request);
		const { rerender } = render(GuestFederationBadgePanel, { ...room, onRevokeGuest });
		await fireEvent.click(revokeButton());
		await fireEvent.click(confirmButton());
		const emptyRoom = { ...room, guests: [], federatedDomains: [], onRevokeGuest };
		await rerender(emptyRoom);
		expect(screen.queryByRole('group')).toBeNull();
		fail(new Error('private details'));
		expect(await screen.findByRole('alert')).toHaveTextContent('Could not revoke access');
		expect(screen.getByRole('status')).toHaveTextContent(/^$/);
		expect(screen.queryByText(/private details/)).toBeNull();
		await rerender({ ...emptyRoom, channelId: 13, channelName: 'Review' });
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('allows a retry after failure without displaying private error details', async () => {
		const onRevokeGuest = vi.fn<() => Promise<void>>()
			.mockRejectedValueOnce(new Error('private details'))
			.mockResolvedValueOnce(undefined);
		render(GuestFederationBadgePanel, { ...room, onRevokeGuest });
		await fireEvent.click(revokeButton());
		await fireEvent.click(confirmButton());
		expect(await screen.findByRole('alert')).toHaveTextContent(/try again/);
		expect(screen.queryByText(/private details/)).toBeNull();
		await fireEvent.click(confirmButton());
		expect(onRevokeGuest).toHaveBeenCalledTimes(2);
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('Access revoked for Alex Reed.');
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('invalidates confirmation when a guest rejoins or management access disappears', async () => {
		const onRevokeGuest = vi.fn<() => Promise<void>>();
		const { rerender } = render(GuestFederationBadgePanel, { ...room, onRevokeGuest });
		await fireEvent.click(revokeButton());
		const updated = { ...room, guests: [{ ...guest, sinceJoinedAt: '2026-06-01T00:00:00Z' }] };
		await rerender({ ...updated, onRevokeGuest });
		expect(screen.queryByRole('group')).toBeNull();
		await fireEvent.click(revokeButton());
		await rerender({ ...updated, onRevokeGuest: undefined });
		expect(screen.queryByRole('button')).toBeNull();
		expect(onRevokeGuest).not.toHaveBeenCalled();
	});

	it('ignores a late completion after switching rooms with the same guest', async () => {
		let finish!: () => void;
		const request = new Promise<void>((resolve) => { finish = resolve; });
		const onRevokeGuest = vi.fn(() => request);
		const { rerender } = render(GuestFederationBadgePanel, { ...room, onRevokeGuest });
		await fireEvent.click(revokeButton());
		await fireEvent.click(confirmButton());
		await rerender({ ...room, channelId: 13, channelName: 'Review', onRevokeGuest });
		await fireEvent.click(revokeButton());
		finish();
		await request;
		expect(screen.getByRole('status')).toHaveTextContent(/^$/);
		expect(screen.getByRole('button', { name: 'Cancel' })).toHaveFocus();
		expect(onRevokeGuest).toHaveBeenCalledExactlyOnceWith(room.channelId, guest.userId);
	});
});
