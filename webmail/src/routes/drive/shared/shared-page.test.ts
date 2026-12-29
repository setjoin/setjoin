import { fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { writable } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { DriveQuickViewItem } from '$lib/drive/api';
import type { ShareRef } from '$lib/drive/shareAudience';
import { setLocale } from '$lib/i18n';
import Page from './+page.svelte';
import { copy } from './copy';
import { driveSharing, type SharedNode, type SharedSnapshot } from './shared';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	return {
		user: writable<{ accountType?: 'guest' | 'member'; userId: number }>({ accountType: 'member', userId: 1 }),
		authenticated: writable(true),
		authInitializing: writable(false),
		authIdentity: (user: { userId: number }) => String(user.userId),
		authGeneration: writable(1),
		discoveryRevision: writable(2),
		sessionResolved: writable(true),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['drive'] })
	};
});
const api = vi.hoisted(() => ({ listDriveQuickView: vi.fn(), getNodesMeta: vi.fn() }));
vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);
vi.mock('$lib/drive/api', () => api);

beforeEach(() => {
	stores.user.set({ accountType: 'member', userId: 1 });
	stores.authenticated.set(true);
	stores.authInitializing.set(false);
	stores.sessionResolved.set(true);
	stores.authGeneration.set(1);
	stores.discoveryRevision.set(2);
	stores.isGuestSession.set(false);
	stores.effectiveCaps.set({ enabledApps: ['drive'] });
	api.listDriveQuickView.mockReset();
	api.getNodesMeta.mockReset();
});

afterEach(() => {
	vi.useRealTimers();
	setLocale('en');
});

const scope = { accountId: '1', authGeneration: 1, discoveryRevision: 2 };
const ref = { nodeId: '2', spaceId: '3', linkId: 'report', revision: 4 };
const button = (name: string | RegExp) => screen.getByRole('button', { name });

function mount() {
	const terms = {
		recipients: [{ kind: 'external', id: 'Partner' }], expiresAt: Date.now() + 60_000,
		canDownload: false, canEdit: false
	} as const;
	const current = { ref, owner: { ...terms, id: '1' }, grants: [], link: terms };
	const sharing = { expected: ref, current, audience: 'public' } as const;
	const node: SharedNode = {
		accountId: '1', nodeId: 2, spaceId: 3, kind: 'file', name: 'Report',
		parentId: null, headVersionId: 4, traverseOnly: false, deletedAt: null,
		capabilities: ['read_metadata', 'manage_acl'], sharedByMe: true, sharedWithMe: false,
		lastOpenedAtMs: null, favorite: true, sharing
	};
	const resend = vi.fn<NonNullable<SharedSnapshot['resend']>>();
	const snapshot = { ...scope, nodes: [node], resend };
	const feed = writable<SharedSnapshot | null>(snapshot);
	render(Page, { context: new Map([[driveSharing, feed]]) });
	return { feed, snapshot, node, sharing, resend };
}

async function openReview() {
	await fireEvent.click(button(copy.en.shares));
	await fireEvent.click(button(/Review recipients/));
	return screen.getByRole('dialog', { name: copy.en.dialog });
}

describe('/drive/shared', () => {
	it.each(['sign-out', 'reauthentication'])('withdraws recipient consent on %s with a cached member', async event => {
		const { resend } = mount();
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		if (event === 'sign-out') stores.authenticated.set(false);
		else stores.authInitializing.set(true);
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Partner')).toBeNull();
		expect(screen.queryByText('Report')).toBeNull();
		expect(resend).not.toHaveBeenCalled();
	});

	it('shows both risks, resets consent on cancel and sends the reviewed revision only once', async () => {
		const { resend } = mount();
		const pending = Promise.withResolvers<ShareRef>();
		resend.mockReturnValueOnce(pending.promise);
		const dialog = await openReview();
		expect(within(dialog).getByText(copy.en.public)).toBeVisible();
		expect(within(dialog).getByText(copy.en.external)).toBeVisible();
		expect(within(dialog).getByText('Partner')).toBeVisible();
		expect(button(copy.en.resend)).toBeDisabled();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.cancel));
		expect(resend).not.toHaveBeenCalled();
		await fireEvent.click(button(/Review recipients/));
		expect(screen.getByRole('checkbox')).not.toBeChecked();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.resend));
		expect(resend).toHaveBeenCalledExactlyOnceWith(ref, expect.any(AbortSignal));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByText(copy.en.sending)).toBeVisible();
		expect(screen.queryByRole('button', { name: /Review recipients/ })).toBeNull();
		pending.resolve({ ...ref, revision: 5 });
		expect(await screen.findByText(copy.en.sent)).toBeVisible();
	});

	it('withdraws the review and recipients on a revocation even when the item stays starred', async () => {
		const { feed, snapshot, node, sharing, resend } = mount();
		await fireEvent.click(button(copy.en.starred));
		await fireEvent.click(button(/Review recipients/));
		await fireEvent.click(screen.getByRole('checkbox'));
		feed.set({ ...snapshot, nodes: [{ ...node, sharing: {
			...sharing, current: { ...sharing.current, link: null }
		} }] });
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Partner')).toBeNull();
		expect(screen.getByText(copy.en.revoked)).toBeVisible();
		expect(resend).not.toHaveBeenCalled();
		feed.set({ ...snapshot, nodes: [{ ...node, capabilities: [] }] });
		await tick();
		expect(screen.queryByText('Report')).toBeNull();
		expect(screen.getByText(copy.en.empty)).toBeVisible();
	});

	it('withdraws recipients when the feed republishes a revocation in place at the same time', async () => {
		vi.useFakeTimers();
		const { feed, snapshot, sharing, resend } = mount();
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		Object.assign(sharing.current, { link: null });
		feed.set(snapshot);
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('Partner')).toBeNull();
		expect(screen.getByText(copy.en.revoked)).toBeVisible();
		expect(screen.queryByRole('button', { name: /Review recipients/ })).toBeNull();
		expect(resend).not.toHaveBeenCalled();
	});

	it('closes an open review exactly at the deadline', async () => {
		vi.useFakeTimers();
		const { resend } = mount();
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		await vi.advanceTimersByTimeAsync(60_000);
		await tick();
		expect(screen.getByText(copy.en.expired)).toBeVisible();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(resend).not.toHaveBeenCalled();
	});

	it('retires a pending resend and selection when the login changes', async () => {
		const { feed, snapshot, resend } = mount();
		const pending = Promise.withResolvers<ShareRef>();
		resend.mockReturnValueOnce(pending.promise);
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.resend));
		stores.authGeneration.set(2);
		await tick();
		expect(resend.mock.calls[0][1].aborted).toBe(true);
		expect(button(copy.en.shared)).toHaveAttribute('aria-pressed', 'true');
		pending.resolve({ ...ref, revision: 5 });
		await pending.promise;
		await tick();
		expect(screen.queryByText('Report')).toBeNull();
		expect(screen.queryByText(copy.en.sent)).toBeNull();
		expect(screen.getByText(copy.en.unavailable)).toBeVisible();
		feed.set({ ...snapshot, authGeneration: 2 });
		await fireEvent.click(button(copy.en.shares));
		expect(button(/Review recipients/)).toBeVisible();
	});

	it('keeps an interrupted resend blocked when discovery republishes the same link revision', async () => {
		const { feed, snapshot, node, sharing, resend } = mount();
		const pending = Promise.withResolvers<ShareRef>();
		resend.mockReturnValueOnce(pending.promise);
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.resend));

		stores.discoveryRevision.set(3);
		await tick();
		expect(resend.mock.calls[0][1].aborted).toBe(true);
		const refreshed = { ...snapshot, discoveryRevision: 3 };
		feed.set(refreshed);
		await fireEvent.click(button(copy.en.shares));
		const next = { ...ref, revision: 5 };
		pending.resolve(next);
		await pending.promise;
		await tick();
		expect(screen.getByText(copy.en.unknown)).toBeVisible();
		expect(screen.queryByRole('button', { name: /Review recipients/ })).toBeNull();

		feed.set({ ...refreshed, nodes: [{ ...node, sharing: {
			...sharing, expected: next, current: { ...sharing.current, ref: next }
		} }] });
		await tick();
		expect(button(/Review recipients/)).toBeVisible();
		expect(resend).toHaveBeenCalledOnce();
	});

	it.each(['discovery', 'member profile'])('keeps the same revision blocked when %s disappears during resend', async source => {
		const { resend } = mount();
		const pending = Promise.withResolvers<ShareRef>();
		resend.mockReturnValueOnce(pending.promise);
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.resend));
		if (source === 'discovery') stores.sessionResolved.set(false);
		else stores.user.set({ userId: 1 });
		await tick();
		expect(resend.mock.calls[0][1].aborted).toBe(true);
		expect(screen.queryByText('Report')).toBeNull();
		if (source === 'discovery') stores.sessionResolved.set(true);
		else stores.user.set({ accountType: 'member', userId: 1 });
		await tick();
		await fireEvent.click(button(copy.en.shares));
		expect(screen.getByText(copy.en.unknown)).toBeVisible();
		expect(screen.queryByRole('button', { name: /Review recipients/ })).toBeNull();
		pending.resolve({ ...ref, revision: 5 });
		await pending.promise;
		await tick();
		expect(screen.getByText(copy.en.unknown)).toBeVisible();
		expect(resend).toHaveBeenCalledOnce();
	});

	it('keeps an unverified receipt distinct from successful delivery', async () => {
		const { resend } = mount();
		resend.mockResolvedValueOnce({ ...ref, linkId: 'different', revision: 5 });
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.resend));
		expect(await screen.findByText(copy.en.unknown)).toBeVisible();
		expect(screen.queryByText(copy.en.sent)).toBeNull();
	});

	it('keeps a failed resend blocked across unrelated capability updates', async () => {
		const { resend } = mount();
		resend.mockRejectedValueOnce(new Error('Delivery interrupted'));
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.resend));
		expect(await screen.findByText(copy.en.unknown)).toBeVisible();
		stores.effectiveCaps.set({ enabledApps: ['drive', 'mail'] });
		await tick();
		expect(button(copy.en.shares)).toHaveAttribute('aria-pressed', 'true');
		expect(screen.getByText(copy.en.unknown)).toBeVisible();
		expect(screen.queryByRole('button', { name: /Review recipients/ })).toBeNull();
		stores.effectiveCaps.set({ enabledApps: [] });
		await tick();
		expect(screen.queryByText('Report')).toBeNull();
		expect(screen.getByRole('alert')).toHaveTextContent(copy.en.denied);
	});

	it('checks the receipt against the reviewed link even if the host rewrites its request', async () => {
		const { resend } = mount();
		resend.mockImplementationOnce(async request => {
			Object.assign(request, { linkId: 'different' });
			return { ...request, revision: 5 };
		});
		await openReview();
		await fireEvent.click(screen.getByRole('checkbox'));
		await fireEvent.click(button(copy.en.resend));
		expect(resend).toHaveBeenCalledOnce();
		expect(await screen.findByText(copy.en.unknown)).toBeVisible();
		expect(screen.queryByText(copy.en.sent)).toBeNull();
		expect(screen.queryByRole('button', { name: /Review recipients/ })).toBeNull();
	});

	it('discards late quick views and distinguishes unsupported filters from empty results', async () => {
		const pending = Promise.withResolvers<DriveQuickViewItem[]>();
		api.listDriveQuickView.mockReturnValueOnce(pending.promise).mockResolvedValueOnce([]);
		render(Page);
		expect(api.listDriveQuickView).toHaveBeenCalledWith('shared');
		await fireEvent.click(button(copy.en.recent));
		expect(screen.getByText(copy.en.unavailable)).toBeVisible();
		pending.resolve([{
			kind: 'shared', nodeId: '2', spaceId: '3', nodeKind: 'file', name: 'Old', spaceName: 'Space'
		}]);
		await pending.promise;
		await tick();
		expect(api.getNodesMeta).not.toHaveBeenCalled();
		expect(screen.queryByText('Old')).toBeNull();
		await fireEvent.click(button(copy.en.shares));
		expect(await screen.findByText(copy.en.empty)).toBeVisible();
	});

	it.each(['unresolved', 'unknown account type', 'guest', 'guest account', 'disabled'])('does not load Drive when %s', async mode => {
		if (mode === 'unresolved') stores.sessionResolved.set(false);
		if (mode === 'unknown account type') stores.user.set({ userId: 1 });
		if (mode === 'guest') stores.isGuestSession.set(true);
		if (mode === 'guest account') stores.user.set({ userId: 1, accountType: 'guest' });
		if (mode === 'disabled') stores.effectiveCaps.set({ enabledApps: [] });
		render(Page);
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(copy.zh.title);
		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent(copy.de.title);
		expect(api.listDriveQuickView).not.toHaveBeenCalled();
		expect(screen.queryByRole('button')).toBeNull();
	});
});
