import { fireEvent, render, screen, waitFor } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { writable } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale, t } from '$lib/i18n';
import { rotateLoginActivity } from '$lib/offline/mailLogin';
import ConflictsPage, { driveConflictQueue, type DriveConflictSnapshot } from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	type Account = { userId: number; accountType?: 'guest' | 'member' };
	return {
		user: writable<Account | null>(null),
		authenticated: writable(true),
		authInitializing: writable(false),
		authIdentity: (account: Account) => String(account.userId),
		authGeneration: writable(0),
		discoveryRevision: writable(0),
		sessionResolved: writable(false),
		isGuestSession: writable(false),
		effectiveCaps: writable({ enabledApps: ['drive'] })
	};
});

vi.mock('$lib/stores/auth', () => stores);
vi.mock('$lib/stores/session', () => stores);

beforeEach(() => {
	stores.user.set({ userId: 1, accountType: 'member' });
	stores.authenticated.set(true);
	stores.authInitializing.set(false);
	stores.authGeneration.set(1);
	stores.discoveryRevision.set(2);
	stores.sessionResolved.set(true);
	stores.isGuestSession.set(false);
	stores.effectiveCaps.set({ enabledApps: ['drive'] });
});

afterEach(() => setLocale('en'));

type Conflict = NonNullable<DriveConflictSnapshot['current']>;
const scope = { owner: '1', authGeneration: 1, discoveryRevision: 2 };
const button = (name: string) => screen.getByRole('button', { name });

function mountQueue(kind: Conflict['kind'] = 'RenameConflictCopy') {
	const onResolve = vi.fn<Conflict['onResolve']>();
	const current = { kind, fileName: 'Notes.txt', copyName: 'Notes (2).txt', onResolve };
	const queue = writable<DriveConflictSnapshot | null>({ ...scope, current });
	const subscribe = vi.spyOn(queue, 'subscribe');
	const view = render(ConflictsPage, { context: new SvelteMap([[driveConflictQueue, queue]]) });
	return { ...view, queue, subscribe, current, onResolve };
}

describe('/drive/conflicts', () => {
	it('withdraws a synchronous queue publication and unsubscribes once if subscribe ends the login', async () => {
		const unsubscribe = vi.fn();
		const subscribe = vi.fn((publish: (value: DriveConflictSnapshot) => void) => {
			publish({ ...scope, current: { kind: 'ThreeWayMerge', fileName: 'Notes.txt', onResolve: vi.fn() } });
			rotateLoginActivity()(2);
			return unsubscribe;
		});
		const { unmount } = render(ConflictsPage, { context: new SvelteMap([[driveConflictQueue, { subscribe }]]) });
		expect(unsubscribe).toHaveBeenCalledOnce();
		expect(screen.getByRole('alert')).toBeVisible();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		subscribe.mock.calls[0][0]({ ...scope, current: null });
		await tick();
		expect(screen.queryByRole('status')).toBeNull();
		unmount();
		expect(unsubscribe).toHaveBeenCalledOnce();
	});

	it('does not track reactive reads made by the queue during subscription', async () => {
		const subscribe = vi.fn(() => {
			t('common.loading');
			return vi.fn();
		});
		render(ConflictsPage, { context: new SvelteMap([[driveConflictQueue, { subscribe }]]) });
		setLocale('de');
		await tick();
		expect(subscribe).toHaveBeenCalledOnce();
	});

	it('remounts the trigger and drops focus and dialog state when a new session reuses the conflict', async () => {
		const { queue, current } = mountQueue();
		const back = screen.getByRole('link');
		const review = button('Review conflict');
		review.focus();
		await fireEvent.click(review);
		expect(screen.getByRole('dialog')).toHaveFocus();
		stores.authGeneration.set(2);
		queue.set({ ...scope, authGeneration: 2, current });
		await tick();
		expect(screen.getByRole('link')).not.toBe(back);
		expect(review).not.toBeInTheDocument();
		expect(button('Review conflict')).not.toHaveFocus();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('waits for session discovery before subscribing and keeps one hidden heading', async () => {
		stores.sessionResolved.set(false);
		const { subscribe } = mountQueue();
		expect(screen.getByRole('status')).toHaveAttribute('aria-busy', 'true');
		const heading = screen.getByRole('heading', { level: 1 });
		expect(heading).toHaveClass('sr-only');
		expect(subscribe).not.toHaveBeenCalled();
		expect(screen.queryByRole('link')).toBeNull();
		stores.sessionResolved.set(true);
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toBe(heading);
		expect(subscribe).toHaveBeenCalledOnce();
		expect(button('Review conflict')).toHaveAttribute('aria-haspopup', 'dialog');
	});

	it.each(['signed out', 'unknown account type', 'guest account', 'guest session', 'Drive disabled'])('blocks %s before reading the queue', mode => {
		if (mode === 'signed out') stores.user.set(null);
		if (mode === 'unknown account type') stores.user.set({ userId: 1 });
		if (mode === 'guest account') stores.user.set({ userId: 1, accountType: 'guest' });
		if (mode === 'guest session') stores.isGuestSession.set(true);
		if (mode === 'Drive disabled') stores.effectiveCaps.set({ enabledApps: [] });
		const { subscribe } = mountQueue();
		expect(subscribe).not.toHaveBeenCalled();
		expect(screen.getByRole('alert')).toBeVisible();
		expect(screen.queryByRole('link')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('reports an absent host in all three languages without offering a resolution', async () => {
		render(ConflictsPage);
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Drive sync conflicts');
		expect(screen.getByRole('status')).toHaveTextContent('Sync conflicts are unavailable');
		expect(screen.getByRole('link', { name: 'Go to Drive' })).toHaveAttribute('href', '/drive');
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
		setLocale('zh');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('云盘同步冲突');
		expect(screen.getByRole('status')).toHaveTextContent('无法查看同步冲突');
		setLocale('de');
		await tick();
		expect(screen.getByRole('heading', { level: 1 })).toHaveTextContent('Synchronisierungskonflikte in Drive');
		expect(screen.getByRole('status')).toHaveTextContent('keine Synchronisierungskonflikte angezeigt');
	});

	it('opens the real dialog, restores focus on Escape and waits for a confirmed empty queue', async () => {
		const { queue, onResolve } = mountQueue();
		const review = button('Review conflict');
		review.focus();
		await fireEvent.click(review);
		const dialog = screen.getByRole('dialog', { name: 'Keep both versions?' });
		expect(dialog).toHaveFocus();
		expect(dialog).toHaveTextContent('Notes (2).txt');
		await fireEvent.keyDown(dialog, { key: 'Escape' });
		expect(review).toHaveFocus();
		expect(onResolve).not.toHaveBeenCalled();
		await fireEvent.click(review);
		await fireEvent.click(button('Save a copy'));
		expect(onResolve).toHaveBeenCalledWith('RenameConflictCopy', expect.any(AbortSignal));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByText('No sync conflicts to review.')).toBeNull();
		queue.set({ ...scope, current: null });
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('No sync conflicts to review.');
		queue.set(null);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
	});

	it('withdraws an open review when the queue republishes its cleared head in place', async () => {
		const { queue, onResolve } = mountQueue();
		await fireEvent.click(button('Review conflict'));
		expect(screen.getByRole('dialog')).toBeVisible();
		queue.update(value => {
			if (value) value.current = null;
			return value;
		});
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('No sync conflicts to review.');
		expect(onResolve).not.toHaveBeenCalled();
	});

	it('requires a fresh review when the host changes the copy target in place', async () => {
		const { queue, current, onResolve } = mountQueue();
		await fireEvent.click(button('Review conflict'));
		expect(screen.getByRole('dialog')).toHaveTextContent('Notes (2).txt');
		current.copyName = 'Notes (3).txt';
		queue.set({ ...scope, current });
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onResolve).not.toHaveBeenCalled();
		await fireEvent.click(button('Review conflict'));
		expect(screen.getByRole('dialog')).toHaveTextContent('Notes (3).txt');
	});

	it('retires a pending copy when the host replaces its resolver on the same head', async () => {
		const { queue, current, onResolve } = mountQueue();
		const pending = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Save a copy'));
		current.onResolve = vi.fn<Conflict['onResolve']>();
		queue.set({ ...scope, current });
		await tick();
		expect(onResolve.mock.calls[0][1].aborted).toBe(true);
		expect(screen.queryByRole('dialog')).toBeNull();
		pending.resolve();
		await pending.promise;
		await tick();
		expect(button('Review conflict')).toBeEnabled();
		expect(current.onResolve).not.toHaveBeenCalled();
	});

	it('keeps revoked files dismissal-only', async () => {
		const { onResolve } = mountQueue('RevokedWipe');
		await fireEvent.click(button('Review conflict'));
		expect(screen.getByRole('dialog', { name: 'Access revoked' })).toBeVisible();
		expect(screen.getByRole('alert')).toHaveTextContent('will be erased');
		await fireEvent.click(button('Got it'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onResolve).not.toHaveBeenCalled();
	});

	it('keeps the same queue head locked through a pending and completed copy', async () => {
		const { queue, current, onResolve } = mountQueue();
		const pending = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Save a copy'));
		const dialog = screen.getByRole('dialog');
		queue.set({ ...scope, current });
		await tick();
		expect(screen.getByRole('dialog')).toBe(dialog);
		expect(onResolve.mock.calls[0][1].aborted).toBe(false);

		pending.resolve();
		await pending.promise;
		await tick();
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		queue.set({ ...scope, current });
		await tick();
		expect(button('Review conflict')).toBeDisabled();
		expect(onResolve).toHaveBeenCalledOnce();

		queue.set(null);
		await tick();
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');
		queue.set({ ...scope, current });
		await tick();
		expect(button('Review conflict')).toBeDisabled();

		queue.set({ ...scope, current: { ...current } });
		await tick();
		expect(button('Review conflict')).toBeEnabled();
	});

	it('keeps a merge locked when the host withdraws the queue before returning success', async () => {
		const { queue, current, onResolve } = mountQueue('ThreeWayMerge');
		const apply = vi.fn();
		onResolve.mockImplementationOnce((resolution, signal) => {
			signal.throwIfAborted();
			apply(resolution);
			queue.set(null);
		});
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Merge changes'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(screen.getByRole('status')).toHaveTextContent('unavailable');

		queue.set({ ...scope, current });
		await tick();
		const review = button('Review conflict');
		expect(review).toBeDisabled();
		await fireEvent.click(review);
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onResolve).toHaveBeenCalledOnce();
		expect(apply).toHaveBeenCalledOnce();
		expect(apply).toHaveBeenCalledWith('ThreeWayMerge');

		queue.set({ ...scope, current: null });
		queue.set({ ...scope, current });
		await tick();
		expect(button('Review conflict')).toBeEnabled();
	});

	it('blocks another merge through an outage until the pending request fails', async () => {
		const { queue, current, onResolve } = mountQueue('ThreeWayMerge');
		const pending = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Merge changes'));
		queue.set(null);
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onResolve.mock.calls[0][1].aborted).toBe(false);
		queue.set({ ...scope, current });
		await tick();
		expect(button('Review conflict')).toBeDisabled();

		pending.reject(new Error('Merge failed'));
		await expect(pending.promise).rejects.toThrow('Merge failed');
		await waitFor(() => expect(button('Review conflict')).toBeEnabled());
	});

	it('aborts a pending merge on Escape and ignores its late success', async () => {
		const { onResolve } = mountQueue('ThreeWayMerge');
		const pending = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Merge changes'));
		await fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' });
		expect(onResolve.mock.calls[0][1].aborted).toBe(true);
		expect(screen.queryByRole('dialog')).toBeNull();

		pending.resolve();
		await pending.promise;
		await tick();
		expect(button('Review conflict')).toBeEnabled();
	});

	it('allows review of a new target on a reused head without unlocking the completed copy', async () => {
		const { queue, current, onResolve } = mountQueue();
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Save a copy'));
		expect(button('Review conflict')).toBeDisabled();

		current.copyName = 'Notes (3).txt';
		queue.set({ ...scope, current });
		await tick();
		await fireEvent.click(button('Review conflict'));
		expect(screen.getByRole('dialog')).toHaveTextContent('Notes (3).txt');
		current.copyName = 'Notes (2).txt';
		queue.set({ ...scope, current });
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(button('Review conflict')).toBeDisabled();

		current.kind = 'RevokedWipe';
		queue.set({ ...scope, current });
		await tick();
		await fireEvent.click(button('Review conflict'));
		expect(screen.getByRole('dialog', { name: 'Access revoked' })).toBeVisible();
		expect(onResolve).toHaveBeenCalledOnce();
	});

	it('keeps both completed copies locked on a reused head until the queue confirms it is empty', async () => {
		const { queue, current, onResolve } = mountQueue();
		const names = [current.copyName, 'Notes (3).txt'];
		for (const name of names) {
			current.copyName = name;
			queue.set({ ...scope, current });
			await tick();
			await fireEvent.click(button('Review conflict'));
			expect(screen.getByRole('dialog')).toHaveTextContent(name);
			await fireEvent.click(button('Save a copy'));
			expect(button('Review conflict')).toBeDisabled();
		}
		for (const name of names) {
			current.copyName = name;
			queue.set({ ...scope, current });
			await tick();
			expect(button('Review conflict')).toBeDisabled();
		}
		expect(onResolve).toHaveBeenCalledTimes(2);

		queue.set({ ...scope, current: null });
		await tick();
		queue.set({ ...scope, current });
		await tick();
		expect(button('Review conflict')).toBeEnabled();
	});

	it.each(['discovery', 'authentication'])('keeps a completed copy locked across a gap in %s', async event => {
		const { queue, current, onResolve } = mountQueue();
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Save a copy'));
		expect(button('Review conflict')).toBeDisabled();
		if (event === 'discovery') stores.sessionResolved.set(false);
		else stores.authInitializing.set(true);
		await tick();
		expect(screen.queryByRole('button')).toBeNull();
		if (event === 'discovery') stores.sessionResolved.set(true);
		else stores.authInitializing.set(false);
		await tick();
		expect(button('Review conflict')).toBeDisabled();
		queue.set({ ...scope, current: { ...current } });
		await tick();
		expect(button('Review conflict')).toBeEnabled();
		expect(onResolve).toHaveBeenCalledOnce();
	});

	it('keeps a pending merge when the same member profile is republished', async () => {
		const { onResolve, subscribe } = mountQueue('ThreeWayMerge');
		const pending = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(pending.promise);
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Merge changes'));
		const dialog = screen.getByRole('dialog');
		stores.user.set({ userId: 1, accountType: 'member' });
		await tick();
		expect(subscribe).toHaveBeenCalledOnce();
		expect(onResolve.mock.calls[0][1].aborted).toBe(false);
		expect(screen.getByRole('dialog')).toBe(dialog);
		pending.resolve();
		await pending.promise;
		await tick();
		await tick();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it.each(['logout', 'sign-out with cached member', 'reauthentication', 'account', 'generation', 'discovery', 'guest', 'disabled', 'unmount'])(
		'aborts a pending merge and drops the old snapshot on %s', async event => {
			const { onResolve, unmount } = mountQueue('ThreeWayMerge');
			const pending = Promise.withResolvers<void>();
			onResolve.mockReturnValueOnce(pending.promise);
			await fireEvent.click(button('Review conflict'));
			await fireEvent.click(button('Merge changes'));
			const signal = onResolve.mock.calls[0][1];
			expect(signal.aborted).toBe(false);
			if (event === 'logout') rotateLoginActivity()(2);
			if (event === 'sign-out with cached member') stores.authenticated.set(false);
			if (event === 'reauthentication') stores.authInitializing.set(true);
			if (event === 'account') stores.user.set({ userId: 2, accountType: 'member' });
			if (event === 'generation') stores.authGeneration.set(2);
			if (event === 'discovery') stores.discoveryRevision.set(3);
			if (event === 'guest') stores.isGuestSession.set(true);
			if (event === 'disabled') stores.effectiveCaps.set({ enabledApps: [] });
			if (event === 'unmount') unmount();
			await tick();
			expect(signal.aborted).toBe(true);
			if (event === 'logout') {
				expect(screen.getByRole('alert')).toBeVisible();
				expect(screen.queryByRole('link')).toBeNull();
			}
			pending.resolve();
			await pending.promise;
			await tick();
			expect(screen.queryByText('Notes.txt')).toBeNull();
			expect(screen.queryByRole('dialog')).toBeNull();
			expect(screen.queryByRole('button')).toBeNull();
		}
	);

	it('ignores a late result after replacement even when the file and action look identical', async () => {
		const { queue, current, onResolve } = mountQueue('LockHeldDefer');
		const pending = Promise.withResolvers<void>();
		onResolve.mockReturnValueOnce(pending.promise);
		const trigger = button('Review conflict');
		await fireEvent.click(trigger);
		await fireEvent.click(button('Sync later'));
		const signal = onResolve.mock.calls[0][1];
		setLocale('de');
		await tick();
		expect(signal.aborted).toBe(false);
		queue.set({ ...scope, current: { ...current } });
		await tick();
		expect(signal.aborted).toBe(true);
		expect(trigger).not.toBeInTheDocument();
		await fireEvent.click(button('Konflikt prüfen'));
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('dialog', { name: 'Datei gesperrt' })).toBeVisible();
	});
});
