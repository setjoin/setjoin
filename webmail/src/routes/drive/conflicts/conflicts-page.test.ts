import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { writable } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import { rotateLoginActivity } from '$lib/offline/mailLogin';
import ConflictsPage, { driveConflictQueue, type DriveConflictSnapshot } from './+page.svelte';

const stores = await vi.hoisted(async () => {
	const { writable } = await import('svelte/store');
	type Account = { userId: number; accountType: 'guest' | 'member' };
	return {
		user: writable<Account | null>(null),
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
	const view = render(ConflictsPage, { context: new Map([[driveConflictQueue, queue]]) });
	return { ...view, queue, subscribe, current, onResolve };
}

describe('/drive/conflicts', () => {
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

	it.each(['signed out', 'guest account', 'guest session', 'Drive disabled'])('blocks %s before reading the queue', mode => {
		if (mode === 'signed out') stores.user.set(null);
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

	it('keeps revoked files dismissal-only', async () => {
		const { onResolve } = mountQueue('RevokedWipe');
		await fireEvent.click(button('Review conflict'));
		expect(screen.getByRole('dialog', { name: 'Access revoked' })).toBeVisible();
		expect(screen.getByRole('alert')).toHaveTextContent('will be erased');
		await fireEvent.click(button('Got it'));
		expect(screen.queryByRole('dialog')).toBeNull();
		expect(onResolve).not.toHaveBeenCalled();
	});

	it.each(['logout', 'account', 'generation', 'discovery', 'guest', 'disabled', 'unmount'])(
		'aborts a pending merge and drops the old snapshot on %s', async event => {
			const { onResolve, unmount } = mountQueue('ThreeWayMerge');
			const pending = Promise.withResolvers<void>();
			onResolve.mockReturnValueOnce(pending.promise);
			await fireEvent.click(button('Review conflict'));
			await fireEvent.click(button('Merge changes'));
			const signal = onResolve.mock.calls[0][1];
			expect(signal.aborted).toBe(false);
			if (event === 'logout') rotateLoginActivity()(2);
			if (event === 'account') stores.user.set({ userId: 2, accountType: 'member' });
			if (event === 'generation') stores.authGeneration.set(2);
			if (event === 'discovery') stores.discoveryRevision.set(3);
			if (event === 'guest') stores.isGuestSession.set(true);
			if (event === 'disabled') stores.effectiveCaps.set({ enabledApps: [] });
			if (event === 'unmount') unmount();
			await tick();
			expect(signal.aborted).toBe(true);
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
		await fireEvent.click(button('Review conflict'));
		await fireEvent.click(button('Sync later'));
		const signal = onResolve.mock.calls[0][1];
		setLocale('de');
		await tick();
		expect(signal.aborted).toBe(false);
		queue.set({ ...scope, current: { ...current } });
		await tick();
		expect(signal.aborted).toBe(true);
		await fireEvent.click(button('Konflikt prüfen'));
		pending.resolve();
		await pending.promise;
		await tick();
		expect(screen.getByRole('dialog', { name: 'Datei gesperrt' })).toBeVisible();
	});
});
