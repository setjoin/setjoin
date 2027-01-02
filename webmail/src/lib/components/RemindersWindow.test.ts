/**
 * U09 (#988) synthetic checks for the reminders surface: per-item action names
 * and a single persistent polite announcement for arriving reminders. These are
 * DOM-level checks only — a real screen reader must still confirm exact
 * utterance counts.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { settled } from 'svelte';
import { setLocale } from '$lib/i18n';
import RemindersWindow from './RemindersWindow.svelte';
import * as deferredViews from './deferredViews';
import { endMailLogin, updateMailIdentity } from '$lib/offline/personalSession';
import { RemindersStore } from '$lib/stores/reminders.svelte';
import { offline } from '$lib/offline/state.svelte';

const h = vi.hoisted(() => ({
	reminderGet: vi.fn(),
	reminderDismiss: vi.fn(),
	reminderSnooze: vi.fn(),
	revoke: null as null | (() => Promise<void>),
	refresh: null as null | (() => Promise<void>),
}));

vi.mock('$lib/jmap/client', () => ({
	reminderGet: h.reminderGet, reminderDismiss: h.reminderDismiss, reminderSnooze: h.reminderSnooze,
}));
vi.mock('$lib/sync/webmail/runtime.svelte', () => ({
	getWebmailSyncCoordinator: () => ({
		register: (adapter: { refresh: () => Promise<void>; onRevoke: () => Promise<void> }) => { h.refresh = adapter.refresh; h.revoke = adapter.onRevoke; return () => {}; },
	}),
}));
vi.mock('$lib/sync/webmail/adapters/jmapOnline', () => ({
	createJmapRefreshAdapter: (options: unknown) => options,
	REMINDERS_DEBOUNCE_MS: 500,
}));
vi.mock('$lib/offline/store', () => ({
	isOfflineAvailable: vi.fn().mockReturnValue(true),
	getStore: vi.fn().mockReturnValue(null),
	MAIL_APP_KEY: 'mail',
}));

const first = { id: 'r1', sourceType: 'task', sourceId: '11', fireAt: '2026-12-24T09:00:00Z', firedAt: '2026-12-24T09:00:00Z', title: 'Prepare launch', body: 'Start the release checklist' };
const second = { id: 'r2', sourceType: 'event', sourceId: 'e2', fireAt: '2026-12-24T09:05:00Z', firedAt: '2026-12-24T09:05:00Z', title: 'Board review', body: null };
const third = { id: 'r3', sourceType: 'task', sourceId: '12', fireAt: '2026-12-24T09:10:00Z', firedAt: '2026-12-24T09:10:00Z', title: 'Notify support', body: null };

function setPrivacyLock(locked: boolean) {
	offline.featureEnabled = true;
	offline.capsAllowed = true;
	offline.workOffline = true;
	offline.setLockState(locked ? 'locked' : 'unlocked');
}

describe('RemindersWindow U09 — item names and single live announcement', () => {
	beforeEach(() => {
		endMailLogin();
		h.reminderGet.mockReset();
		h.reminderDismiss.mockReset();
		h.reminderSnooze.mockReset();
		h.refresh = null;
		h.reminderGet.mockResolvedValue([first, second]);
		h.reminderDismiss.mockResolvedValue(undefined);
		h.reminderSnooze.mockResolvedValue(undefined);
		offline.featureEnabled = false;
		offline.capsAllowed = false;
		offline.workOffline = false;
		offline.setLockState('unlocked');
	});

	afterEach(() => {
		vi.restoreAllMocks();
	});

	it('does not publish delayed rows after lock and keeps the live region in place', async () => {
		const waiting = Promise.withResolvers<void>();
		const loadActual = deferredViews.loadReminderRows;
		const loadRows = vi.spyOn(deferredViews, 'loadReminderRows').mockImplementationOnce(async () => {
			await waiting.promise;
			return loadActual();
		});
		h.reminderGet.mockResolvedValueOnce([]);
		const { container } = render(RemindersWindow);
		await settled();
		const live = screen.getByRole('status');
		expect(loadRows).not.toHaveBeenCalled();
		try {
			await h.refresh!();
			await vi.waitFor(() => expect(loadRows).toHaveBeenCalledOnce());
			expect(live).toHaveTextContent(first.title);
			expect(screen.queryByRole('button', { name: /Prepare launch/ })).toBeNull();
			setPrivacyLock(true);
			await settled();
		} finally {
			waiting.resolve();
		}
		await vi.dynamicImportSettled();
		expect(screen.getByRole('status')).toBe(live);
		expect(container.textContent).not.toContain(first.title);
		expect(container.textContent).not.toContain(first.body);
		expect(screen.queryByRole('button', { name: /Prepare launch/ })).toBeNull();
	});

	it('retries row rendering without repeating a read or replacing the announcement', async () => {
		const load = vi.spyOn(deferredViews, 'loadReminderRows')
			.mockRejectedValueOnce(new Error('private URL'));
		render(RemindersWindow);
		const retry = await screen.findByRole('button', { name: 'Retry' });
		const live = screen.getByRole('status');
		const announcement = Array.from(live.childNodes).find(node => node.textContent?.includes(first.title));
		expect(announcement).toBeDefined();
		expect(live).toHaveTextContent(first.title);
		expect(screen.getByRole('alert')).not.toHaveTextContent('private URL');
		expect(load).toHaveBeenCalledOnce();
		await fireEvent.click(retry);
		expect(await screen.findByText(first.title)).toBeVisible();
		expect(load).toHaveBeenCalledTimes(2);
		expect(h.reminderGet).toHaveBeenCalledOnce();
		expect(screen.getByRole('status')).toBe(live);
		expect(announcement?.parentNode).toBe(live);
	});

	it.each(['switch', 'sign-out'])('withdraws flagged mail and live text on %s despite a late refresh', async boundary => {
		const flag = {
			id: '7', sourceType: 'flag', sourceId: '8', fireAt: '2024-06-15T09:00:00Z',
			firedAt: '2024-06-15T09:00:00Z', title: 'Private flag', body: 'Old mailbox'
		};
		h.reminderGet.mockResolvedValue([flag]);
		const store = new RemindersStore();
		await store.load();
		expect(store.list).toEqual([flag]);
		const view = render(RemindersWindow);
		await screen.findByText(flag.title);
		await settled();
		const live = screen.getByRole('status');
		expect(live).toHaveTextContent(flag.body);
		const late = Promise.withResolvers<typeof flag[]>();
		h.reminderGet.mockReturnValue(late.promise);
		const reads = [store.load(), h.refresh!()];
		const signal = h.reminderGet.mock.calls.at(-1)![0] as AbortSignal;
		expect(signal.aborted).toBe(false);
		if (boundary === 'switch') {
			updateMailIdentity({ email: 'next@example.test', userId: 42, hasMailbox: true }, true, false);
		} else endMailLogin();
		expect(signal.aborted).toBe(true);
		expect(store.list).toEqual([]);
		expect(store.loading).toBe(false);
		await settled();
		expect(live.textContent).toBe('');
		expect(view.queryByText(flag.title)).toBeNull();

		h.reminderGet.mockRejectedValueOnce(new Error('new mailbox unavailable'));
		const next = new RemindersStore();
		await next.load();
		late.resolve([flag]);
		await Promise.all(reads);
		await settled();
		expect(store.list).toEqual([]);
		expect(next.list).toEqual([]);
		expect(live.textContent).toBe('');
		expect(view.queryByText(flag.title)).toBeNull();
		next.dispose();
		store.dispose();
	});

	it('drops an old response after narrowing scope and reloads the remaining sources', async () => {
		render(RemindersWindow);
		await screen.findByText('Prepare launch');
		const old = Promise.withResolvers<typeof first[]>();
		const fresh = Promise.withResolvers<typeof second[]>();
		h.reminderGet.mockReturnValueOnce(old.promise).mockReturnValueOnce(fresh.promise);
		const stale = h.refresh!();
		const reload = h.revoke!();
		await settled();
		expect(screen.queryByText('Prepare launch')).toBeNull();
		expect(screen.getByRole('status').textContent).toBe('');
		fresh.resolve([second]);
		await reload;
		old.resolve([first]);
		await stale;
		await settled();
		expect(screen.queryByText('Prepare launch')).toBeNull();
		expect(await screen.findByText('Board review')).toBeVisible();
		h.reminderGet.mockResolvedValue([third]);
		await h.refresh!();
		await screen.findByText('Notify support');
	});

	it('suppresses equivalent offsets on reconnect but announces the next snooze', async () => {
		updateMailIdentity({ email: 'offset@example.test', userId: 86, hasMailbox: true }, true, false);
		sessionStorage.setItem('setjoin.reminders.seen.86', JSON.stringify(['r1:2026-12-24T17:00:00+08:00']));
		h.reminderGet.mockResolvedValue([first]);
		render(RemindersWindow);
		await screen.findByText(first.title);
		await settled();
		const live = screen.getByRole('status');
		expect(live.textContent).toBe('');
		h.reminderGet.mockResolvedValue([{ ...first, snoozedUntil: '2026-12-24T10:00:00Z' }]);
		await h.refresh!();
		await settled();
		expect(live).toHaveTextContent(first.title);
		const announcement = Array.from(live.childNodes).find(node => node.textContent?.includes(first.title));
		expect(announcement).toBeDefined();
		h.reminderGet.mockResolvedValue([{ ...first, snoozedUntil: '2026-12-24T05:00:00-05:00' }]);
		await h.refresh!();
		await settled();
		expect(announcement?.parentNode).toBe(live);
		endMailLogin();
	});

	it('persists only firing keys across remounts and announces a new snooze once', async () => {
		updateMailIdentity({ email: 'seen@example.test', userId: 85, hasMailbox: true }, true, false);
		const view = render(RemindersWindow);
		await screen.findByText('Prepare launch');
		await settled();
		expect(screen.getByRole('status')).toHaveTextContent('Prepare launch');
		view.unmount();
		render(RemindersWindow);
		await screen.findByText('Prepare launch');
		await settled();
		expect(screen.getByRole('status').textContent).toBe('');
		h.reminderGet.mockResolvedValue([{ ...first, snoozedUntil: '2030-01-01T10:00:00Z' }, second]);
		await h.refresh?.();
		await settled();
		expect(screen.getByRole('status')).toHaveTextContent('Prepare launch');
		expect(screen.getByRole('status')).not.toHaveTextContent('Board review');
		endMailLogin();
	});

	it('distinguishes every reminder action by its reminder title and still targets that reminder', async () => {
		render(RemindersWindow);
		await screen.findByText('Prepare launch');
		expect(screen.queryByRole('button', { name: 'Dismiss' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'In 5 minutes' })).toBeNull();
		expect(screen.getByRole('button', { name: 'Dismiss — Prepare launch' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Dismiss — Board review' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'In 5 minutes — Prepare launch' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'In 1 hour — Board review' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Tomorrow — Board review' })).toBeEnabled();

		await fireEvent.click(screen.getByRole('button', { name: 'In 5 minutes — Prepare launch' }));
		await vi.waitFor(() => expect(h.reminderSnooze).toHaveBeenCalledWith('r1', expect.any(String)));
		await vi.waitFor(() => expect(screen.queryByText('Prepare launch')).toBeNull());
		expect(screen.getByText('Board review')).toBeInTheDocument();

		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss — Board review' }));
		await vi.waitFor(() => expect(h.reminderDismiss).toHaveBeenCalledWith('r2'));
	});

	it('snoozes for elapsed time across the repeated hour and keeps reminder order on a language switch', async () => {
		vi.stubEnv('TZ', 'America/Los_Angeles');
		vi.useFakeTimers({ toFake: ['Date'] });
		try {
			// The two 01:20s are an hour apart. A local clock setter can choose the wrong one.
			const before = '2026-11-01T01:18:00-07:00';
			const after = '2026-11-01T01:05:00-08:00';
			const task = { ...first, fireAt: before, firedAt: before };
			const event = { ...second, fireAt: after, firedAt: after };
			vi.setSystemTime(new Date('2026-11-01T01:20:00-07:00'));
			h.reminderGet.mockResolvedValueOnce([task]);
			render(RemindersWindow);
			await fireEvent.click(await screen.findByRole('button', { name: 'In 1 hour — Prepare launch' }));
			expect(h.reminderSnooze).toHaveBeenNthCalledWith(1, task.id, '2026-11-01T09:20:00.000Z');

			// Reminder/get orders by original fireAt, even when a snoozed row returns.
			const snoozedUntil = '2026-11-01T01:20:00-08:00';
			vi.setSystemTime(new Date(snoozedUntil));
			h.reminderGet.mockResolvedValueOnce([event, { ...task, firedAt: snoozedUntil, snoozedUntil }]);
			await h.refresh!();
			await screen.findByText(event.title);
			const live = screen.getByRole('status');
			const announcement = live.textContent;
			setLocale('zh');
			await settled();
			const rows = screen.getAllByRole('listitem');
			expect(rows[0]).toHaveTextContent(event.title);
			expect(rows[1]).toHaveTextContent(task.title);
			expect(live.textContent).toBe(announcement);
			expect(h.reminderGet).toHaveBeenCalledTimes(2);

			await fireEvent.click(screen.getByRole('button', { name: '5 分钟后 — Prepare launch' }));
			expect(h.reminderSnooze).toHaveBeenNthCalledWith(2, task.id, '2026-11-01T09:25:00.000Z');
			expect(screen.getByText(event.title)).toBeVisible();
		} finally {
			setLocale('en');
			vi.useRealTimers();
			vi.unstubAllEnvs();
		}
	});

	it('keeps Tomorrow at 09:00 local time across the year boundary', async () => {
		vi.useFakeTimers({ toFake: ['Date'] });
		try {
			vi.setSystemTime(new Date(2026, 11, 31, 23, 58));
			render(RemindersWindow);
			await fireEvent.click(await screen.findByRole('button', { name: 'Tomorrow — Board review' }));
			expect(h.reminderSnooze).toHaveBeenCalledWith(second.id, new Date(2027, 0, 1, 9).toISOString());
		} finally {
			vi.useRealTimers();
		}
	});

	it('announces the first loaded reminders once in one persistent polite region and not on a same-id refresh', async () => {
		const { container } = render(RemindersWindow);
		await screen.findByText('Prepare launch');
		await settled();
		const live = screen.getByRole('status');
		expect(container.querySelectorAll('[aria-live]')).toHaveLength(1);
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live.textContent).toContain('Prepare launch');
		expect(live.textContent).toContain('Board review');

		const initialText = live.textContent;
		h.reminderGet.mockResolvedValue([first, second]);
		await h.refresh?.();
		await settled();
		expect(screen.getByRole('status')).toBe(live);
		expect(live.textContent).toBe(initialText);
	});

	it('announces only a newly arrived reminder once, not the reminders already seen', async () => {
		render(RemindersWindow);
		await screen.findByText('Prepare launch');
		await settled();
		const live = screen.getByRole('status');

		h.reminderGet.mockResolvedValue([first, second, third]);
		await h.refresh?.();
		await screen.findByText('Notify support');
		await settled();
		expect(screen.getAllByRole('status')).toHaveLength(1);
		expect(live.textContent).toContain('Notify support');
		expect(live.textContent).not.toContain('Prepare launch');
		expect(live.textContent).not.toContain('Board review');

		const afterArrival = live.textContent;
		await h.refresh?.();
		await settled();
		expect(screen.getByRole('status')).toBe(live);
		expect(live.textContent).toBe(afterArrival);
	});

	it('keeps the live region mounted when the initial load is empty, then announces the first arrival', async () => {
		h.reminderGet.mockResolvedValueOnce([]);
		render(RemindersWindow);
		await settled();
		const live = screen.getByRole('status');
		expect(live.textContent).toBe('');
		expect(screen.queryByText('Prepare launch')).toBeNull();

		h.reminderGet.mockResolvedValueOnce([first]);
		await h.refresh?.();
		await screen.findByText('Prepare launch');
		await settled();
		expect(screen.getByRole('status')).toBe(live);
		expect(live.textContent).toContain('Prepare launch');
	});

	it('re-announces a reminder that re-fires after snooze with a new firedAt', async () => {
		render(RemindersWindow);
		await screen.findByText('Prepare launch');
		await settled();
		const live = screen.getByRole('status');
		expect(live.textContent).toContain('Prepare launch');
		expect(live.textContent).toContain('Board review');

		await fireEvent.click(screen.getByRole('button', { name: 'In 5 minutes — Prepare launch' }));
		await vi.waitFor(() => expect(h.reminderSnooze).toHaveBeenCalledWith('r1', expect.any(String)));
		await vi.waitFor(() => expect(screen.queryByText('Prepare launch')).toBeNull());
		await settled();

		const refired = { ...first, firedAt: '2026-12-24T09:15:00Z' };
		h.reminderGet.mockResolvedValue([refired, second]);
		await h.refresh?.();
		await screen.findByText('Prepare launch');
		await settled();
		expect(screen.getByRole('status')).toBe(live);
		expect(live.textContent).toContain('Prepare launch');
		expect(live.textContent).toContain('Start the release checklist');
		expect(live.textContent).not.toContain('Board review');
	});

	it('clears the polite status region when the last reminder is dismissed', async () => {
		render(RemindersWindow);
		await screen.findByText('Prepare launch');
		await settled();
		const live = screen.getByRole('status');
		expect(live.textContent).not.toBe('');

		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss — Prepare launch' }));
		await vi.waitFor(() => expect(h.reminderDismiss).toHaveBeenCalledWith('r1'));
		await vi.waitFor(() => expect(screen.queryByText('Prepare launch')).toBeNull());

		await fireEvent.click(screen.getByRole('button', { name: 'Dismiss — Board review' }));
		await vi.waitFor(() => expect(h.reminderDismiss).toHaveBeenCalledWith('r2'));
		await vi.waitFor(() => expect(screen.queryByText('Board review')).toBeNull());
		await settled();

		expect(screen.getByRole('status')).toBe(live);
		expect(live.textContent).toBe('');
	});

	it('withholds reminder titles and bodies from the live region and panel while privacy-locked', async () => {
		setPrivacyLock(true);
		const { container } = render(RemindersWindow);
		await vi.waitFor(() => expect(h.reminderGet).toHaveBeenCalled());
		await settled();
		const live = screen.getByRole('status');
		expect(container.querySelectorAll('[aria-live]')).toHaveLength(1);
		expect(live).toHaveAttribute('aria-live', 'polite');
		expect(live.textContent).toBe('');
		expect(live.textContent).not.toContain('Prepare launch');
		expect(live.textContent).not.toContain('Start the release checklist');
		expect(live.textContent).not.toContain('Board review');
		expect(screen.queryByText('Prepare launch')).toBeNull();
		expect(screen.queryByText('Start the release checklist')).toBeNull();
		expect(screen.queryByText('Board review')).toBeNull();
		expect(screen.queryByRole('button', { name: /Prepare launch/ })).toBeNull();
	});

	it.each(['unchanged', 'empty'])('keeps seen reminders silent after unlock with an %s list and same-user remount', async state => {
		updateMailIdentity({ email: 'seen@example.test', userId: 85, hasMailbox: true }, true, false);
		const view = render(RemindersWindow);
		await screen.findByText(first.title);
		await settled();
		expect(screen.getByRole('status')).toHaveTextContent(first.title);

		setPrivacyLock(true);
		await settled();
		expect(sessionStorage.getItem('setjoin.reminders.seen.85')).toBeNull();
		if (state === 'empty') {
			h.reminderGet.mockResolvedValueOnce([]);
			await h.refresh!();
		}
		offline.setLockState('unlocked');
		await settled();
		expect(screen.getByRole('status').textContent).toBe('');

		view.unmount();
		render(RemindersWindow);
		await screen.findByText(first.title);
		await settled();
		expect(screen.getByRole('status').textContent).toBe('');
		endMailLogin();
	});

	it('keeps task reminders private across reconnect and announces only new firings after unlock', async () => {
		h.reminderGet.mockResolvedValue([first]);
		render(RemindersWindow);
		await screen.findByText(first.title);
		const live = screen.getByRole('status');
		expect(live).toHaveTextContent(first.title);

		setPrivacyLock(true);
		await settled();
		expect(live.textContent).toBe('');
		offline.workOffline = false;
		await settled();
		expect(offline.needsUnlock).toBe(false);
		expect(live.textContent).toBe('');
		expect(screen.queryByText(first.title)).toBeNull();

		h.reminderGet.mockResolvedValue([first, third]);
		await h.refresh?.();
		for (const state of ['unlocking', 'failed', 'cancelled'] as const) {
			offline.setLockState(state);
			await settled();
			expect(live.textContent).toBe('');
			expect(screen.queryByText(first.body)).toBeNull();
			expect(screen.queryByText(third.title)).toBeNull();
			expect(screen.queryByRole('button', { name: /Prepare launch|Notify support/ })).toBeNull();
		}

		offline.setLockState('unlocked');
		await settled();
		expect(await screen.findByText(first.title)).toBeVisible();
		expect(live).toHaveTextContent(third.title);
		expect(live).not.toHaveTextContent(first.title);
	});

	it('announces reminders received while locked once unlocked, without leaking them while locked', async () => {
		h.reminderGet.mockResolvedValueOnce([]);
		setPrivacyLock(true);
		render(RemindersWindow);
		await settled();
		const live = screen.getByRole('status');
		expect(live.textContent).toBe('');

		h.reminderGet.mockResolvedValueOnce([first, second]);
		await h.refresh?.();
		await settled();
		expect(screen.getByRole('status')).toBe(live);
		expect(live.textContent).toBe('');
		expect(screen.queryByText('Prepare launch')).toBeNull();
		expect(screen.queryByText('Board review')).toBeNull();

		offline.setLockState('unlocked');
		await settled();
		expect(screen.getByRole('status')).toBe(live);
		expect(live.textContent).toContain('Prepare launch');
		expect(live.textContent).toContain('Start the release checklist');
		expect(live.textContent).toContain('Board review');
		expect(await screen.findByText('Prepare launch')).toBeInTheDocument();
	});

	it('re-announces an identical re-fired reminder with a fresh DOM update inside the persistent live region', async () => {
		h.reminderGet.mockResolvedValue([second]);
		render(RemindersWindow);
		await screen.findByText('Board review');
		await settled();
		const live = screen.getByRole('status');
		expect(live.textContent).toContain('Board review');

		h.reminderGet.mockResolvedValue([first, second]);
		await h.refresh?.();
		await screen.findByText('Prepare launch');
		await settled();
		const announced = live.textContent;
		expect(announced).toContain('Prepare launch');
		expect(announced).toContain('Start the release checklist');
		expect(announced).not.toContain('Board review');

		await fireEvent.click(screen.getByRole('button', { name: 'In 5 minutes — Prepare launch' }));
		await vi.waitFor(() => expect(h.reminderSnooze).toHaveBeenCalledWith('r1', expect.any(String)));
		await vi.waitFor(() => expect(screen.queryByText('Prepare launch')).toBeNull());
		await settled();
		expect(live.textContent).toBe(announced);

		const mutations: MutationRecord[] = [];
		const observer = new MutationObserver((records) => mutations.push(...records));
		observer.observe(live, { childList: true, subtree: true, characterData: true });
		try {
			const refired = { ...first, firedAt: '2026-12-24T09:15:00Z' };
			h.reminderGet.mockResolvedValue([refired, second]);
			await h.refresh?.();
			await screen.findByText('Prepare launch');
			await settled();
			await new Promise((resolve) => setTimeout(resolve, 0));
			expect(screen.getAllByRole('status')).toHaveLength(1);
			expect(screen.getByRole('status')).toBe(live);
			expect(live.textContent).toBe(announced);
			expect(mutations.length).toBeGreaterThan(0);
		} finally {
			observer.disconnect();
		}
	});
});
