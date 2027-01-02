import { describe, expect, it, vi } from 'vitest';
import { RemindersStore } from './reminders.svelte';

const api = vi.hoisted(() => ({
	reminderGet: vi.fn(),
	reminderDismiss: vi.fn(),
	reminderSnooze: vi.fn()
}));
vi.mock('$lib/jmap/client', () => api);
vi.mock('$lib/offline/mailLogin', () => ({ mailLoginSignal: () => new AbortController().signal }));

describe('reminder writes during refresh', () => {
	it('coalesces wakeups arriving after a pending read took its snapshot', async () => {
		const store = new RemindersStore();
		const stale = Promise.withResolvers<{ id: string }[]>();
		api.reminderGet.mockReset().mockReturnValueOnce(stale.promise).mockResolvedValueOnce([{ id: 'new' }]);
		const pending = store.load();
		await store.load();
		await store.load();
		expect(api.reminderGet).toHaveBeenCalledOnce();
		stale.resolve([{ id: 'old' }]);
		await pending;
		expect(api.reminderGet).toHaveBeenCalledTimes(2);
		expect(store.list).toEqual([{ id: 'new' }]);
		expect(store.loading).toBe(false);
		store.dispose();
	});

	it.each(['dismiss', 'dismissAll', 'snooze'])('retires a read started before %s', async action => {
		const store = new RemindersStore();
		const rows = [{ id: 'a' }, { id: 'b' }];
		const remaining = action === 'dismissAll' ? [] : [rows[1]];
		const stale = Promise.withResolvers<typeof rows>();
		const write = Promise.withResolvers<void>();
		api.reminderGet.mockReset().mockResolvedValueOnce(rows).mockReturnValueOnce(stale.promise)
			.mockResolvedValueOnce([...remaining, { id: 'new' }]);
		const method = action === 'snooze' ? api.reminderSnooze : api.reminderDismiss;
		method.mockReset().mockReturnValueOnce(write.promise);
		await store.load();
		const pending = store.load();
		const saving = action === 'snooze' ? store.snooze('a', '5m')
			: action === 'dismissAll' ? store.dismissAll() : store.dismiss('a');
		expect(store.list).toEqual(remaining);
		await store.load();
		expect(api.reminderGet).toHaveBeenCalledTimes(2);
		write.resolve();
		await saving;
		stale.resolve(rows);
		await pending;
		expect(method).toHaveBeenCalledOnce();
		expect(api.reminderGet).toHaveBeenCalledTimes(3);
		expect(store.list).toEqual([...remaining, { id: 'new' }]);
		expect(store.loading).toBe(false);
		store.dispose();
	});

	it('coalesces failed writes and drops recovery after a scope change', async () => {
		const store = new RemindersStore();
		const pending = Promise.withResolvers<void>();
		api.reminderGet.mockReset().mockResolvedValueOnce([{ id: 'b' }]);
		api.reminderDismiss.mockReturnValueOnce(pending.promise).mockRejectedValueOnce(new Error('offline'));
		const first = store.dismiss('a');
		await store.dismiss('b');
		expect(api.reminderGet).not.toHaveBeenCalled();
		pending.resolve();
		await first;
		expect(store.list).toEqual([{ id: 'b' }]);
		const late = Promise.withResolvers<void>();
		api.reminderDismiss.mockReturnValueOnce(late.promise);
		const retired = store.dismissAll();
		store.resetForRevoke();
		late.reject(new Error('retired'));
		await retired;
		expect(api.reminderGet).toHaveBeenCalledOnce();
		expect(store.list).toEqual([]);
		store.dispose();
	});
});
