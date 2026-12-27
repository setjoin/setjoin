import { afterEach, describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { authGeneration, user } from '$lib/stores/auth';
import { WindowPreference } from './offlineWindow.svelte';

function delayedRead() {
	let resolve!: (response: Response) => void;
	const response = new Promise<Response>(done => { resolve = done; });
	return { response, finish: () => resolve(Response.json({ offlineWindow: '7d', smartMute: true })) };
}

describe('offline window request ownership', () => {
	const generation = get(authGeneration);
	afterEach(() => {
		user.set(null);
		authGeneration.set(generation);
		vi.unstubAllGlobals();
	});

	it.each(['account', 'generation', 'permission'])('drops pending and queued writes after a change of %s', async change => {
		user.set({ email: 'alice@example.test', isAdmin: false, hasMailbox: true });
		let allowed = true;
		const pref = new WindowPreference(() => allowed);
		const read = delayedRead();
		const request = vi.fn().mockResolvedValueOnce(Response.json({ offlineWindow: '30d' }))
			.mockReturnValueOnce(read.response);
		vi.stubGlobal('fetch', request);
		await pref.load();
		const saving = pref.choose('90d');
		await vi.waitFor(() => expect(request).toHaveBeenCalledTimes(2));
		await pref.choose('180d');
		if (change === 'account') user.set({ email: 'bob@example.test', isAdmin: false, hasMailbox: true });
		if (change === 'generation') authGeneration.update(value => value + 1);
		if (change === 'permission') allowed = false;
		read.finish();
		await saving;
		expect(request).toHaveBeenCalledTimes(2);
		expect(pref.saved).toBe('30d');
		expect(pref.pending).toBe(false);
		expect(pref.failed).toBeUndefined();
	});

	it('ignores old loads after a newer load and a confirmed save', async () => {
		const pref = new WindowPreference(() => true);
		const old = delayedRead();
		const refresh = delayedRead();
		const request = vi.fn().mockReturnValueOnce(old.response)
			.mockResolvedValueOnce(Response.json({ offlineWindow: '30d' }))
			.mockReturnValueOnce(refresh.response)
			.mockResolvedValueOnce(Response.json({ offlineWindow: '30d' }))
			.mockResolvedValueOnce(Response.json({}));
		vi.stubGlobal('fetch', request);
		const first = pref.load();
		await pref.load();
		old.finish();
		await first;
		expect(pref.selected).toBe('30d');
		const stale = pref.load();
		await pref.choose('90d');
		refresh.finish();
		await stale;
		expect(pref.saved).toBe('90d');
		expect(pref.selected).toBe('90d');
	});
});
