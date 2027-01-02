import { beforeEach, describe, expect, it, vi } from 'vitest';
import { vipSenders } from './vipSenders.svelte';

const http = vi.hoisted(() => ({ typedFetch: vi.fn(), httpRequest: vi.fn() }));
vi.mock('$lib/http', () => http);
vi.mock('$lib/offline/personalSession', () => ({
	mailLoginSignal: () => new AbortController().signal,
	mailLoginGeneration: { subscribe: vi.fn() }
}));

describe('VIP sender edits', () => {
	const alice = 'alice@example.test';
	const bob = 'bob@example.test';

	beforeEach(() => {
		vipSenders.reset();
		http.httpRequest.mockReset();
		http.typedFetch.mockReset();
	});

	it.each(['before', 'after'])('uses the first server snapshot when an edit fails %s it arrives', async order => {
		const snapshot = Promise.withResolvers<{ senders: string[] }>();
		const failure = Promise.withResolvers<void>();
		http.typedFetch.mockReturnValueOnce(snapshot.promise);
		http.httpRequest.mockReturnValueOnce(failure.promise);
		const loading = vipSenders.load();
		const editing = vipSenders.set(alice, true);
		if (order === 'after') {
			snapshot.resolve({ senders: [alice] });
			await loading;
		}
		failure.reject(new Error('denied'));
		await expect(editing).rejects.toThrow('denied');
		if (order === 'before') {
			snapshot.resolve({ senders: [alice] });
			await loading;
		}
		expect(vipSenders.loaded).toBe(true);
		expect(vipSenders.senders).toEqual([alice]);
	});

	it('rolls back only the failed sender while retaining unrelated reads and writes', async () => {
		const failure = Promise.withResolvers<void>();
		const snapshot = Promise.withResolvers<{ senders: string[] }>();
		http.typedFetch.mockReturnValueOnce(snapshot.promise);
		http.httpRequest.mockReturnValueOnce(failure.promise).mockResolvedValueOnce({});
		const loading = vipSenders.load();
		const first = vipSenders.set(alice, true);
		await vipSenders.set(bob, true);
		snapshot.resolve({ senders: ['other@example.test'] });
		await loading;
		expect(vipSenders.senders).toEqual(['other@example.test', alice, bob]);
		failure.reject(new Error('denied'));
		await expect(first).rejects.toThrow('denied');
		expect(vipSenders.senders).toEqual(['other@example.test', bob]);
	});

	it.each([true, false])('keeps only confirmed same-address membership (second accepted %s)', async accepted => {
		const first = Promise.withResolvers<void>();
		const second = Promise.withResolvers<void>();
		http.httpRequest.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
		const adding = vipSenders.set(alice, true);
		const retry = vipSenders.set(alice.toUpperCase(), true);
		if (accepted) {
			second.resolve();
			await retry;
		}
		first.reject(new Error('first'));
		await expect(adding).rejects.toThrow('first');
		expect(vipSenders.senders).toEqual([alice]);
		if (!accepted) {
			second.reject(new Error('second'));
			await expect(retry).rejects.toThrow('second');
			expect(vipSenders.senders).toEqual([]);
		}
	});
});
