import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';

const auth = vi.hoisted(() => ({
	teardown: null as null | (() => void),
	register: vi.fn((fn: () => void) => {
		auth.teardown = fn;
		return () => {
			auth.teardown = null;
		};
	})
}));

vi.mock('$lib/stores/auth', () => ({
	registerAuthSessionTeardown: auth.register
}));

import { imageTrust } from './imageTrust.svelte';

function response(body: unknown, ok = true, status = ok ? 200 : 500): Response {
	return {
		ok,
		status,
		json: async () => body,
		text: async () => JSON.stringify(body),
		headers: { get: () => null }
	} as unknown as Response;
}

function sender(senderAddress: string) {
	return { sender: senderAddress, createdAt: '2026-07-01T00:00:00Z' };
}

describe('imageTrust store', () => {
	beforeEach(() => {
		imageTrust.reset();
	});

	afterEach(() => {
		imageTrust.reset();
		vi.unstubAllGlobals();
	});

	it('shares one in-flight load and releases the slot after success and failure', async () => {
		const first = Promise.withResolvers<Response>();
		const fetchMock = vi
			.fn()
			.mockReturnValueOnce(first.promise)
			.mockResolvedValueOnce(response({}, false))
			.mockResolvedValueOnce(response({ senders: [sender('bob@example.test')] }));
		vi.stubGlobal('fetch', fetchMock);

		const p1 = imageTrust.ensureLoaded();
		const p2 = imageTrust.ensureLoaded();
		expect(p1).toBe(p2);
		first.resolve(response({ senders: [sender('alice@example.test')] }));
		await p1;
		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(imageTrust.loaded).toBe(true);
		expect(imageTrust.senders).toEqual([sender('alice@example.test')]);

		// A cache reset after success must issue a fresh request, not reuse the
		// settled in-flight promise. A failed attempt keeps the cache unloaded and
		// also releases the slot so the next attempt retries.
		imageTrust.reset();
		await imageTrust.ensureLoaded();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(imageTrust.loaded).toBe(false);
		expect(imageTrust.senders).toEqual([]);

		await imageTrust.ensureLoaded();
		expect(fetchMock).toHaveBeenCalledTimes(3);
		expect(imageTrust.loaded).toBe(true);
		expect(imageTrust.senders).toEqual([sender('bob@example.test')]);
	});

	it('blocks remote images after a failed read and throughout retry until the sender is confirmed', async () => {
		const alice = 'alice@example.test';
		const bob = 'bob@example.test';
		const retry = Promise.withResolvers<Response>();
		const fetchMock = vi.fn()
			.mockResolvedValueOnce(response({ senders: [sender(alice), sender(bob)] }, false, 503))
			.mockReturnValueOnce(retry.promise);
		vi.stubGlobal('fetch', fetchMock);

		// Even a well-formed allowlist in an error response grants no trust.
		await imageTrust.ensureLoaded();
		expect(imageTrust.loaded).toBe(false);
		expect(imageTrust.has(alice)).toBe(false);
		expect(imageTrust.has(bob)).toBe(false);

		const pending = imageTrust.ensureLoaded();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(imageTrust.loaded).toBe(false);
		expect(imageTrust.has(alice)).toBe(false);
		expect(imageTrust.has(bob)).toBe(false);

		retry.resolve(response({ senders: [sender(alice)] }));
		await pending;
		expect(imageTrust.loaded).toBe(true);
		expect(imageTrust.has(alice)).toBe(true);
		expect(imageTrust.has(bob)).toBe(false);
	});

	it('drops a stale in-flight load response after reset and retries fresh', async () => {
		const stale = Promise.withResolvers<Response>();
		const fetchMock = vi
			.fn()
			.mockReturnValueOnce(stale.promise)
			.mockResolvedValueOnce(response({ senders: [sender('bob@example.test')] }));
		vi.stubGlobal('fetch', fetchMock);

		const pending = imageTrust.ensureLoaded();
		imageTrust.reset();
		stale.resolve(response({ senders: [sender('alice@example.test')] }));
		await pending;
		expect(imageTrust.loaded).toBe(false);
		expect(imageTrust.senders).toEqual([]);

		await imageTrust.ensureLoaded();
		expect(fetchMock).toHaveBeenCalledTimes(2);
		expect(imageTrust.loaded).toBe(true);
		expect(imageTrust.senders).toEqual([sender('bob@example.test')]);
	});

	it('rejects a malformed trusted-senders payload and keeps the cache unloaded', async () => {
		const fetchMock = vi
			.fn()
			.mockResolvedValueOnce(response({ senders: [{ sender: 42 }] }))
			.mockResolvedValueOnce(response({ senders: 'alice@example.test' }))
			.mockResolvedValueOnce(response({ senders: [sender('alice@example.test')] }));
		vi.stubGlobal('fetch', fetchMock);

		await imageTrust.ensureLoaded();
		expect(imageTrust.loaded).toBe(false);
		expect(imageTrust.senders).toEqual([]);

		await imageTrust.ensureLoaded();
		expect(imageTrust.loaded).toBe(false);
		expect(imageTrust.senders).toEqual([]);

		await imageTrust.ensureLoaded();
		expect(fetchMock).toHaveBeenCalledTimes(3);
		expect(imageTrust.loaded).toBe(true);
		expect(imageTrust.senders).toEqual([sender('alice@example.test')]);
	});

	it('never restores an optimistic sender when both the add and removal fail', async () => {
		const alice = 'alice@example.test';
		imageTrust.loaded = true;
		const post = Promise.withResolvers<Response>();
		const deletion = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(post.promise).mockReturnValueOnce(deletion.promise)
			.mockResolvedValueOnce(response({ senders: [] })));
		const adding = imageTrust.add(alice);
		const removing = imageTrust.remove(alice.toUpperCase());
		post.resolve(response({}, false, 400));
		await expect(adding).rejects.toThrow();
		deletion.resolve(response({}, false, 400));
		await expect(removing).rejects.toThrow();
		expect(imageTrust.has(alice)).toBe(false);
		expect(imageTrust.loaded).toBe(false);
		await imageTrust.ensureLoaded();
		expect(imageTrust.loaded).toBe(true);
		expect(imageTrust.has(alice)).toBe(false);
	});

	it.each([true, false])('keeps a confirmed add despite an older failure (intervening removal %s)', async remove => {
		const alice = 'alice@example.test';
		imageTrust.loaded = true;
		const first = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(first.promise).mockResolvedValue(response({})));
		const pending = imageTrust.add(alice);
		if (remove) await imageTrust.remove(alice);
		await imageTrust.add(alice);
		first.resolve(response({}, false, 400));
		await expect(pending).rejects.toThrow();
		expect(imageTrust.has(alice)).toBe(true);
	});

	it('discards a snapshot taken during a pending add even if it arrives after confirmation', async () => {
		const alice = 'alice@example.test';
		const post = Promise.withResolvers<Response>();
		const read = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(post.promise).mockReturnValueOnce(read.promise));
		const adding = imageTrust.add(alice);
		const loading = imageTrust.ensureLoaded();
		post.resolve(response({ sender: alice }));
		await adding;
		read.resolve(response({ senders: [] }));
		await loading;
		expect(imageTrust.has(alice)).toBe(true);
		expect(imageTrust.loaded).toBe(false);
	});

	it.each([400, 500])('waits for both removals before rolling back a sender (last status %i)', async status => {
		const alice = 'alice@example.test';
		imageTrust.loaded = true;
		imageTrust.senders = [sender(alice)];
		const first = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(first.promise)
			.mockResolvedValueOnce(response({}, false, 400)));
		const pending = imageTrust.remove(alice);
		await expect(imageTrust.remove(alice.toUpperCase())).rejects.toThrow();
		expect(imageTrust.has(alice)).toBe(false);
		first.resolve(response({}, false, status));
		await expect(pending).rejects.toThrow();
		expect(imageTrust.senders).toEqual(status === 400 ? [sender(alice)] : []);
		expect(imageTrust.loaded).toBe(status === 400);
	});

	it('discards a trusted-sender read while the first of two removals is still pending', async () => {
		const alice = 'alice@example.test';
		const first = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(first.promise)
			.mockResolvedValueOnce(response({}, false, 400))
			.mockResolvedValueOnce(response({ senders: [sender(alice)] })));
		const pending = imageTrust.remove(alice);
		await expect(imageTrust.remove(alice)).rejects.toThrow();
		await imageTrust.ensureLoaded();
		first.resolve(response({}));
		await pending;
		expect(imageTrust.has(alice)).toBe(false);
		expect(imageTrust.loaded).toBe(false);
	});

	it.each(['before', 'after'])('discards a read settling %s a DELETE superseded by a failed re-add', async when => {
		const alice = 'alice@example.test';
		const deletion = Promise.withResolvers<Response>();
		const read = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(deletion.promise)
			.mockResolvedValueOnce(response({}, false, 400)).mockReturnValueOnce(read.promise)
			.mockResolvedValueOnce(response({ senders: [] })));
		const removing = imageTrust.remove(alice);
		await expect(imageTrust.add(alice)).rejects.toThrow();
		const loading = imageTrust.ensureLoaded();
		if (when === 'after') {
			deletion.resolve(response({}));
			await removing;
		}
		read.resolve(response({ senders: [sender(alice)] }));
		await loading;
		expect(imageTrust.has(alice)).toBe(false);
		expect(imageTrust.loaded).toBe(false);
		if (when === 'before') {
			deletion.resolve(response({}));
			await removing;
		}
		await imageTrust.ensureLoaded();
		expect(imageTrust.loaded).toBe(true);
		expect(imageTrust.has(alice)).toBe(false);
	});

	it('rechecks a previously trusted sender when removal and re-add are both refused', async () => {
		const alice = 'alice@example.test';
		imageTrust.loaded = true;
		imageTrust.senders = [sender(alice)];
		const deletion = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn().mockReturnValueOnce(deletion.promise)
			.mockResolvedValueOnce(response({}, false, 400))
			.mockResolvedValueOnce(response({ senders: [sender(alice)] })));
		const removing = imageTrust.remove(alice);
		await expect(imageTrust.add(alice)).rejects.toThrow();
		deletion.resolve(response({}, false, 400));
		await expect(removing).rejects.toThrow();
		expect(imageTrust.has(alice)).toBe(false);
		expect(imageTrust.loaded).toBe(false);
		await imageTrust.ensureLoaded();
		expect(imageTrust.has(alice)).toBe(true);
	});

	it('does not restore a sender after a newer removal of the same address succeeded', async () => {
		const alice = 'alice@example.test';
		imageTrust.loaded = true;
		imageTrust.senders = [sender(alice)];
		const first = Promise.withResolvers<Response>();
		vi.stubGlobal('fetch', vi.fn()
			.mockReturnValueOnce(first.promise)
			.mockResolvedValueOnce(response({})));

		const pending = imageTrust.remove(alice);
		await imageTrust.remove(alice.toUpperCase());
		first.resolve(response({}, false, 400));
		await expect(pending).rejects.toThrow('Request failed (400)');
		expect(imageTrust.has(alice)).toBe(false);
		expect(imageTrust.loaded).toBe(true);
	});

	it.each([
		{ starts: 'before', ends: 'after' },
		{ starts: 'during', ends: 'during' },
		{ starts: 'during', ends: 'after' }
	])(
		'discards a GET starting $starts and ending $ends an uncached DELETE',
		async ({ starts, ends }) => {
			const alice = 'alice@example.test';
			const read = Promise.withResolvers<Response>();
			const deletion = Promise.withResolvers<Response>();
			vi.stubGlobal('fetch', vi.fn((_input: RequestInfo | URL, init?: RequestInit) =>
				init?.method === 'DELETE' ? deletion.promise : read.promise
			));

			const earlier = starts === 'before' ? imageTrust.ensureLoaded() : null;
			const removing = imageTrust.remove(alice);
			const loading = earlier ?? imageTrust.ensureLoaded();
			if (ends === 'after') {
				deletion.resolve(response({}));
				await removing;
			}
			read.resolve(response({ senders: [sender(alice)] }));
			await loading;
			expect(imageTrust.has(alice)).toBe(false);
			expect(imageTrust.loaded).toBe(false);
			if (ends === 'during') {
				deletion.resolve(response({}));
				await removing;
			}
		}
	);

	it('rolls back only the sender whose removal failed without resurrecting another removal', async () => {
		imageTrust.loaded = true;
		imageTrust.senders = [sender('alice@example.test'), sender('bob@example.test')];
		const aliceDelete = Promise.withResolvers<Response>();
		vi.stubGlobal(
			'fetch',
			vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
				const url = String(input);
				if (init?.method === 'DELETE' && url.includes('alice%40example.test')) {
					return aliceDelete.promise;
				}
				if (init?.method === 'DELETE' && url.includes('bob%40example.test')) {
					return Promise.resolve(response({ status: 'ok' }));
				}
				throw new Error(`Unexpected fetch: ${url}`);
			})
		);

		const failingRemoval = imageTrust.remove('alice@example.test');
		await imageTrust.remove('bob@example.test');
		expect(imageTrust.senders).toEqual([]);
		// An explicit 4xx refusal means the server did not revoke trust, so the
		// optimistic removal rolls back for that sender only.
		aliceDelete.resolve(response({}, false, 400));
		await expect(failingRemoval).rejects.toThrow('Request failed (400)');

		// Only Alice failed, so only Alice comes back; Bob's confirmed removal stays.
		expect(imageTrust.senders).toEqual([sender('alice@example.test')]);
		expect(imageTrust.loaded).toBe(true);
	});

	it.each([
		{ label: 'an HTTP 500', fail: () => Promise.resolve(response({}, false, 500)) },
		{ label: 'an HTTP 404', fail: () => Promise.resolve(response({}, false, 404)) },
		{
			label: 'a network TypeError',
			fail: () => Promise.reject(new TypeError('Failed to fetch'))
		},
		{
			label: 'an AbortError',
			fail: () =>
				Promise.reject(new DOMException('The operation was aborted.', 'AbortError'))
		}
	])(
		'keeps the row removed and invalidates the cache when DELETE fails with $label',
		async ({ fail }) => {
			imageTrust.loaded = true;
			imageTrust.senders = [sender('alice@example.test')];
			let gets = 0;
			const fetchMock = vi.fn((input: RequestInfo | URL, init?: RequestInit) => {
				if (init?.method === 'DELETE') {
					expect(String(input)).toContain('alice%40example.test');
					return fail();
				}
				gets += 1;
				return Promise.resolve(response({ senders: [sender('bob@example.test')] }));
			});
			vi.stubGlobal('fetch', fetchMock);

			await expect(imageTrust.remove('alice@example.test')).rejects.toThrow();

			expect(fetchMock).toHaveBeenCalledTimes(1);
			expect(imageTrust.has('alice@example.test')).toBe(false);
			expect(imageTrust.senders).toEqual([]);
			expect(imageTrust.loaded).toBe(false);

			// The cache was invalidated, so the next call re-reads backend truth.
			await imageTrust.ensureLoaded();
			expect(gets).toBe(1);
			expect(imageTrust.loaded).toBe(true);
			expect(imageTrust.senders).toEqual([sender('bob@example.test')]);
		}
	);

	it('does not let an older in-flight load erase a sender added while loading', async () => {
		const stale = Promise.withResolvers<Response>();
		vi.stubGlobal(
			'fetch',
			vi.fn((_input: RequestInfo | URL, init?: RequestInit) => {
				if (init?.method === 'POST') return Promise.resolve(response({ sender: 'new@example.test' }));
				return stale.promise;
			})
		);

		const pending = imageTrust.ensureLoaded();
		await imageTrust.add('new@example.test');
		expect(imageTrust.senders.map((r) => r.sender)).toEqual(['new@example.test']);

		stale.resolve(response({ senders: [sender('old@example.test')] }));
		await pending;

		expect(imageTrust.senders.map((r) => r.sender)).toEqual(['new@example.test']);
		expect(imageTrust.loaded).toBe(false);
	});

	it('clears cached trusted senders on auth session teardown', () => {
		expect(auth.register).toHaveBeenCalled();
		expect(auth.teardown).toBeTypeOf('function');
		imageTrust.loaded = true;
		imageTrust.senders = [sender('alice@example.test')];

		auth.teardown!();

		expect(imageTrust.loaded).toBe(false);
		expect(imageTrust.senders).toEqual([]);
	});
});
