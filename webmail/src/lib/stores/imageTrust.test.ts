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
		aliceDelete.reject(new Error('temporary delete failure'));
		await expect(failingRemoval).rejects.toThrow('temporary delete failure');

		// Only Alice failed, so only Alice comes back; Bob's confirmed removal stays.
		expect(imageTrust.senders).toEqual([sender('alice@example.test')]);
	});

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
