import { createHash, webcrypto } from 'node:crypto';
import { afterEach, describe, expect, it, vi } from 'vitest';
import {
	emptyShellGenerationState,
	SHELL_MANIFEST_PATH,
	SHELL_STATE_CACHE,
	SHELL_STATE_KEY,
	shellCacheName,
	type ShellGenerationState,
} from './lib/native/sw-generation';

vi.mock('$service-worker', () => ({ build: ['/public.js'], files: [], version: 'test' }));

const BUILD = 'test';
const OLD = 'previous';
const START = 100_000;
const WINDOW = 15_000;

function installed(activatedAt: number | null = null, fallback = false): ShellGenerationState {
	return {
		...emptyShellGenerationState(),
		candidateBuildId: BUILD,
		candidateActivatedAtMs: activatedAt,
		currentBuildId: fallback ? OLD : null,
		generations: {
			[BUILD]: { buildId: BUILD, members: ['/index.html', '/public.js'], acknowledged: false },
			...(fallback ? { [OLD]: { buildId: OLD, members: ['/index.html'], acknowledged: true } } : {}),
		},
	};
}

type WorkerListener = (event: {
	request?: Request;
	data?: unknown;
	waitUntil: (promise: Promise<unknown>) => void;
	respondWith: (promise: Promise<Response>) => void;
}) => void;

async function worker(state = installed()) {
	vi.resetModules();
	vi.useFakeTimers();
	vi.setSystemTime(START);
	const listeners = new Map<string, WorkerListener>();
	const at = (pathname: string) => new URL(pathname, location.origin).href;
	const key = (input: Request | string) => at(typeof input === 'string' ? input : input.url);
	const entries = new Map<string, Map<string, Response>>([
		[SHELL_STATE_CACHE, new Map([[at(SHELL_STATE_KEY), new Response(JSON.stringify(state))]])],
		[shellCacheName(BUILD), new Map([[at('/index.html'), new Response('candidate')]])],
	]);
	if (state.currentBuildId === OLD) {
		entries.set(shellCacheName(OLD), new Map([[at('/index.html'), new Response('previous')]]));
	}
	const beforePut = vi.fn(async (_name: string, _key: string, _response: Response) => {});
	const storage = {
		keys: vi.fn(async () => [...entries.keys()]),
		delete: vi.fn(async (name: string) => entries.delete(name)),
		has: vi.fn(async (name: string) => entries.has(name)),
		match: vi.fn(async (input: Request | string, options: { cacheName: string }) =>
			entries.get(options.cacheName)?.get(key(input))?.clone()),
		open: vi.fn(async (name: string) => {
			const cache = entries.get(name) ?? new Map<string, Response>();
			entries.set(name, cache);
			return {
				match: async (input: Request | string) => cache.get(key(input))?.clone(),
				put: async (input: Request | string, response: Response) => {
					await beforePut(name, key(input), response.clone());
					cache.set(key(input), response.clone());
				},
			};
		}),
	};
	const claim = vi.fn(async () => {});
	const matchAll = vi.fn(async (_options: ClientQueryOptions): Promise<WindowClient[]> => []);
	const network = vi.fn(async (_request: Request | string) => new Response('network'));
	vi.stubGlobal('self', {
		location,
		addEventListener: (name: string, listener: WorkerListener) => listeners.set(name, listener),
		clients: { claim, matchAll },
		skipWaiting: vi.fn(async () => {}),
	});
	vi.stubGlobal('caches', storage);
	vi.stubGlobal('fetch', network);
	await import('./service-worker');

	function emit(type: string, event: { request?: Request; data?: unknown } = {}) {
		const extensions: Promise<unknown>[] = [];
		let response: Promise<Response> | undefined;
		const listener = listeners.get(type);
		if (!listener) throw new Error('Missing worker listener for ' + type);
		listener({
			...event,
			waitUntil: (promise) => extensions.push(promise),
			respondWith: (promise) => { response = promise; },
		});
		return { response, extensions };
	}

	return {
		emit, at, beforePut, entries, storage, claim, matchAll, network,
		readState: async (): Promise<ShellGenerationState> => {
			const response = entries.get(SHELL_STATE_CACHE)?.get(at(SHELL_STATE_KEY));
			if (!response) throw new Error('Missing stored generation');
			return response.clone().json();
		},
		get(pathname: string, navigation = false) {
			const request = new Request(at(pathname));
			if (navigation) Object.defineProperty(request, 'mode', { value: 'navigate' });
			const result = emit('fetch', { request });
			if (!result.response) throw new Error('Worker did not handle ' + pathname);
			return { ...result, response: result.response };
		},
		mounted(buildId = BUILD, protocolVersion = 1) {
			return emit('message', { data: { type: 'SETJOIN_SHELL_MOUNTED', buildId, protocolVersion } });
		},
	};
}

afterEach(() => {
	vi.restoreAllMocks();
	vi.useRealTimers();
	vi.unstubAllGlobals();
});

describe('service worker generation lifecycle', () => {
	it('commits activation before claim and lets an ordinary GET and mounted message run during claim', async () => {
		const sw = await worker();
		const writing = Promise.withResolvers<void>();
		const finishPut = Promise.withResolvers<void>();
		const claiming = Promise.withResolvers<void>();
		const finishClaim = Promise.withResolvers<void>();
		sw.beforePut.mockImplementation(async (name, _key, response) => {
			if (name === SHELL_STATE_CACHE && (await response.json()).candidateActivatedAtMs === START) {
				writing.resolve();
				await finishPut.promise;
			}
		});
		sw.claim.mockImplementation(async () => {
			claiming.resolve();
			await finishClaim.promise;
		});

		const activation = sw.emit('activate');
		try {
			await Promise.race([writing.promise, claiming.promise]);
			expect(sw.claim).not.toHaveBeenCalled();
			expect((await sw.readState()).candidateActivatedAtMs).toBeNull();
			finishPut.resolve();
			await claiming.promise;
			expect((await sw.readState()).candidateActivatedAtMs).toBe(START);

			const request = sw.get('/health');
			const mounted = sw.mounted();
			expect(await (await request.response).text()).toBe('network');
			await Promise.all([...request.extensions, ...mounted.extensions]);
			expect(await sw.readState()).toMatchObject({
				currentBuildId: BUILD, candidateBuildId: null, failedBuildId: null,
			});
		} finally {
			finishPut.resolve();
			finishClaim.resolve();
			await Promise.all(activation.extensions);
		}
		expect(sw.storage.delete).not.toHaveBeenCalledWith(shellCacheName(BUILD));
	});
	it('preserves the installed shell on a quota error, then fails a restarted candidate without a timestamp', async () => {
		const sw = await worker();
		sw.beforePut.mockRejectedValueOnce(new Error('quota'));
		const activation = sw.emit('activate');
		await expect(Promise.all(activation.extensions)).rejects.toThrow('quota');
		expect(sw.claim).not.toHaveBeenCalled();
		expect(await sw.readState()).toMatchObject({ candidateBuildId: BUILD, candidateActivatedAtMs: null, failedBuildId: null });
		expect(sw.entries.has(shellCacheName(BUILD))).toBe(true);

		const client = { url: sw.at('/inbox'), postMessage: vi.fn(), navigate: vi.fn() };
		sw.matchAll.mockResolvedValue([client as unknown as WindowClient]);
		const request = sw.get('/health');
		expect(await (await request.response).text()).toBe('network');
		await Promise.all(request.extensions);
		expect(await sw.readState()).toMatchObject({ candidateBuildId: null, failedBuildId: BUILD });
		expect(client.postMessage).toHaveBeenCalledExactlyOnceWith({
			type: 'SETJOIN_CANDIDATE_FAILED', protocolVersion: 1, buildId: BUILD, previousBuildId: null,
		});
		expect(client.navigate).not.toHaveBeenCalled();
		expect(sw.entries.has(shellCacheName(BUILD))).toBe(false);
		await expect(sw.get('/', true).response).rejects.toThrow('validated shell generation is unavailable');
		expect(sw.matchAll).toHaveBeenCalledTimes(1);
	});

	it.each([undefined, 'invalid', START + 1, START - WINDOW])(
		'leaves an invalid or expired stored activation unclaimable (%s)',
		async (timestamp) => {
			const state = { ...installed(), candidateActivatedAtMs: timestamp as number };
			const sw = await worker(state);
			await Promise.all(sw.emit('activate').extensions);
			expect(sw.claim).not.toHaveBeenCalled();
			expect(await sw.readState()).toMatchObject({
				candidateBuildId: null, currentBuildId: null, failedBuildId: BUILD,
			});
			expect(sw.beforePut).toHaveBeenCalledTimes(1);
		},
	);

	it('refuses an activation clock without a finite value', async () => {
		const sw = await worker();
		vi.spyOn(Date, 'now').mockReturnValue(NaN);
		await Promise.all(sw.emit('activate').extensions);
		expect(sw.claim).not.toHaveBeenCalled();
		expect(await sw.readState()).toMatchObject({ candidateBuildId: null, failedBuildId: BUILD });
	});

	it('keeps the original deadline across restart, repeated activation and an early timeout', async () => {
		const sw = await worker(installed(START));
		vi.setSystemTime(START + 1_000);
		const health = sw.get('/health');
		await health.response;
		await Promise.all(sw.emit('activate').extensions);
		expect((await sw.readState()).candidateActivatedAtMs).toBe(START);

		const now = vi.spyOn(Date, 'now').mockReturnValue(START + WINDOW - 1);
		await vi.advanceTimersByTimeAsync(WINDOW - 1_000);
		expect((await sw.readState()).candidateBuildId).toBe(BUILD);
		now.mockReturnValue(START + WINDOW);
		await vi.advanceTimersByTimeAsync(1);
		expect(await sw.readState()).toMatchObject({ candidateBuildId: null, failedBuildId: BUILD });
		expect(sw.storage.delete.mock.calls.filter(([name]) => name === shellCacheName(BUILD))).toHaveLength(1);
	});

	it('rechecks expiry after a failed timeout write without changing the original deadline', async () => {
		const sw = await worker(installed(START));
		await sw.get('/health').response;
		sw.beforePut.mockRejectedValueOnce(new Error('quota'));
		await vi.advanceTimersByTimeAsync(WINDOW);
		expect((await sw.readState()).candidateActivatedAtMs).toBe(START);
		expect(sw.entries.has(shellCacheName(BUILD))).toBe(true);
		const request = sw.get('/health');
		await request.response;
		await Promise.all(request.extensions);
		expect(await sw.readState()).toMatchObject({ candidateBuildId: null, failedBuildId: BUILD });
	});

	it('serializes a pre-deadline mount ahead of a later expiry check', async () => {
		const sw = await worker(installed(START, true));
		const putStarted = Promise.withResolvers<void>();
		const finishPut = Promise.withResolvers<void>();
		sw.beforePut.mockImplementationOnce(async () => {
			putStarted.resolve();
			await finishPut.promise;
		});
		const mounted = sw.mounted();
		await putStarted.promise;
		vi.setSystemTime(START + WINDOW);
		const request = sw.get('/health');
		finishPut.resolve();
		await request.response;
		await Promise.all([...mounted.extensions, ...request.extensions]);
		expect(await sw.readState()).toMatchObject({
			currentBuildId: BUILD, previousBuildId: OLD, candidateBuildId: null, failedBuildId: null,
		});
		expect(sw.beforePut).toHaveBeenCalledTimes(1);
		expect(sw.matchAll).not.toHaveBeenCalled();
		expect(sw.entries.has(shellCacheName(OLD))).toBe(true);
	});

	it('recovers once for controlled windows without blocking fallback responses or a reentrant fetch', async () => {
		const sw = await worker(installed(START, true));
		const navigation = Promise.withResolvers<void>();
		const attempted = Promise.withResolvers<void>();
		const clients = [
			{
				url: sw.at('/inbox'), postMessage: vi.fn(() => { throw new Error('closed'); }),
				navigate: vi.fn(async () => { throw new Error('navigation rejected'); }),
			},
			{
				url: sw.at('/'), postMessage: vi.fn(),
				navigate: vi.fn(async () => {
					attempted.resolve();
					expect(await (await sw.get('/health').response).text()).toBe('network');
					await navigation.promise;
				}),
			},
		];
		sw.matchAll.mockResolvedValue(clients as unknown as WindowClient[]);
		vi.setSystemTime(START + WINDOW);
		const reload = sw.get('/inbox', true);
		const otherRequest = sw.get('/health');
		const staleMount = sw.mounted();
		try {
			await attempted.promise;
			expect(await (await reload.response).text()).toBe('previous');
			expect(await (await otherRequest.response).text()).toBe('network');
			expect(await sw.readState()).toMatchObject({
				currentBuildId: OLD, candidateBuildId: null, failedBuildId: BUILD,
			});
		} finally {
			navigation.resolve();
			await Promise.all([...reload.extensions, ...otherRequest.extensions, ...staleMount.extensions]);
		}
		expect(sw.matchAll).toHaveBeenCalledExactlyOnceWith({ type: 'window', includeUncontrolled: false });
		expect(clients[0].navigate).toHaveBeenCalledExactlyOnceWith(sw.at('/inbox'));
		expect(clients[1].navigate).toHaveBeenCalledExactlyOnceWith(sw.at('/'));
		expect(clients[1].postMessage).toHaveBeenCalledExactlyOnceWith({
			type: 'SETJOIN_CANDIDATE_FAILED', protocolVersion: 1, buildId: BUILD, previousBuildId: OLD,
		});
		expect(sw.beforePut).toHaveBeenCalledTimes(1);
		expect(sw.storage.delete.mock.calls.filter(([name]) => name === shellCacheName(BUILD))).toHaveLength(1);
	});

	it('serves the retained shell when client enumeration fails and does not open a missing named cache', async () => {
		const sw = await worker(installed(START, true));
		sw.matchAll.mockRejectedValue(new Error('client list changed'));
		vi.setSystemTime(START + WINDOW);
		const request = sw.get('/', true);
		expect(await (await request.response).text()).toBe('previous');
		await Promise.all(request.extensions);
		sw.entries.delete(shellCacheName(OLD));
		const missing = sw.get('/', true);
		await expect(missing.response).rejects.toThrow('validated shell generation is unavailable');
		await Promise.all(missing.extensions);
		expect(sw.storage.open).not.toHaveBeenCalledWith(shellCacheName(OLD));
		expect(sw.matchAll).toHaveBeenCalledTimes(1);
	});

	it('does not recreate a deleted cache when an in-flight public response completes after expiry', async () => {
		const sw = await worker(installed(START, true));
		const started = Promise.withResolvers<void>();
		const payload = Promise.withResolvers<Response>();
		sw.network.mockImplementationOnce(async () => {
			started.resolve();
			return payload.promise;
		});
		const asset = sw.get('/public.js');
		await started.promise;
		vi.setSystemTime(START + WINDOW);
		const expiry = sw.get('/health');
		await expiry.response;
		await Promise.all(expiry.extensions);
		payload.resolve(new Response('public bytes'));
		expect(await (await asset.response).text()).toBe('public bytes');
		await Promise.all(asset.extensions);
		expect(sw.entries.has(shellCacheName(BUILD))).toBe(false);
		expect(sw.storage.open).not.toHaveBeenCalledWith(shellCacheName(BUILD));
		expect(sw.entries.get(shellCacheName(OLD))?.has(sw.at('/public.js'))).toBe(false);
	});

	it('caches a live public response and keeps protected or unknown GETs network-only', async () => {
		const sw = await worker(installed(START));
		const publicRequest = sw.get('/public.js');
		expect(await (await publicRequest.response).text()).toBe('network');
		await Promise.all(publicRequest.extensions);
		const cached = sw.get('/public.js');
		expect(await (await cached.response).text()).toBe('network');
		await Promise.all(cached.extensions);
		expect(sw.network).toHaveBeenCalledTimes(1);
		const protectedPaths = [
			'/jmap/download/x', '/auth/login', '/api/private', '/blobs/x', '/mail-attachment/x',
			'/api/upload', '/download/x', '/updates/channel',
		];
		for (const pathname of protectedPaths) {
			const request = sw.get(pathname);
			expect(await (await request.response).text()).toBe('network');
			await Promise.all(request.extensions);
		}
		expect(sw.network).toHaveBeenCalledTimes(1 + protectedPaths.length);
		expect([...sw.entries.get(shellCacheName(BUILD))!.keys()]).toEqual([
			sw.at('/index.html'), sw.at('/public.js'),
		]);
	});

	it('does not let a wrong build or protocol mount the exact candidate', async () => {
		const sw = await worker(installed(START));
		for (const request of [sw.mounted(OLD), sw.mounted(BUILD, 2)]) {
			expect(request.extensions).toHaveLength(0);
		}
		expect(await sw.readState()).toMatchObject({ currentBuildId: null, candidateBuildId: BUILD });
		const mounted = sw.mounted();
		await Promise.all(mounted.extensions);
		expect((await sw.readState()).currentBuildId).toBe(BUILD);
	});

	it('keeps a real installed shell untimed until activation and rolls back an incomplete install', async () => {
		const previous = installed(null, true);
		previous.candidateBuildId = null;
		delete previous.generations[BUILD];
		const sw = await worker(previous);
		const NativeRequest = Request;
		// Node's Request needs an absolute URL, while the worker can use its origin-relative paths.
		vi.stubGlobal('Request', class extends NativeRequest {
			constructor(input: RequestInfo | URL, init?: RequestInit) {
				super(typeof input === 'string' ? sw.at(input) : input, init);
			}
		});
		vi.stubGlobal('crypto', webcrypto);
		const html = 'validated shell';
		const manifest = {
			schemaVersion: 1, protocolVersion: 1, buildId: BUILD,
			members: [{ path: '/index.html', identityBytes: html.length, sha256: createHash('sha256').update(html).digest('hex') }],
		};
		sw.network.mockImplementation(async (input) => {
			const url = typeof input === 'string' ? sw.at(input) : input.url;
			const response = new Response(url.endsWith(SHELL_MANIFEST_PATH) ? JSON.stringify(manifest) : html);
			Object.defineProperty(response, 'url', { value: url });
			return response;
		});

		sw.beforePut.mockRejectedValueOnce(new Error('cache quota'));
		const failed = sw.emit('install');
		await expect(Promise.all(failed.extensions)).rejects.toThrow('cache quota');
		expect(await sw.readState()).toEqual(previous);
		expect(sw.entries.has(shellCacheName(BUILD))).toBe(false);
		expect(sw.entries.has(shellCacheName(OLD))).toBe(true);

		await Promise.all(sw.emit('install').extensions);
		await vi.advanceTimersByTimeAsync(WINDOW * 2);
		expect(await sw.readState()).toMatchObject({
			currentBuildId: OLD, candidateBuildId: BUILD, candidateActivatedAtMs: null, failedBuildId: null,
		});
		expect(await sw.entries.get(shellCacheName(BUILD))?.get(sw.at('/index.html'))?.clone().text()).toBe(html);
		expect(sw.claim).not.toHaveBeenCalled();
		await Promise.all(sw.emit('activate').extensions);
		expect((await sw.readState()).candidateActivatedAtMs).toBe(START + WINDOW * 2);
		expect(sw.claim).toHaveBeenCalledTimes(1);
	});

	it('rechecks expiration after a slow navigation failure before serving the retained shell', async () => {
		const sw = await worker(installed(START, true));
		const starting = Promise.withResolvers<void>();
		const network = Promise.withResolvers<Response>();
		sw.network.mockImplementationOnce(async () => {
			starting.resolve();
			return network.promise;
		});
		const load = sw.get('/inbox', true);
		await starting.promise;
		vi.setSystemTime(START + WINDOW);
		network.reject(new Error('network failure'));
		expect(await (await load.response).text()).toBe('previous');
		await Promise.all(load.extensions);
		expect(await sw.readState()).toMatchObject({ currentBuildId: OLD, candidateBuildId: null, failedBuildId: BUILD });
		expect(sw.matchAll).toHaveBeenCalledTimes(1);
	});
});
