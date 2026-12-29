import { afterEach, describe, expect, it, vi } from 'vitest';

import { installServiceWorkerGenerationCoordinator } from './sw-coordinator';

afterEach(() => {
	vi.restoreAllMocks();
	vi.unstubAllGlobals();
});

function worker() {
	return { postMessage: vi.fn() };
}

function setupPage(
	controller: ReturnType<typeof worker> | null = null,
	waiting: ReturnType<typeof worker> | null = null,
	installing: EventTarget | null = null,
) {
	const registration = Object.assign(new EventTarget(), { waiting, installing });
	const serviceWorker = Object.assign(new EventTarget(), {
		controller,
		ready: Promise.resolve(registration),
		getRegistration: vi.fn().mockResolvedValue(registration),
	});
	const frames: FrameRequestCallback[] = [];
	vi.stubGlobal('navigator', { serviceWorker });
	vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => frames.push(callback));
	const visibility = vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
	return {
		registration,
		getRegistration: serviceWorker.getRegistration,
		visibility,
		claim(next: ReturnType<typeof worker>) {
			serviceWorker.controller = next;
			serviceWorker.dispatchEvent(new Event('controllerchange'));
		},
		paintFrame() {
			const frame = frames.shift();
			if (!frame) throw new Error('no paint frame queued');
			frame(0);
		},
	};
}

const mounted = { type: 'SETJOIN_SHELL_MOUNTED', protocolVersion: 1, buildId: 'build-1' };

function stubCandidate() {
	const json = vi.fn().mockResolvedValue({ protocolVersion: 1, buildId: 'build-2' });
	vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
		ok: true, redirected: false, url: location.origin + '/critical-shell.v1.json', json,
	}));
	return json;
}

describe('service worker generation coordinator', () => {
	it('stays inactive when browser policy blocks access to the service worker container', () => {
		const read = vi.fn(() => { throw new DOMException('Access denied', 'SecurityError'); });
		vi.stubGlobal('navigator', Object.defineProperty({}, 'serviceWorker', { get: read }));
		vi.stubGlobal('fetch', vi.fn());

		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		coordinator.setSafeToActivate(true);
		coordinator.dispose();
		expect(read).toHaveBeenCalledOnce();
		expect(fetch).not.toHaveBeenCalled();
	});

	it('acknowledges the mounted executable build without exposing identity', async () => {
		const postMessage = vi.fn();
		const registration = new EventTarget() as ServiceWorkerRegistration;
		Object.defineProperties(registration, { waiting: { value: null }, installing: { value: null } });
		vi.stubGlobal('requestAnimationFrame', (callback: FrameRequestCallback) => { callback(0); return 1; });
		vi.stubGlobal('navigator', {
			serviceWorker: Object.assign(new EventTarget(), {
				controller: { postMessage },
				ready: Promise.resolve(registration),
				getRegistration: vi.fn().mockResolvedValue(registration),
			}),
		});
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await vi.waitFor(() => expect(postMessage).toHaveBeenCalledWith({
			type: 'SETJOIN_SHELL_MOUNTED', protocolVersion: 1, buildId: 'build-1',
		}));
		expect(JSON.stringify(postMessage.mock.calls)).not.toMatch(/user|mailbox|token/i);
		coordinator.dispose();
	});

	it.each(['before paint', 'after paint'])('acknowledges first control arriving %s only once per controller', async (order) => {
		const page = setupPage();
		const controller = worker();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await Promise.resolve();

		page.paintFrame();
		if (order === 'before paint') {
			page.claim(controller);
			page.claim(controller);
			expect(controller.postMessage).not.toHaveBeenCalled();
		}
		page.paintFrame();
		if (order === 'after paint') {
			expect(controller.postMessage).not.toHaveBeenCalled();
			page.claim(controller);
			expect(controller.postMessage.mock.calls).toEqual([[mounted]]);
		}
		page.claim(controller);
		expect(controller.postMessage.mock.calls).toEqual([[mounted]]);

		const nextController = worker();
		page.claim(nextController);
		page.claim(controller);
		expect(nextController.postMessage.mock.calls).toEqual([[mounted]]);
		expect(controller.postMessage.mock.calls).toEqual([[mounted]]);
		coordinator.dispose();
	});

	it('suppresses an acknowledgement after disposal while paint and first control are pending', async () => {
		const page = setupPage();
		const controller = worker();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await Promise.resolve();
		page.paintFrame();
		coordinator.dispose();
		page.claim(controller);
		page.paintFrame();
		page.claim(controller);
		expect(controller.postMessage).not.toHaveBeenCalled();
	});

	it.each(['hidden', 'replaced'])('rechecks the activation boundary after discovery (%s)', async (change) => {
		const controller = worker();
		const waiting = worker();
		const page = setupPage(controller, waiting);
		const json = stubCandidate();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await Promise.resolve();
		if (change === 'hidden') page.visibility.mockReturnValue('hidden');
		else page.registration.waiting = worker();
		await vi.waitFor(() => expect(json).toHaveBeenCalledOnce());
		page.paintFrame();
		page.paintFrame();
		expect(waiting.postMessage).not.toHaveBeenCalled();
		expect(controller.postMessage.mock.calls).toEqual([[mounted]]);
		coordinator.dispose();
	});

	it.each(['returns empty', 'rejects'])('keeps watching the ready registration when an earlier lookup %s', async (outcome) => {
		const page = setupPage();
		if (outcome === 'rejects') page.getRegistration.mockRejectedValueOnce(new Error('registration unavailable'));
		else page.getRegistration.mockResolvedValueOnce(undefined);
		stubCandidate();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		try {
			coordinator.setSafeToActivate(true);
			expect(page.getRegistration).toHaveBeenCalledOnce();
			await Promise.resolve();
			expect(fetch).not.toHaveBeenCalled();

			const installing = new EventTarget();
			page.registration.installing = installing;
			page.registration.dispatchEvent(new Event('updatefound'));
			const waiting = worker();
			page.registration.waiting = waiting;
			installing.dispatchEvent(new Event('statechange'));
			await vi.waitFor(() => expect(waiting.postMessage).toHaveBeenCalledWith({
				type: 'SETJOIN_ACTIVATE_CANDIDATE', protocolVersion: 1, buildId: 'build-2',
			}));
		} finally {
			coordinator.dispose();
		}
	});

	it('observes an installation already in progress and requests activation once across overlapping checks', async () => {
		const installing = new EventTarget();
		const page = setupPage(null, null, installing);
		stubCandidate();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await Promise.resolve();
		const waiting = worker();
		page.registration.waiting = waiting;
		installing.dispatchEvent(new Event('statechange'));
		expect(fetch).toHaveBeenCalledOnce();
		coordinator.setSafeToActivate(true);
		await vi.waitFor(() => expect(waiting.postMessage.mock.calls).toEqual([[
			{ type: 'SETJOIN_ACTIVATE_CANDIDATE', protocolVersion: 1, buildId: 'build-2' },
		]]));
		coordinator.dispose();
	});

	it('ignores a late older manifest for the same waiting worker when recording the reload', async () => {
		const waiting = worker();
		const page = setupPage(null, waiting);
		const reload = vi.fn();
		const setItem = vi.fn();
		vi.stubGlobal('location', { origin: location.origin, reload });
		vi.stubGlobal('sessionStorage', { getItem: () => null, setItem });
		let finishFirst!: (value: { protocolVersion: number; buildId: string }) => void;
		const first = new Promise<{ protocolVersion: number; buildId: string }>((resolve) => { finishFirst = resolve; });
		const json = stubCandidate().mockReturnValueOnce(first);
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		try {
			await vi.waitFor(() => expect(json).toHaveBeenCalledOnce());
			coordinator.setSafeToActivate(true);
			await vi.waitFor(() => expect(waiting.postMessage).toHaveBeenCalledWith({
				type: 'SETJOIN_ACTIVATE_CANDIDATE', protocolVersion: 1, buildId: 'build-2',
			}));
			finishFirst({ protocolVersion: 1, buildId: 'build-1' });
			await first;
			await Promise.resolve();
			page.claim(waiting);
			expect(waiting.postMessage).toHaveBeenCalledOnce();
			expect(setItem.mock.calls).toEqual([['setjoin-sw-reload-v1:build-2', '1']]);
			expect(reload).toHaveBeenCalledOnce();
		} finally {
			coordinator.dispose();
		}
	});

	it('does not reload for a controller other than the requested worker', async () => {
		const waiting = worker();
		const page = setupPage(null, waiting);
		const reload = vi.fn();
		vi.stubGlobal('location', { origin: location.origin, reload });
		vi.stubGlobal('sessionStorage', { getItem: () => null, setItem: vi.fn() });
		stubCandidate();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await vi.waitFor(() => expect(waiting.postMessage).toHaveBeenCalledOnce());
		const other = worker();
		page.claim(other);
		page.paintFrame();
		page.paintFrame();
		expect(reload).not.toHaveBeenCalled();
		expect(other.postMessage.mock.calls).toEqual([[mounted]]);
		coordinator.dispose();
	});

	it('defers reload if work starts between the activation request and control change', async () => {
		const waiting = worker();
		const page = setupPage(null, waiting);
		const reload = vi.fn();
		vi.stubGlobal('location', { origin: location.origin, reload });
		vi.stubGlobal('sessionStorage', { getItem: () => null, setItem: vi.fn() });
		stubCandidate();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await vi.waitFor(() => expect(waiting.postMessage).toHaveBeenCalledOnce());
		coordinator.setSafeToActivate(false);
		page.claim(waiting);
		expect(reload).not.toHaveBeenCalled();
		coordinator.setSafeToActivate(true);
		expect(reload).toHaveBeenCalledOnce();
		expect(waiting.postMessage).toHaveBeenCalledOnce();
		coordinator.dispose();
	});

	it.each(['getItem', 'setItem'] as const)('defers reload when session storage %s fails', async (operation) => {
		const waiting = worker();
		const page = setupPage(null, waiting);
		const reload = vi.fn();
		vi.stubGlobal('location', { origin: location.origin, reload });
		const storage = { getItem: vi.fn(() => null), setItem: vi.fn() };
		storage[operation].mockImplementationOnce(() => { throw new Error('storage unavailable'); });
		vi.stubGlobal('sessionStorage', storage);
		stubCandidate();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		try {
			await vi.waitFor(() => expect(waiting.postMessage).toHaveBeenCalledOnce());
			page.claim(waiting);
			expect(storage[operation]).toHaveBeenCalledOnce();
			expect(reload).not.toHaveBeenCalled();
			coordinator.setSafeToActivate(true);
			expect(storage.setItem).toHaveBeenCalledWith('setjoin-sw-reload-v1:build-2', '1');
			expect(reload).toHaveBeenCalledOnce();
		} finally {
			coordinator.dispose();
		}
	});

	it('defers reload while a shadow host contains the focused editor', async () => {
		const waiting = worker();
		const page = setupPage(null, waiting);
		const reload = vi.fn();
		vi.stubGlobal('location', { origin: location.origin, reload });
		vi.stubGlobal('sessionStorage', { getItem: () => null, setItem: vi.fn() });
		stubCandidate();
		const host = document.createElement('div');
		const root = host.attachShadow({ mode: 'open' });
		const editor = document.createElement('textarea');
		root.append(editor);
		document.body.append(host);
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		try {
			await vi.waitFor(() => expect(waiting.postMessage).toHaveBeenCalledOnce());
			editor.focus();
			expect(document.activeElement).toBe(host);
			expect(root.activeElement).toBe(editor);
			page.claim(waiting);
			expect(reload).not.toHaveBeenCalled();
			editor.blur();
			coordinator.setSafeToActivate(true);
			expect(reload).toHaveBeenCalledOnce();
		} finally {
			coordinator.dispose();
			host.remove();
		}
	});

	it.each([
		['div', ''],
		['div', 'plaintext-only'],
		['iframe', null],
	] as const)('waits for focus to leave editable work before reloading (%s, contenteditable=%j)', async (tag, mode) => {
		const waiting = worker();
		const page = setupPage(null, waiting);
		const reload = vi.fn();
		vi.stubGlobal('location', { origin: location.origin, reload });
		vi.stubGlobal('sessionStorage', { getItem: () => null, setItem: vi.fn() });
		stubCandidate();
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		try {
			await vi.waitFor(() => expect(waiting.postMessage).toHaveBeenCalledOnce());
			page.paintFrame();
			page.paintFrame();
			const editor = document.createElement(tag);
			if (mode !== null) editor.setAttribute('contenteditable', mode);
			const focus = vi.spyOn(document, 'activeElement', 'get').mockReturnValue(editor);
			page.claim(waiting);
			expect(reload).not.toHaveBeenCalled();

			focus.mockReturnValue(document.body);
			document.dispatchEvent(new Event('focusout'));
			focus.mockReturnValue(document.createElement('textarea'));
			page.paintFrame();
			expect(reload).not.toHaveBeenCalled();

			focus.mockReturnValue(document.body);
			document.dispatchEvent(new Event('focusout'));
			page.paintFrame();
			expect(reload).toHaveBeenCalledOnce();
		} finally {
			coordinator.dispose();
		}
	});

	it.each([
		{ protocolVersion: 2, buildId: 'foreign-build' },
		{ protocolVersion: 1, buildId: 123 },
	])('does not adopt an untrusted candidate envelope %j', async (envelope) => {
		const controller = worker();
		const waiting = worker();
		const page = setupPage(controller, waiting);
		const json = vi.fn().mockResolvedValue(envelope);
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
			ok: true,
			redirected: false,
			url: location.origin + '/critical-shell.v1.json',
			json,
		}));
		const coordinator = installServiceWorkerGenerationCoordinator('build-1');
		await vi.waitFor(() => expect(json).toHaveBeenCalledTimes(1));
		page.paintFrame();
		page.paintFrame();
		expect(waiting.postMessage).not.toHaveBeenCalled();
		expect(controller.postMessage.mock.calls).toEqual([[mounted]]);
		coordinator.dispose();
	});

	it('reloads once for the exact waiting build and leaves acknowledgement to the new document', async () => {
		const oldController = worker();
		const waiting = worker();
		const page = setupPage(oldController, waiting);
		const reload = vi.fn();
		const origin = location.origin;
		const storage = new Map<string, string>();
		vi.stubGlobal('location', { origin, reload });
		vi.stubGlobal('sessionStorage', {
			getItem: (key: string) => storage.get(key) ?? null,
			setItem: (key: string, value: string) => storage.set(key, value),
		});
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
			ok: true,
			redirected: false,
			url: origin + '/critical-shell.v1.json',
			json: async () => ({ protocolVersion: 1, buildId: 'build-2' }),
		}));
		const oldPage = installServiceWorkerGenerationCoordinator('build-1');
		await vi.waitFor(() => expect(waiting.postMessage.mock.calls).toEqual([[
			{ type: 'SETJOIN_ACTIVATE_CANDIDATE', protocolVersion: 1, buildId: 'build-2' },
		]]));

		page.claim(waiting);
		page.paintFrame();
		page.paintFrame();
		page.claim(waiting);
		expect(reload).toHaveBeenCalledTimes(1);
		expect([...storage.keys()]).toEqual(['setjoin-sw-reload-v1:build-2']);
		expect(oldController.postMessage).not.toHaveBeenCalled();
		expect(waiting.postMessage).toHaveBeenCalledTimes(1);
		oldPage.dispose();

		const updatedPage = installServiceWorkerGenerationCoordinator('build-2', false);
		await Promise.resolve();
		page.paintFrame();
		page.paintFrame();
		page.claim(waiting);
		expect(waiting.postMessage.mock.calls).toEqual([
			[{ type: 'SETJOIN_ACTIVATE_CANDIDATE', protocolVersion: 1, buildId: 'build-2' }],
			[{ ...mounted, buildId: 'build-2' }],
		]);
		expect(reload).toHaveBeenCalledTimes(1);
		updatedPage.dispose();
	});

	it('keeps a candidate waiting until the caller reports a safe boundary', async () => {
		const postMessage = vi.fn();
		const waiting = { postMessage } as unknown as ServiceWorker;
		const registration = new EventTarget() as ServiceWorkerRegistration;
		Object.defineProperties(registration, { waiting: { value: waiting }, installing: { value: null } });
		const serviceWorker = Object.assign(new EventTarget(), {
			controller: null,
			ready: Promise.resolve(registration),
			getRegistration: vi.fn().mockResolvedValue(registration),
		});
		vi.stubGlobal('navigator', { serviceWorker });
		vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
			ok: true,
			redirected: false,
			url: `${location.origin}/critical-shell.v1.json`,
			json: async () => ({ protocolVersion: 1, buildId: 'build-2' }),
		}));
		vi.spyOn(document, 'visibilityState', 'get').mockReturnValue('visible');
		const coordinator = installServiceWorkerGenerationCoordinator('build-1', false);
		await Promise.resolve();
		expect(postMessage).not.toHaveBeenCalled();
		coordinator.setSafeToActivate(true);
		await vi.waitFor(() => expect(postMessage).toHaveBeenCalledWith({
			type: 'SETJOIN_ACTIVATE_CANDIDATE', protocolVersion: 1, buildId: 'build-2',
		}));
		coordinator.dispose();
	});
});
