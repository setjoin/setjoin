import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { CopyAudit, WorkerReply } from '$lib/pdfset/wasmViewportBridge';
import {
	createWasmHostAdapter, viewportKeyCommand, type WasmHostOptions, type WasmRenderContext
} from './wasmHostAdapter';
import { renderWorkerTile, type WasmWorkerRequest } from './wasmWorker';

const options = {
	enabled: true,
	wasmPath: '/assets/pdf/renderer.wasm',
	integrity: 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
	tile: { width: 128, height: 128 },
	rendererCsp: "default-src 'none'; connect-src 'none'",
	budget: { memoryPages: 2, timeoutMs: 50 },
	document: {
		authorized: true, admission: 'SafeEditable', signed: false, pageCount: 2,
		deleteProtected: false, legalHold: false, worm: false
	}
} satisfies WasmHostOptions;
const input = { page: 1, zoom: 1, dpi: 96 };
const extent = { x: 612, y: 792 };
const rect = { start: { x: 0, y: 0 }, end: extent };
const tile = { ...options.tile, sha256: 'a'.repeat(64) };
const audit: CopyAudit = {
	method: 'true_burn', copySha256: 'b'.repeat(64),
	audit: { passed: true, fauxRedactionCount: 0, recoverableTextCount: 0 }
};

async function success({ request }: WasmRenderContext): Promise<WorkerReply> {
	return { kind: 'tile', sequence: request.sequence, tile };
}

describe('PdfSet WASM host startup', () => {
	it('stays off by default without inspecting assets, policy or authority', () => {
		expect(() => createWasmHostAdapter()).toThrow('Disabled');
		for (const enabled of [undefined, false, null, 1, 'true']) {
			const config = {
				enabled, get rendererCsp(): never { throw new Error('UnexpectedRead'); }
			} as WasmHostOptions;
			expect(() => createWasmHostAdapter(config)).toThrow('Disabled');
		}
		expect(() => createWasmHostAdapter(Object.create(options))).toThrow('Disabled');
	});

	it.each([
		undefined, '', "default-src 'none'", "connect-src 'none'", "default-src 'self'; connect-src 'none'",
		"default-src 'none'; connect-src 'self'", "default-src 'none'; x-connect-src 'none'",
		options.rendererCsp + ' *', options.rendererCsp + "; img-src 'self'",
		options.rendererCsp + "; CONNECT-SRC 'none'", "connect-src *; " + options.rendererCsp,
		options.rendererCsp + ", connect-src 'none'", options.rendererCsp + "; report-uri 'none'",
		options.rendererCsp + '\n'
	])('fails closed on missing, ambiguous or permissive renderer policy %j', (rendererCsp) => {
		expect(() => createWasmHostAdapter({ ...options, rendererCsp })).toThrow('InvalidCsp');
	});

	it('rejects a policy getter without letting it disable the host during the final check', () => {
		const config = { ...options, enabled: true };
		const read = vi.fn(() => {
			config.enabled = false;
			return options.rendererCsp;
		}).mockReturnValueOnce(options.rendererCsp);
		Object.defineProperty(config, 'rendererCsp', { get: read });
		expect(() => createWasmHostAdapter(config)).toThrow('InvalidCsp');
		expect(read).not.toHaveBeenCalled();
	});

	it('accepts reordered deny directives and the maximum bridge limits', () => {
		const host = createWasmHostAdapter({
			...options, rendererCsp: " CONNECT-SRC\t'none'; object-src 'none'; default-src 'none'; ",
			budget: { memoryPages: 4096, timeoutMs: 5000 }
		});
		expect(host.admission).toBe('SafeEditable');
		host.close();
	});

	it.each([
		{ wasmPath: '//other.test/view.wasm' }, { integrity: 'sha256-invalid' },
		{ tile: { width: 4097, height: 1 } },
		{ textLayer: [{ x: 128, y: 0, width: 1, height: 1, text: '字' }] }
	])('applies viewport admission before allocating memory for %j', (change) => {
		expect(() => createWasmHostAdapter({ ...options, ...change })).toThrow('InvalidViewport');
	});

	it('rejects missing, unauthorized, rejected and malformed server facts', () => {
		for (const document of [
			undefined, { ...options.document, authorized: false }, { ...options.document, admission: 'Rejected' },
			Object.create(options.document), Object.defineProperty({ ...options.document }, 'admission', {
				get() { throw new Error('UnexpectedRead'); }
			})
		]) {
			expect(() => createWasmHostAdapter({ ...options, document })).toThrow('Rejected');
		}
	});

	it.each(['authorized', 'admission', 'pageCount', 'deleteProtected', 'legalHold', 'worm', 'signed', 'metadata'])(
		'rejects a document getter for %s without invoking it during startup', field => {
			const read = vi.fn(() => undefined);
			const document = Object.defineProperty({ ...options.document }, field, { enumerable: true, get: read });
			expect(() => createWasmHostAdapter({ ...options, document })).toThrow('Rejected');
			expect(read).not.toHaveBeenCalled();
		}
	);

	it('rejects an undefined data property replaced by a getter during budget reads', () => {
		const document = { ...options.document, metadata: undefined };
		const read = vi.fn(() => undefined);
		const budget = {
			...options.budget,
			get timeoutMs() {
				Object.defineProperty(document, 'metadata', { get: read });
				return options.budget.timeoutMs;
			}
		};
		expect(() => createWasmHostAdapter({ ...options, document, budget })).toThrow('Rejected');
		expect(read).not.toHaveBeenCalled();
	});

	it.each(['ReadOnly', 'Rejected'] as const)('rejects a downgrade to %s while reading the tile', admission => {
		const document = { ...options.document };
		const tile = {
			...options.tile,
			get width() {
				Object.assign(document, { admission });
				return options.tile.width;
			}
		};
		expect(() => createWasmHostAdapter({ ...options, document, tile })).toThrow('Rejected');
	});

	it.each([
		{ change: { document: { ...options.document, authorized: false } }, error: 'Rejected' },
		{ change: { enabled: false }, error: 'Disabled' },
		{ change: { rendererCsp: "default-src 'none'; connect-src 'self'" }, error: 'InvalidCsp' }
	])('fails with $error when the grant or policy changes during budget reads', ({ change, error }) => {
		const config = { ...options };
		config.budget = {
			...options.budget,
			get timeoutMs() {
				Object.assign(config, change);
				return options.budget.timeoutMs;
			}
		};
		expect(() => createWasmHostAdapter(config)).toThrow(error);
	});

	it('rejects a page range expanded in place while reading the render budget', () => {
		const document = { ...options.document };
		const budget = {
			...options.budget,
			get timeoutMs() {
				document.pageCount += 1;
				return options.budget.timeoutMs;
			}
		};
		expect(() => createWasmHostAdapter({ ...options, document, budget })).toThrow('Rejected');
	});

	it.each(['deleteProtected', 'legalHold', 'worm', 'signed'] as const)(
		'rejects a change to %s during budget reads even when admission stays ReadOnly', field => {
			const document = { ...options.document, admission: 'ReadOnly' as const };
			const budget = {
				...options.budget,
				get timeoutMs() {
					Object.assign(document, { [field]: true });
					return options.budget.timeoutMs;
				}
			};
			expect(() => createWasmHostAdapter({ ...options, document, budget })).toThrow('Rejected');
		}
	);

	it.each([{ pageCount: 1 }, { authorized: false }])(
		'rejects an in-place change to %j during the final document read', change => {
			const document = { ...options.document };
			let reads = 0;
			const config = {
				...options,
				get document() {
					if (++reads === 2) Object.assign(document, change);
					return document;
				}
			};
			expect(() => createWasmHostAdapter(config)).toThrow('Rejected');
		}
	);

	it('rejects a policy relaxed during the final document read', () => {
		let reads = 0;
		const config = {
			...options,
			get document() {
				if (++reads === 2) this.rendererCsp = "default-src 'none'; connect-src 'self'";
				return options.document;
			}
		};
		expect(() => createWasmHostAdapter(config)).toThrow('InvalidCsp');
	});

	it.each([
		{ change: { memoryPages: 1 }, error: 'InvalidBudget' },
		{ change: { timeoutMs: 1 }, error: 'InvalidBudget' },
		{ change: { budget: { memoryPages: 1, timeoutMs: 1 } }, error: 'InvalidBudget' },
		{ change: { wasmPath: '/assets/pdf/replacement.wasm' }, error: 'InvalidViewport' },
		{ change: { integrity: '' }, error: 'InvalidViewport' }
	])('rejects stale limits or pins after a final document read changes %j', ({ change, error }) => {
		let reads = 0;
		const config = {
			...options,
			tile: { width: 256, height: 128 },
			budget: { ...options.budget },
			get document() {
				if (++reads === 2) {
					const target = 'memoryPages' in change || 'timeoutMs' in change ? this.budget : this;
					Object.assign(target, change);
				}
				return options.document;
			}
		};
		expect(() => createWasmHostAdapter(config)).toThrow(error);
	});

	it('rejects missing, non-integral and out-of-range limits before dispatch', () => {
		expect(() => createWasmHostAdapter({ ...options, budget: undefined })).toThrow('InvalidBudget');
		for (const field of ['memoryPages', 'timeoutMs']) {
			for (const value of [0, -1, NaN, Infinity, 1.5, '1', field === 'memoryPages' ? 4097 : 5001]) {
				const budget = { ...options.budget, [field]: value };
				expect(() => createWasmHostAdapter({ ...options, budget })).toThrow('InvalidBudget');
			}
		}
		expect(() => createWasmHostAdapter({ ...options, tile: { width: 257, height: 128 } }))
			.toThrow('OutOfMemory');
	});
});

describe('PdfSet render lifecycle and P01 enforcement', () => {
	beforeEach(() => {
		vi.useFakeTimers();
		vi.stubGlobal('fetch', vi.fn());
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.useRealTimers();
		const network = globalThis.fetch;
		vi.unstubAllGlobals();
		expect(network).not.toHaveBeenCalled();
	});

	it('binds the validated asset pins and shared memory with a hard page maximum', async () => {
		const budget = { ...options.budget };
		const host = createWasmHostAdapter({ ...options, budget });
		budget.memoryPages = 3;
		const dispatch = vi.fn(success);
		await expect(host.render(input, extent, dispatch)).resolves.toEqual({ sequence: 1, tile });
		const [job] = dispatch.mock.calls[0];
		expect(job).toMatchObject({
			wasmPath: options.wasmPath, integrity: options.integrity, tile: options.tile,
			request: { kind: 'render', sequence: 1, ...input }, admission: 'SafeEditable'
		});
		expect(job.memory.buffer).toBeInstanceOf(SharedArrayBuffer);
		expect(job.memory.buffer.byteLength).toBe(65_536);
		expect(job.memory.grow(1)).toBe(1);
		expect(() => job.memory.grow(1)).toThrow(RangeError);
		expect(vi.getTimerCount()).toBe(0);
		vi.advanceTimersByTime(100);
		expect(job.signal.aborted).toBe(false);
	});

	it('notifies a persistent dispatcher once when closed after completed renders', async () => {
		const host = createWasmHostAdapter(options);
		const dispatch = vi.fn(success);
		const terminate = vi.fn();
		await host.render(input, extent, dispatch);
		const [first] = dispatch.mock.calls[0];
		first.channelSignal.addEventListener('abort', terminate);
		await host.render(input, extent, dispatch);
		const [second] = dispatch.mock.calls[1];
		expect(second.channelSignal).toBe(first.channelSignal);
		expect(second.channelSignal.aborted).toBe(false);
		expect(second.signal).not.toBe(first.signal);

		host.close();
		host.close();
		expect(terminate).toHaveBeenCalledTimes(1);
		expect(first.channelSignal.aborted).toBe(true);
		expect(first.channelSignal.reason).toEqual(new Error('Cancelled'));
		expect(first.signal.aborted).toBe(false);
		expect(second.signal.aborted).toBe(false);
	});

	it('keeps direct overlap Busy and releases a held worker immediately on close (#1521)', async () => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), {
			postMessage: vi.fn<(message: WasmWorkerRequest) => void>(), terminate: vi.fn()
		});
		const createWorker = vi.fn(() => worker);
		const pending = renderWorkerTile(host, { input, extent, createWorker });
		await expect(renderWorkerTile(host, { input: { ...input, page: 2 }, extent, createWorker }))
			.rejects.toThrow('Busy');
		expect(createWorker).toHaveBeenCalledOnce();
		expect(worker.postMessage).toHaveBeenCalledOnce();
		expect(worker.terminate).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(1);
		host.close();
		host.close();
		expect(vi.getTimerCount()).toBe(0);
		expect(worker.terminate).toHaveBeenCalledOnce();
		await expect(pending).rejects.toThrow('Cancelled');
		await expect(renderWorkerTile(host, { input, extent, createWorker })).rejects.toThrow('Closed');
		expect(createWorker).toHaveBeenCalledOnce();
	});

	it('does not dispatch when reading the render extent revokes the channel', async () => {
		const host = createWasmHostAdapter(options);
		const dispatch = vi.fn(success);
		const bounds = new Proxy(extent, {
			get(target, key) {
				if (key === 'x') host.close();
				return Reflect.get(target, key);
			}
		});
		await expect(host.render(input, bounds, dispatch)).rejects.toThrow('Cancelled');
		expect(dispatch).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(0);
		await expect(host.render(input, extent, dispatch)).rejects.toThrow('Closed');
	});

	it('holds the render lock while reading the request', async () => {
		const host = createWasmHostAdapter(options);
		const dispatch = vi.fn(success);
		let nested!: ReturnType<typeof host.render>;
		const request = new Proxy(input, {
			get(target, key) {
				if (key === 'page') nested = host.render(input, extent, dispatch);
				return Reflect.get(target, key);
			}
		});
		const pending = host.render(request, extent, dispatch);
		await expect(nested).rejects.toThrow('Busy');
		await expect(pending).resolves.toEqual({ sequence: 1, tile });
		expect(dispatch).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
		host.close();
	});

	it('rejects an interaction if the channel closes while reading its point', async () => {
		const host = createWasmHostAdapter(options);
		const { sequence } = await host.render(input, extent, success);
		const point = new Proxy(extent, {
			get(target, key) {
				if (key === 'x') host.close();
				return Reflect.get(target, key);
			}
		});
		expect(() => host.validate({ kind: 'selectionHitTest', sequence, point })).toThrow('Closed');
	});

	it('stops a worker cancelled during startup before posting any message', async () => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		const createWorker = () => {
			host.close();
			return worker;
		};
		await expect(renderWorkerTile(host, { input, extent, createWorker })).rejects.toThrow('Cancelled');
		expect(worker.postMessage).not.toHaveBeenCalled();
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('withholds shared memory if worker startup reaches the deadline before the timer runs', async () => {
		const host = createWasmHostAdapter(options);
		const clock = vi.spyOn(performance, 'now').mockReturnValue(100);
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		const createWorker = () => {
			clock.mockReturnValue(100 + options.budget.timeoutMs);
			return worker;
		};
		const pending = renderWorkerTile(host, { input, extent, createWorker });
		expect(worker.postMessage).not.toHaveBeenCalled();
		expect(worker.terminate).toHaveBeenCalledOnce();
		await expect(pending).rejects.toThrow('Timeout');
		expect(vi.getTimerCount()).toBe(0);
		await expect(host.render(input, extent, success)).rejects.toThrow('Closed');
	});

	it('removes listeners and skips dispatch when cancelled during listener setup', async () => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		const listen = worker.addEventListener.bind(worker);
		vi.spyOn(worker, 'addEventListener').mockImplementationOnce((type, listener) => {
			listen(type, listener);
			host.close();
		});
		await expect(renderWorkerTile(host, { input, extent, createWorker: () => worker })).rejects.toThrow('Cancelled');
		expect(worker.postMessage).not.toHaveBeenCalled();
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(worker.dispatchEvent(new Event('error', { cancelable: true }))).toBe(true);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('rejects a tile delivered during listener setup before posting the render request', async () => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		const listen = worker.addEventListener.bind(worker);
		vi.spyOn(worker, 'addEventListener').mockImplementation((type, listener) => {
			listen(type, listener);
			if (type === 'message') {
				worker.dispatchEvent(new MessageEvent('message', { data: { kind: 'tile', sequence: 1, tile } }));
			}
		});
		await expect(renderWorkerTile(host, { input, extent, createWorker: () => worker }))
			.rejects.toThrow('InvalidReply');
		expect(worker.postMessage).not.toHaveBeenCalled();
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(worker.dispatchEvent(new Event('error', { cancelable: true }))).toBe(true);
		expect(() => host.validate({ kind: 'imeCaret', sequence: 1, rect })).toThrow('Stale');
		expect(vi.getTimerCount()).toBe(0);
		host.close();
	});

	it('stops a worker if listener setup fails before dispatch', async () => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		vi.spyOn(worker, 'addEventListener').mockImplementationOnce(() => { throw new Error('Startup'); });
		await expect(renderWorkerTile(host, { input, extent, createWorker: () => worker })).rejects.toThrow('Trap');
		host.close();
		expect(worker.postMessage).not.toHaveBeenCalled();
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('keeps page numbers within the document and the unsigned worker field before dispatch', async () => {
		const pageCount = 0xffff_ffff;
		const document = { ...options.document, pageCount };
		expect(() => createWasmHostAdapter({ ...options, document: { ...document, pageCount: pageCount + 1 } }))
			.toThrow('InvalidPage');
		const host = createWasmHostAdapter({ ...options, document });
		const createWorker = vi.fn(() => { throw new Error('UnexpectedWorker'); });
		for (const page of [pageCount + 1, pageCount + 2, Number.MAX_SAFE_INTEGER, 2 ** 53, Infinity]) {
			await expect(renderWorkerTile(host, { input: { ...input, page }, extent, createWorker }))
				.rejects.toThrow('InvalidPage');
		}
		expect(createWorker).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(0);
		const dispatch = vi.fn(success);
		await host.render({ ...input, page: pageCount }, extent, dispatch);
		expect(dispatch.mock.calls[0][0].request).toEqual({ kind: 'render', ...input, page: pageCount, sequence: 1 });
		host.close();
	});

	it('rejects a thenable envelope without reading it or accepting a substitute tile', async () => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		const pending = renderWorkerTile(host, { input, extent, createWorker: () => worker });
		const reply = { kind: 'tile', sequence: 1, tile };
		const read = vi.fn(() => (resolve: (value: unknown) => void) => resolve(reply));
		const data = Object.defineProperty({ ...reply }, 'then', { get: read });
		worker.dispatchEvent(new MessageEvent('message', { data }));
		await expect(pending).rejects.toThrow('InvalidReply');
		expect(read).not.toHaveBeenCalled();
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
		expect(() => host.validate({ kind: 'selectionHitTest', sequence: 1, point: extent })).toThrow('Stale');
		host.close();
	});

	it('closes the channel if the worker holding shared memory fails to terminate', async () => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), {
			postMessage: vi.fn(),
			terminate: vi.fn(() => { throw new Error('Shutdown'); })
		});
		const createWorker = vi.fn(() => worker);
		const pending = renderWorkerTile(host, { input, extent, createWorker });
		const reply = new MessageEvent('message', { data: { kind: 'tile', sequence: 1, tile } });
		worker.dispatchEvent(reply);
		await expect(pending).rejects.toThrow('Trap');
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
		expect(() => host.validate({ kind: 'imeCaret', sequence: 1, rect })).toThrow('Closed');
		await expect(renderWorkerTile(host, { input, extent, createWorker })).rejects.toThrow('Closed');
		expect(createWorker).toHaveBeenCalledOnce();
		expect(worker.postMessage).toHaveBeenCalledOnce();
	});

	it.each(['create', 'error', 'messageerror'])('retires a worker on %s failure', async failure => {
		const host = createWasmHostAdapter(options);
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		const createWorker = () => {
			if (failure === 'create') throw new Error('Startup');
			return worker;
		};
		const pending = renderWorkerTile(host, { input, extent, createWorker });
		const late = new MessageEvent('message', { data: { kind: 'tile', sequence: 1, tile } });
		if (failure !== 'create') {
			const event = new Event(failure, { cancelable: true });
			worker.dispatchEvent(event);
			expect(event.defaultPrevented).toBe(true);
		}
		worker.dispatchEvent(late);
		await expect(pending).rejects.toThrow('Trap');
		expect(worker.terminate).toHaveBeenCalledTimes(failure === 'create' ? 0 : 1);
		expect(vi.getTimerCount()).toBe(0);
		expect(() => host.validate({ kind: 'imeCaret', sequence: 1, rect })).toThrow('Stale');
		host.close();
	});

	it('clears failed worker output before a partial write on the next page', async () => {
		const host = createWasmHostAdapter(options);
		const first = Object.assign(new EventTarget(), {
			postMessage({ memory }: WasmWorkerRequest) { new Uint8Array(memory.buffer).fill(255); },
			terminate: vi.fn()
		});
		const failed = renderWorkerTile(host, { input, extent, createWorker: () => first });
		first.dispatchEvent(new Event('error'));
		await expect(failed).rejects.toThrow('Trap');

		const second = Object.assign(new EventTarget(), {
			postMessage({ memory }: WasmWorkerRequest) { new Uint8Array(memory.buffer)[0] = 42; },
			terminate: vi.fn()
		});
		const pending = renderWorkerTile(host, { input: { ...input, page: 2 }, extent, createWorker: () => second });
		second.dispatchEvent(new MessageEvent('message', { data: { kind: 'tile', sequence: 2, tile } }));
		const pixels = await pending;
		expect(pixels).toHaveLength(tile.width * tile.height * 4);
		expect(pixels[0]).toBe(42);
		expect(pixels.subarray(1).every(value => value === 0)).toBe(true);
		expect(first.terminate).toHaveBeenCalledOnce();
		expect(second.terminate).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
		host.close();
	});

	it('keeps validated pixels when another render reuses memory before delivery', async () => {
		const host = createWasmHostAdapter(options);
		const overlappingHost = {
			...host,
			async render(...args: Parameters<typeof host.render>) {
				const result = await host.render(...args);
				await host.render({ ...input, page: 2 }, extent, job => {
					new Uint8Array(job.memory.buffer).fill(2);
					return success(job);
				});
				return result;
			}
		};
		const worker = Object.assign(new EventTarget(), {
			postMessage({ memory }: WasmWorkerRequest) { new Uint8Array(memory.buffer).fill(1); },
			terminate: vi.fn()
		});
		const pending = renderWorkerTile(overlappingHost, { input, extent, createWorker: () => worker });
		worker.dispatchEvent(new MessageEvent('message', { data: { kind: 'tile', sequence: 1, tile } }));
		const pixels = await pending;
		expect(pixels.every(value => value === 1)).toBe(true);
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
		host.close();
	});

	it('refuses to copy a validated tile when the channel closes before delivery', async () => {
		const host = createWasmHostAdapter(options);
		const closingHost = {
			...host,
			async render(...args: Parameters<typeof host.render>) {
				const result = await host.render(...args);
				host.close();
				return result;
			}
		};
		const worker = Object.assign(new EventTarget(), { postMessage: vi.fn(), terminate: vi.fn() });
		const pending = renderWorkerTile(closingHost, { input, extent, createWorker: () => worker });
		worker.dispatchEvent(new MessageEvent('message', { data: { kind: 'tile', sequence: 1, tile } }));
		await expect(pending).rejects.toThrow('Cancelled');
		expect(worker.terminate).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('aborts at the original deadline and discards a non-cooperative late reply', async () => {
		const budget = { ...options.budget };
		const host = createWasmHostAdapter({ ...options, budget });
		budget.timeoutMs = 5000;
		let complete!: (reply: WorkerReply) => void;
		const pending = new Promise<WorkerReply>(resolve => { complete = resolve; });
		const dispatch = vi.fn((_job: WasmRenderContext) => pending);
		const result = host.render(input, extent, dispatch);
		const [job] = dispatch.mock.calls[0];
		await expect(host.render(input, extent, dispatch)).rejects.toThrow('Busy');
		expect(dispatch).toHaveBeenCalledTimes(1);
		vi.advanceTimersByTime(49);
		expect(job.signal.aborted).toBe(false);
		vi.advanceTimersByTime(1);
		expect(job.signal.aborted).toBe(true);
		expect(job.channelSignal.aborted).toBe(true);
		expect(job.channelSignal.reason).toBe(job.signal.reason);
		await expect(result).rejects.toThrow('Timeout');
		complete(await success(job));
		await Promise.resolve();
		expect(() => host.validate({ kind: 'selectionHitTest', sequence: 1, point: extent })).toThrow('Closed');
		await expect(host.render(input, extent, dispatch)).rejects.toThrow('Closed');
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each(['fulfills', 'rejects', 'throws'])('enforces the deadline when dispatch %s before the timer runs', async action => {
		const host = createWasmHostAdapter(options);
		const clock = vi.spyOn(performance, 'now').mockReturnValue(100);
		const dispatch = vi.fn((job: WasmRenderContext) => {
			clock.mockReturnValue(100 + options.budget.timeoutMs);
			if (action === 'throws') throw new Error('Trap');
			if (action === 'rejects') return Promise.reject(new Error('Failed'));
			return success(job);
		});
		await expect(host.render(input, extent, dispatch)).rejects.toThrow('Timeout');
		expect(dispatch.mock.calls[0][0].signal.aborted).toBe(true);
		await expect(host.render(input, extent, success)).rejects.toThrow('Closed');
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each([true, false])('skips dispatch at the deadline with copyPixels=%s', async copyPixels => {
		const host = createWasmHostAdapter(options);
		const dispatch = vi.fn(success);
		vi.spyOn(performance, 'now').mockReturnValueOnce(0).mockReturnValue(options.budget.timeoutMs);
		await expect(host.render(input, extent, dispatch, { copyPixels })).rejects.toThrow('Timeout');
		expect(dispatch).not.toHaveBeenCalled();
		await expect(host.render(input, extent, dispatch)).rejects.toThrow('Closed');
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each(['returns', 'throws'])('discards the tile if the pixel copy %s at the deadline before the timer runs', async action => {
		const host = createWasmHostAdapter(options);
		const clock = vi.spyOn(performance, 'now').mockReturnValue(0);
		vi.spyOn(Uint8ClampedArray.prototype, 'slice').mockImplementationOnce(function (this: Uint8ClampedArray) {
			clock.mockReturnValue(options.budget.timeoutMs);
			if (action === 'throws') throw new RangeError('Copy failed');
			return new Uint8ClampedArray(this);
		});
		const dispatch = vi.fn(success);
		await expect(host.render(input, extent, dispatch, { copyPixels: true })).rejects.toThrow('Timeout');
		const [job] = dispatch.mock.calls[0];
		expect(job.signal.aborted).toBe(true);
		expect(job.channelSignal.aborted).toBe(true);
		expect(() => host.validate({ kind: 'selectionHitTest', sequence: 1, point: extent })).toThrow('Closed');
		expect(vi.getTimerCount()).toBe(0);
	});

	it('closes immediately on revocation even with a reply already queued', async () => {
		const host = createWasmHostAdapter(options);
		const dispatch = vi.fn(success);
		const result = host.render(input, extent, dispatch);
		host.close();
		host.close();
		await expect(result).rejects.toThrow('Cancelled');
		expect(dispatch.mock.calls[0][0].signal.aborted).toBe(true);
		expect(vi.getTimerCount()).toBe(0);
	});

	it('handles a dispatcher rejection after cancellation has already settled', async () => {
		const host = createWasmHostAdapter(options);
		let crash!: (error: Error) => void;
		const dispatch = new Promise<never>((_, reject) => { crash = reject; });
		const pending = host.render(input, extent, () => dispatch);
		host.close();
		await expect(pending).rejects.toThrow('Cancelled');
		crash(new Error('Trap'));
		await vi.advanceTimersByTimeAsync(options.budget.timeoutMs);
		expect(vi.getTimerCount()).toBe(0);
		await expect(host.render(input, extent, success)).rejects.toThrow('Closed');
	});

	it('rejects invalid requests, dispatcher failures and forged replies', async () => {
		const host = createWasmHostAdapter(options);
		const dispatch = vi.fn(success);
		await expect(host.render({ ...input, page: 0 }, extent, dispatch)).rejects.toThrow('InvalidPage');
		expect(dispatch).not.toHaveBeenCalled();
		await expect(host.render(input, extent, () => { throw new Error('Trap'); })).rejects.toThrow('Trap');
		await expect(host.render(input, extent, async () => { throw new Error('Failed'); })).rejects.toThrow('Failed');
		await expect(host.render(input, extent, async () => ({ kind: 'tile', sequence: 1, tile })))
			.rejects.toThrow('Stale');
		await expect(host.render(input, extent, async job => ({ ...await success(job), admission: 'SafeEditable' })))
			.rejects.toThrow('InvalidReply');
		expect(vi.getTimerCount()).toBe(0);
	});

	it('retires an otherwise valid tile with dimensions different from the admitted viewport', async () => {
		const host = createWasmHostAdapter(options);
		await expect(host.render(input, extent, async job => ({
			...await success(job), tile: { ...tile, width: 127 }
		}))).rejects.toThrow('InvalidTile');
		expect(() => host.validate({ kind: 'imeCaret', sequence: 1, rect })).toThrow('Stale');
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each([
		{ admission: 'ReadOnly', signed: false, error: 'ReadOnly' },
		{ admission: 'SafeEditable', signed: true, error: 'SignedBytes' }
	] as const)('keeps $error viewable without allowing a local upgrade', async ({ admission, signed, error }) => {
		const document = { ...options.document, admission, signed };
		const host = createWasmHostAdapter({ ...options, document });
		document.admission = 'SafeEditable';
		document.signed = false;
		const dispatch = vi.fn(success);
		const { sequence } = await host.render(input, extent, dispatch);
		expect(host.admission).toBe('ReadOnly');
		expect(dispatch.mock.calls[0][0].admission).toBe('ReadOnly');
		host.validate({ kind: 'selectionHitTest', sequence, point: extent });
		expect(() => host.validate({ kind: 'overrideAdmission', sequence })).toThrow('ServerOnly');
		for (const kind of ['annotationOverlay', 'imeCaret']) {
			expect(() => host.validate({ kind, sequence, rect })).toThrow(error);
		}
		const save = { kind: 'saveRedactedCopy', sequence, copySha256: audit.copySha256 };
		expect(() => host.validate(save, audit)).toThrow(error);
	});

	it('keeps interactions on the current tile and requires an exact-copy audit even for editing', async () => {
		const host = createWasmHostAdapter(options);
		const { sequence } = await host.render(input, extent, success);
		const edit = { kind: 'annotationOverlay', sequence, rect };
		host.validate(edit);
		const save = { kind: 'saveRedactedCopy', sequence, copySha256: audit.copySha256 };
		expect(() => host.validate(save)).toThrow('AuditRequired');
		host.validate(save, audit);
		expect(() => host.validate({ kind: 'networkEgress', sequence })).toThrow('NetworkEgress');
		await host.render(input, extent, success);
		expect(() => host.validate(edit)).toThrow('Stale');
		host.close();
		expect(() => host.validate({ ...edit, sequence: 2 })).toThrow('Closed');
	});
});

describe('PdfSet viewport keyboard commands', () => {
	it.each([
		['Enter', 'Activate'], ['Escape', 'Cancel'], ['ArrowUp', 'FocusPrevious'],
		['ArrowLeft', 'FocusPrevious'], ['ArrowDown', 'FocusNext'], ['ArrowRight', 'FocusNext'],
		['Home', 'FocusFirst'], ['End', 'FocusLast']
	])('leaves %s to the IME until composition ends', (key, command) => {
		expect(viewportKeyCommand({ key, isComposing: true })).toBeNull();
		expect(viewportKeyCommand({ key, isComposing: false, keyCode: 229 })).toBeNull();
		expect(viewportKeyCommand({ key, isComposing: false })).toBe(command);
	});

	it('leaves native traversal, text, modified shortcuts and handled keys alone', () => {
		for (const key of ['Tab', 'Process', '字', 'Delete', ' ']) {
			expect(viewportKeyCommand({ key, isComposing: false })).toBeNull();
		}
		for (const flag of ['repeat', 'defaultPrevented', 'shiftKey', 'altKey', 'ctrlKey', 'metaKey']) {
			expect(viewportKeyCommand({ key: 'Enter', isComposing: false, [flag]: true })).toBeNull();
		}
	});
});
