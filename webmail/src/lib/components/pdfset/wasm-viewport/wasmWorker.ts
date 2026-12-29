import type { Point, Render } from '$lib/pdfset/wasmViewportBridge';
import type { createWasmHostAdapter, WasmRenderContext } from './wasmHostAdapter';

/** The single RGBA8 tile starts at byte zero of the host's bounded memory. */
export type WasmWorkerRequest = Pick<WasmRenderContext,
	'request' | 'admission' | 'wasmPath' | 'integrity' | 'tile' | 'memory'>;

export interface WasmWorker extends EventTarget {
	postMessage(message: WasmWorkerRequest): void;
	terminate(): void;
}

/** Supplied only by the offline host. Each request owns a fresh isolated worker. */
export interface WasmQualification {
	readonly input: Render;
	readonly extent: Point;
	readonly createWorker: () => WasmWorker;
}

function dispatch(job: WasmRenderContext, createWorker: WasmQualification['createWorker']) {
	const { signal, request, admission, wasmPath, integrity, tile, memory } = job;
	return new Promise<unknown>((resolve, reject) => {
		const worker = createWorker();
		let retired = false;

		// A queued event can outlive listener removal. Never look up a successor
		// by sequence: another channel can already have its own sequence 1.
		function retire() {
			if (retired) return false;
			retired = true;
			signal.removeEventListener('abort', abort);
			worker.removeEventListener('message', reply);
			worker.removeEventListener('error', fail);
			worker.removeEventListener('messageerror', fail);
			worker.terminate();
			return true;
		}

		function abort() {
			if (retire()) reject(signal.reason);
		}

		function reply(event: Event) {
			if (retire()) resolve((event as MessageEvent<unknown>).data);
		}

		function fail(event?: Event) {
			event?.preventDefault();
			if (retire()) reject(new Error('Trap'));
		}

		if (signal.aborted) return abort();
		try {
			signal.addEventListener('abort', abort);
			worker.addEventListener('message', reply);
			worker.addEventListener('error', fail);
			worker.addEventListener('messageerror', fail);
			worker.postMessage({ request, admission, wasmPath, integrity, tile, memory });
		} catch {
			fail();
		}
	});
}

/** Copy only the admitted tile after the worker has stopped and the bridge
 * has checked the reply, dimensions, deadline and observed memory usage. */
export async function renderWorkerTile(
	host: ReturnType<typeof createWasmHostAdapter>,
	{ input, extent, createWorker }: WasmQualification
) {
	let memory!: WebAssembly.Memory;
	const { tile } = await host.render(input, extent, job => {
		memory = job.memory;
		return dispatch(job, createWorker);
	});
	return new Uint8ClampedArray(memory.buffer, 0, tile.width * tile.height * 4).slice();
}
