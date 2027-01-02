import type { Point, Render } from '$lib/pdfset/wasmViewportBridge';
import type { createWasmHostAdapter, WasmRenderContext } from './wasmHostAdapter';

/** The single RGBA8 tile starts at byte zero of the host's bounded memory. */
export type WasmWorkerRequest = Pick<WasmRenderContext,
	'request' | 'admission' | 'wasmPath' | 'integrity' | 'tile' | 'memory'>;

export interface WasmWorker extends EventTarget {
	postMessage(message: WasmWorkerRequest): void;
	terminate(): void;
}

export class WorkerTerminationError extends Error {}

/** Supplied only by the offline host. Each request owns a fresh isolated worker. */
export interface WasmQualification {
	readonly input: Render;
	readonly extent: Point;
	readonly createWorker: () => WasmWorker;
}

function dispatch(job: WasmRenderContext, createWorker: WasmQualification['createWorker']) {
	const { signal, request, admission, wasmPath, integrity, tile, memory } = job;
	return new Promise<unknown>((resolve, reject) => {
		let worker: WasmWorker;
		try {
			worker = createWorker();
		} catch {
			reject(new Error('Trap'));
			return;
		}
		let posted = false;
		let retired = false;

		// A queued event can outlive listener removal. Never look up a successor
		// by sequence: another channel can already have its own sequence 1.
		function retire() {
			if (retired) return false;
			retired = true;
			let clean = true;
			try {
				signal.removeEventListener('abort', abort);
				worker.removeEventListener('message', reply);
				worker.removeEventListener('error', fail);
				worker.removeEventListener('messageerror', fail);
			} catch {
				clean = false;
			}
			try {
				worker.terminate();
			} catch {
				reject(new WorkerTerminationError('Trap'));
				return false;
			}
			if (!clean) reject(new Error('Trap'));
			return clean;
		}

		function abort() {
			if (retire()) reject(signal.reason);
		}

		function reply(event: Event) {
			if (!retire()) return;
			if (!posted) return reject(new Error('InvalidReply'));
			try {
				const data = (event as MessageEvent<unknown>).data;
				// Promise resolution would invoke a thenable before the bridge
				// can reject its extra fields, potentially substituting a tile.
				if (typeof data === 'object' && data !== null && !('then' in data)) {
					resolve(data);
					return;
				}
			} catch {
				// An unreadable event is also an invalid envelope.
			}
			reject(new Error('InvalidReply'));
		}

		function fail(event?: Event) {
			event?.preventDefault();
			if (retire()) reject(new Error('Trap'));
		}

		if (signal.aborted) return abort();
		try {
			worker.addEventListener('message', reply);
			if (retired) return;
			worker.addEventListener('error', fail);
			if (retired) return;
			worker.addEventListener('messageerror', fail);
			if (retired) return;
			if (signal.aborted) return abort();
			if (performance.now() >= job.deadline) {
				if (retire()) reject(new Error('Timeout'));
				return;
			}
			signal.addEventListener('abort', abort);
			posted = true;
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
	let channelSignal!: AbortSignal;
	const { pixels } = await host.render(input, extent, job => {
		channelSignal = job.channelSignal;
		return dispatch(job, createWorker);
	}, { copyPixels: true });
	if (channelSignal.aborted) throw channelSignal.reason;
	if (!pixels) throw new Error('InvalidTile');
	return pixels;
}
