import { SvelteSet } from 'svelte/reactivity';
import {
	openWasmViewport, type Budget, type CopyAudit, type Point, type Render, type ViewportDocument
} from '$lib/pdfset/wasmViewportBridge';
import { pdfAdmissionState, type PdfAdmissionVersion } from '../../office/pdf-admission/admission';
import { viewportModel, type Tile, type ViewportProps } from './viewportModel';
import { WorkerTerminationError } from './wasmWorker';

const PAGE_BYTES = 65_536;
const VERSION_FIELDS = ['pageCount', 'deleteProtected', 'legalHold', 'worm', 'signed'] as const;
const DENY_DIRECTIVES = new SvelteSet([
	'default-src', 'connect-src', 'base-uri', 'object-src', 'frame-ancestors', 'form-action',
	'script-src', 'worker-src', 'style-src', 'img-src', 'font-src', 'media-src', 'frame-src',
	'manifest-src', 'child-src'
]);

export interface WasmHostOptions extends Omit<ViewportProps, 'redaction' | 'pixels' | 'onPaintError'> {
	/** Current server facts for one authorized version, separate from renderer input. */
	readonly document?: ViewportDocument & PdfAdmissionVersion;
	readonly budget?: Budget;
	/** Enforced policy of the isolated renderer, separate from the DOM shell CSP. */
	readonly rendererCsp?: string;
}

export interface WasmRenderContext {
	readonly request: ReturnType<ReturnType<typeof openWasmViewport>['begin']>;
	readonly admission: 'SafeEditable' | 'ReadOnly';
	readonly wasmPath: string;
	readonly integrity: string;
	readonly tile: Tile;
	readonly memory: WebAssembly.Memory;
	/** Host performance clock limit, including synchronous worker startup. */
	readonly deadline: number;
	/** Persists across renders. Terminate the worker and release memory on abort. */
	readonly channelSignal: AbortSignal;
	/** Cancellation of this render only. */
	readonly signal: AbortSignal;
}

// Accept a deny-only policy for an isolated renderer with preloaded assets.
// Reject duplicate directives, source exceptions and additional policies.
function zeroEgress(policy: unknown): boolean {
	if (typeof policy !== 'string' || /[^\t\x20-\x7e]/.test(policy)) return false;
	const seen: string[] = [];
	for (const directive of policy.toLowerCase().split(';')) {
		const value = directive.trim();
		if (!value) continue;
		const [name, source, extra] = value.split(/\s+/);
		if (!DENY_DIRECTIVES.has(name) || seen.includes(name) || source !== "'none'" || extra) return false;
		seen.push(name);
	}
	return seen.includes('default-src') && seen.includes('connect-src');
}

function requireRendererPolicy(options: WasmHostOptions) {
	if (Object.getOwnPropertyDescriptor(options, 'enabled')?.value !== true) throw new Error('Disabled');
	if (!zeroEgress(Object.getOwnPropertyDescriptor(options, 'rendererCsp')?.value)) throw new Error('InvalidCsp');
}

function hasOnlyDataProperties(document: object): boolean {
	return Reflect.ownKeys(document).every(key => {
		const field = Object.getOwnPropertyDescriptor(document, key);
		return field !== undefined && Object.hasOwn(field, 'value');
	});
}

/**
 * Offline qualification only. The trusted dispatcher must bind this memory as
 * the module's sole linear memory and listen for channelSignal until close.
 * Close on grant, version or policy changes. No worker or asset is loaded here.
 */
export function createWasmHostAdapter(options: WasmHostOptions = { enabled: false }) {
	requireRendererPolicy(options);
	const { document } = options;
	if (!document || typeof document !== 'object' || !hasOnlyDataProperties(document)) throw new Error('Rejected');
	const { admission } = pdfAdmissionState(document);
	if (admission === 'Rejected') throw new Error('Rejected');
	const version = { ...document, admission };
	const { budget, wasmPath, integrity, tile, textLayer } = options;
	const view = viewportModel({ enabled: true, wasmPath, integrity, tile, textLayer });
	if (view.status !== 'ready' || !wasmPath || !integrity) throw new Error('InvalidViewport');
	if (!budget) throw new Error('InvalidBudget');
	const { memoryPages, timeoutMs } = budget;
	// Reading viewport inputs and copying the version can synchronously change policy or grants.
	if (options.document !== document || !hasOnlyDataProperties(document)
		|| pdfAdmissionState(document).admission !== admission
		|| Object.getOwnPropertyDescriptor(document, 'authorized')?.value !== true
		|| VERSION_FIELDS.some(key => !Object.is(
			Object.getOwnPropertyDescriptor(document, key)?.value,
			Object.getOwnPropertyDescriptor(version, key)?.value
		))) {
		throw new Error('Rejected');
	}
	requireRendererPolicy(options);
	if (Object.getOwnPropertyDescriptor(options, 'wasmPath')?.value !== wasmPath
		|| Object.getOwnPropertyDescriptor(options, 'integrity')?.value !== integrity) {
		throw new Error('InvalidViewport');
	}
	if (Object.getOwnPropertyDescriptor(options, 'budget')?.value !== budget
		|| Object.getOwnPropertyDescriptor(budget, 'memoryPages')?.value !== memoryPages
		|| Object.getOwnPropertyDescriptor(budget, 'timeoutMs')?.value !== timeoutMs) {
		throw new Error('InvalidBudget');
	}
	const bridge = openWasmViewport(version, { memoryPages, timeoutMs }, 'wasmQualification');
	const size = Object.freeze(view.tile);
	const initial = Math.ceil(size.width * size.height * 4 / PAGE_BYTES);
	if (initial > memoryPages) throw new Error('OutOfMemory');
	// Only shared memory can cross the worker boundary while the host observes
	// its growth. Browser qualification therefore needs cross-origin isolation.
	let channelMemory: WebAssembly.Memory | undefined = new WebAssembly.Memory({
		initial, maximum: memoryPages, shared: true
	});
	const channel = new AbortController();
	const assets = { wasmPath, integrity, admission, tile: size, channelSignal: channel.signal } as const;
	let starting = false;
	let abortRender: ((error: Error) => void) | undefined;

	function close(reason: 'Cancelled' | 'Timeout' | 'Trap') {
		if (!channelMemory) return;
		channelMemory = undefined;
		const error = new Error(reason);
		channel.abort(error);
		abortRender?.(error);
	}

	async function render(
		input: Render, extent: Point, dispatch: (job: WasmRenderContext) => Promise<unknown>,
		{ copyPixels = false } = {}
	) {
		const memory = channelMemory;
		if (!memory) throw new Error('Closed');
		if (starting || abortRender) throw new Error('Busy');
		// Reading proxied render inputs can synchronously reenter or close the host.
		let request: WasmRenderContext['request'];
		starting = true;
		try {
			request = Object.freeze(bridge.begin(input, extent));
		} finally {
			starting = false;
		}
		if (channel.signal.aborted) throw channel.signal.reason;
		const controller = new AbortController();
		const { signal } = controller;
		const start = performance.now();
		const deadline = start + timeoutMs;
		const timer = setTimeout(() => close('Timeout'), timeoutMs);
		function checkDeadline() {
			const now = performance.now();
			if (now >= deadline) close('Timeout');
			if (signal.aborted) throw signal.reason;
			return Math.floor(now - start);
		}
		try {
			const output = copyPixels ? new Uint8ClampedArray(memory.buffer, 0, size.width * size.height * 4) : undefined;
			// Settle even if the worker never replies or ignores cancellation.
			const outcome = await new Promise<unknown>((resolve, reject) => {
				abortRender = error => {
					clearTimeout(timer);
					reject(error);
					controller.abort(error);
				};
				output?.fill(0);
				checkDeadline();
				dispatch({ ...assets, memory, request, signal, deadline }).then(resolve, reject);
			}).then(reply => ({ reply }), (error: unknown) => ({ error }));
			// A busy event loop can deliver a reply or failure before an overdue timer.
			const elapsedMs = checkDeadline();
			if ('error' in outcome) throw outcome.error;
			const result = bridge.finish(outcome.reply, { elapsedMs, peakPages: memory.buffer.byteLength / PAGE_BYTES });
			if (result.width !== size.width || result.height !== size.height) {
				throw new Error('InvalidTile');
			}
			// Snapshot before releasing the channel to the next render.
			const pixels = output?.slice();
			checkDeadline();
			return { sequence: request.sequence, tile: result, ...(pixels && { pixels }) };
		} catch (error) {
			// A failed dispatcher or an unidentifiable reply cannot consume its own token.
			bridge.retire(request.sequence);
			if (!signal.aborted) checkDeadline();
			// A worker that failed to stop may still write to this channel's shared memory.
			if (error instanceof WorkerTerminationError) close('Trap');
			throw error;
		} finally {
			if (!signal.aborted) clearTimeout(timer);
			abortRender = undefined;
		}
	}

	function validate(message: unknown, serverAudit?: CopyAudit) {
		if (!channelMemory) throw new Error('Closed');
		bridge.validate(message, serverAudit);
		if (!channelMemory) throw new Error('Closed');
	}

	return Object.freeze({ admission, render, validate, close: () => close('Cancelled') });
}

type ViewportKey = Pick<KeyboardEvent, 'key' | 'isComposing'> &
	Partial<Pick<KeyboardEvent, 'keyCode' | 'defaultPrevented' | 'repeat' | 'ctrlKey' | 'altKey' | 'metaKey' | 'shiftKey'>>;

/** Focus and activation intents only. All edits still go through the P01 gate. */
export function viewportKeyCommand(event: ViewportKey) {
	if (event.isComposing || event.keyCode === 229 || event.defaultPrevented || event.repeat ||
		event.ctrlKey || event.altKey || event.metaKey || event.shiftKey) return null;
	switch (event.key) {
		case 'Enter': return 'Activate';
		case 'Escape': return 'Cancel';
		case 'ArrowLeft': case 'ArrowUp': return 'FocusPrevious';
		case 'ArrowRight': case 'ArrowDown': return 'FocusNext';
		case 'Home': return 'FocusFirst';
		case 'End': return 'FocusLast';
		default: return null;
	}
}
