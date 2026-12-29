import { redactionStatus } from '../pdf/operations';
import type { RedactionEvidence } from '../pdf/types';

export type ViewportMode = 'phaseA' | 'wasmQualification';
export const DEFAULT_VIEWPORT_MODE: ViewportMode = 'phaseA';

export interface ViewportDocument {
	readonly admission: 'SafeEditable' | 'ReadOnly' | 'Rejected';
	readonly pageCount: number;
	readonly signed: boolean;
	readonly deleteProtected: boolean;
	readonly legalHold: boolean;
	readonly worm: boolean;
}

export type Budget = Readonly<{ memoryPages: number; timeoutMs: number }>;
export type HostUsage = Readonly<{ peakPages: number; elapsedMs: number }>;
export type CopyAudit = RedactionEvidence & {
	readonly copySha256: string;
	readonly visualOnly?: boolean;
};
export type Render = Readonly<{ page: number; zoom: number; dpi: number }>;
export type Point = Readonly<{ x: number; y: number }>;
type Rect = Readonly<{ start: Point; end: Point }>;
type Tile = Readonly<{ width: number; height: number; sha256: string }>;
type EditorBinding = {
	scope: 'Editor';
	command: 'FocusNext' | 'FocusPrevious' | 'FocusFirst' | 'FocusLast';
	shortcut: { key: string; shift: boolean; ctrl: false; alt: false; meta: false };
	announcement: string;
};

const failures = ['Cancelled', 'Timeout', 'OutOfMemory', 'MalformedDocument', 'Trap', 'InvalidTile'] as const;
export type WorkerReply =
	| { kind: 'tile'; sequence: number; tile: Tile }
	| { kind: 'failure'; sequence: number; reason: typeof failures[number] };

export type ViewportInteraction =
	| { kind: 'selectionHitTest'; sequence: number; point: Point }
	| { kind: 'annotationOverlay' | 'imeCaret'; sequence: number; rect: Rect }
	| { kind: 'accessibilityMirror'; sequence: number; focus: Rect; binding: EditorBinding }
	| { kind: 'saveRedactedCopy'; sequence: number; copySha256: string };

const U32_MAX = 0xffff_ffff;
const MAX_MEMORY_PAGES = 4096;
const MAX_TIMEOUT_MS = 5000;

function record(value: unknown): value is Record<string, unknown> {
	if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
	const prototype = Object.getPrototypeOf(value);
	return prototype === Object.prototype || prototype === null;
}

function dataProperty(value: object, key: string): boolean {
	const descriptor = Object.getOwnPropertyDescriptor(value, key);
	return !!descriptor && 'value' in descriptor;
}

function exact(value: unknown, ...keys: string[]): value is Record<string, unknown> {
	return record(value) && Reflect.ownKeys(value).length === keys.length
		&& keys.every(key => dataProperty(value, key));
}

function between(value: unknown, min: number, max: number): value is number {
	return typeof value === 'number' && Number.isFinite(value) && value >= min && value <= max;
}

function integer(value: unknown, min: number, max: number): value is number {
	return between(value, min, max) && Number.isSafeInteger(value);
}

function digest(value: unknown): value is string {
	return typeof value === 'string' && /^[0-9a-f]{64}$/.test(value);
}

function inside(point: unknown, extent: Point): Point | undefined {
	if (!exact(point, 'x', 'y')) return undefined;
	const { x, y } = point;
	return between(x, 0, extent.x) && between(y, 0, extent.y) ? { x, y } : undefined;
}

function rectangle(rect: unknown, extent: Point): boolean {
	if (!exact(rect, 'start', 'end')) return false;
	const start = inside(rect.start, extent);
	const end = inside(rect.end, extent);
	return !!start && !!end && start.x < end.x && start.y < end.y;
}

function editorBinding(value: unknown): value is EditorBinding {
	if (!exact(value, 'scope', 'command', 'shortcut', 'announcement') || value.scope !== 'Editor') return false;
	const { shortcut, command, announcement } = value;
	if (!exact(shortcut, 'key', 'shift', 'ctrl', 'alt', 'meta')) return false;
	const { key, shift, ctrl, alt, meta } = shortcut;
	if (ctrl !== false || alt !== false || meta !== false || typeof shift !== 'boolean') return false;
	if (typeof announcement !== 'string' || announcement.length > 256
		|| new TextEncoder().encode(announcement).length > 256
		|| /[\p{Cc}\p{Cs}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u.test(announcement)) return false;
	// Joiners and variation selectors may accompany text, but cannot form a label alone.
	if (!announcement.replace(/[\s\p{Default_Ignorable_Code_Point}]/gu, '')) return false;
	if (key === 'Tab') return command === (shift ? 'FocusPrevious' : 'FocusNext');
	if (shift) return false;
	switch (key) {
		case 'Home': return command === 'FocusFirst';
		case 'End': return command === 'FocusLast';
		case 'ArrowLeft': case 'ArrowRight': case 'ArrowUp': case 'ArrowDown':
			return command === 'FocusNext' || command === 'FocusPrevious';
		default: return false;
	}
}

export function nextViewportSequence(sequence: number): number {
	if (!integer(sequence, 0, U32_MAX - 1)) throw new Error('SequenceExhausted');
	return sequence + 1;
}

/**
 * Offline qualification only. Use a new isolated channel per approved build and
 * authorized version. The host owns the memory cap, clock and worker termination.
 * This guard never starts a worker, sends bytes or grants permission to write.
 */
export function openWasmViewport(
	document: ViewportDocument,
	budget: Budget,
	mode: ViewportMode = DEFAULT_VIEWPORT_MODE
) {
	if (mode !== 'wasmQualification') throw new Error('Disabled');
	const { admission, pageCount, signed, deleteProtected, legalHold, worm } = document;
	if (admission !== 'SafeEditable' && admission !== 'ReadOnly') throw new Error('Rejected');
	if (!integer(pageCount, 1, U32_MAX)) throw new Error('InvalidPage');
	const { memoryPages, timeoutMs } = budget;
	if (!integer(memoryPages, 1, MAX_MEMORY_PAGES) || !integer(timeoutMs, 1, MAX_TIMEOUT_MS)) {
		throw new Error('InvalidBudget');
	}

	let sequence = 0;
	let frame: { extent: Point; ready: boolean } | undefined;

	function begin(render: Render, extent: Point) {
		if (!exact(render, 'page', 'zoom', 'dpi')) throw new Error('InvalidRender');
		const { page, zoom, dpi } = render;
		if (!integer(page, 1, pageCount)) throw new Error('InvalidPage');
		if (!between(zoom, 0.1, 8) || !between(dpi, 36, 600)) throw new Error('InvalidScale');
		if (!exact(extent, 'x', 'y')) throw new Error('InvalidGeometry');
		const { x, y } = extent;
		if (!between(x, 1, 14400) || !between(y, 1, 14400)) throw new Error('InvalidGeometry');
		frame = undefined;
		sequence = nextViewportSequence(sequence);
		frame = { extent: { x, y }, ready: false };
		return { kind: 'render', sequence, page, zoom, dpi } as const;
	}

	function current(token: unknown) {
		if (!frame || token !== sequence) throw new Error('Stale');
		return frame;
	}

	function retire(token: number) {
		if (!frame || token !== sequence) return false;
		frame = undefined;
		return true;
	}

	function cancel(token: number) {
		if (!retire(token)) throw new Error('Stale');
		return { kind: 'cancel', sequence } as const;
	}

	function finish(reply: unknown, usage: HostUsage): Tile {
		if (typeof reply !== 'object' || reply === null) throw new Error('InvalidReply');
		const token: unknown = Object.getOwnPropertyDescriptor(reply, 'sequence')?.value;
		if (!integer(token, 1, U32_MAX)) throw new Error('InvalidReply');
		const pending = current(token);
		if (pending.ready) throw new Error('Stale');
		// Retire the request before inspecting the outcome, including malformed replies.
		frame = undefined;
		if (!record(reply)) throw new Error('InvalidReply');
		if (!dataProperty(usage, 'elapsedMs')) throw new Error('Timeout');
		if (!dataProperty(usage, 'peakPages')) throw new Error('OutOfMemory');
		const { elapsedMs, peakPages } = usage;
		if (!integer(elapsedMs, 0, timeoutMs - 1)) throw new Error('Timeout');
		if (!integer(peakPages, 0, memoryPages)) throw new Error('OutOfMemory');
		if (!dataProperty(reply, 'kind')) throw new Error('InvalidReply');
		const { kind } = reply;
		if (kind === 'failure') {
			if (!exact(reply, 'kind', 'sequence', 'reason')) throw new Error('InvalidReply');
			const { reason } = reply;
			if (typeof reason !== 'string' || !failures.some(code => code === reason)) throw new Error('InvalidReply');
			throw new Error(reason);
		}
		if (kind !== 'tile' || !exact(reply, 'kind', 'sequence', 'tile')) throw new Error('InvalidReply');
		const { tile } = reply;
		if (!exact(tile, 'width', 'height', 'sha256')) throw new Error('InvalidTile');
		const { width, height, sha256 } = tile;
		if (!integer(width, 1, 4096) || !integer(height, 1, 4096) || !digest(sha256)
			|| width * height * 4 > peakPages * 65536) {
			throw new Error('InvalidTile');
		}
		// Reading a proxied result can synchronously start a newer render.
		if (sequence !== token) throw new Error('Stale');
		frame = { extent: pending.extent, ready: true };
		return { width, height, sha256 };
	}

	function editable() {
		if (signed !== false) throw new Error('SignedBytes');
		if (admission !== 'SafeEditable') throw new Error('ReadOnly');
	}

	/** Only the host supplies the successful server audit, separately from the message. */
	function validate(message: unknown, serverAudit?: CopyAudit): void {
		if (!record(message) || !dataProperty(message, 'sequence') || !dataProperty(message, 'kind')) {
			throw new Error('InvalidMessage');
		}
		const { sequence: token, kind } = message;
		if (!integer(token, 1, U32_MAX)) throw new Error('InvalidMessage');
		const { ready, extent } = current(token);
		if (!ready) throw new Error('NotReady');
		switch (kind) {
			case 'selectionHitTest':
				if (!exact(message, 'kind', 'sequence', 'point') || !inside(message.point, extent)) {
					throw new Error('InvalidGeometry');
				}
				break;
			case 'annotationOverlay':
			case 'imeCaret':
				editable();
				if (!exact(message, 'kind', 'sequence', 'rect') || !rectangle(message.rect, extent)) {
					throw new Error('InvalidGeometry');
				}
				break;
			case 'accessibilityMirror': {
				if (!exact(message, 'kind', 'sequence', 'focus', 'binding')) throw new Error('InvalidMirror');
				const { binding, focus } = message;
				if (!editorBinding(binding)) throw new Error('InvalidMirror');
				if (!rectangle(focus, extent)) throw new Error('InvalidGeometry');
				break;
			}
			case 'saveRedactedCopy': {
				editable();
				if (!exact(message, 'kind', 'sequence', 'copySha256')) throw new Error('AuditRequired');
				const { copySha256 } = message;
				if (!digest(copySha256) || !serverAudit || !dataProperty(serverAudit, 'copySha256')
					|| serverAudit.copySha256 !== copySha256
					|| ('visualOnly' in serverAudit && !dataProperty(serverAudit, 'visualOnly'))) {
					throw new Error('AuditRequired');
				}
				const { visualOnly } = serverAudit;
				if ((visualOnly !== undefined && visualOnly !== false)
					|| redactionStatus(serverAudit) !== 'verified_zero_text') throw new Error('AuditRequired');
				break;
			}
			case 'networkEgress': throw new Error('NetworkEgress');
			case 'replaceOriginal':
			case 'deleteVersion':
				if (deleteProtected || legalHold || worm) throw new Error('ProtectedVersion');
				editable();
				throw new Error('ServerOnly');
			case 'overrideAdmission': throw new Error('ServerOnly');
			default: throw new Error('InvalidMessage');
		}
		current(token);
	}

	return { begin, cancel, finish, retire, validate };
}
