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
export type CopyAudit = RedactionEvidence & { readonly copySha256: string };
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
	return typeof value === 'object' && value !== null && !Array.isArray(value)
		&& (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
}

function exact(value: unknown, ...keys: string[]): value is Record<string, unknown> {
	return record(value) && Reflect.ownKeys(value).length === keys.length
		&& keys.every(key => Object.hasOwn(value, key));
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

function inside(point: unknown, extent: Point): point is Point {
	return exact(point, 'x', 'y') && between(point.x, 0, extent.x) && between(point.y, 0, extent.y);
}

function rectangle(rect: unknown, extent: Point): rect is Rect {
	return exact(rect, 'start', 'end') && inside(rect.start, extent) && inside(rect.end, extent)
		&& rect.start.x < rect.end.x && rect.start.y < rect.end.y;
}

function editorBinding(value: unknown): value is EditorBinding {
	if (!exact(value, 'scope', 'command', 'shortcut', 'announcement') || value.scope !== 'Editor') return false;
	const { shortcut, command, announcement } = value;
	if (!exact(shortcut, 'key', 'shift', 'ctrl', 'alt', 'meta')
		|| shortcut.ctrl !== false || shortcut.alt !== false || shortcut.meta !== false
		|| typeof shortcut.shift !== 'boolean') return false;
	if (typeof announcement !== 'string' || announcement.length > 256
		|| new TextEncoder().encode(announcement).length > 256
		|| /[\p{Cc}\p{Cs}\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069]/u.test(announcement)) return false;
	// Joiners and variation selectors may accompany text, but cannot form a label alone.
	if (!announcement.replace(/[\s\u00ad\u200b-\u200d\u2060]|[\ufe00-\ufe0f]/gu, '')) return false;
	if (shortcut.key === 'Tab') return command === (shortcut.shift ? 'FocusPrevious' : 'FocusNext');
	if (shortcut.shift) return false;
	switch (shortcut.key) {
		case 'Home': return command === 'FocusFirst';
		case 'End': return command === 'FocusLast';
		case 'ArrowLeft': case 'ArrowRight': case 'ArrowUp': case 'ArrowDown':
			return command === 'FocusNext' || command === 'FocusPrevious';
		default: return false;
	}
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
		if (!exact(extent, 'x', 'y') || !between(extent.x, 1, 14400) || !between(extent.y, 1, 14400)) {
			throw new Error('InvalidGeometry');
		}
		frame = undefined;
		if (sequence === U32_MAX) throw new Error('SequenceExhausted');
		sequence++;
		frame = { extent: { x: extent.x, y: extent.y }, ready: false };
		return { kind: 'render', sequence, page, zoom, dpi } as const;
	}

	function current(token: unknown) {
		if (!frame || token !== sequence) throw new Error('Stale');
		return frame;
	}

	function cancel(token: number) {
		current(token);
		frame = undefined;
		return { kind: 'cancel', sequence } as const;
	}

	function finish(reply: unknown, usage: HostUsage): Tile {
		if (!record(reply)) throw new Error('InvalidReply');
		const pending = current(reply.sequence);
		if (pending.ready) throw new Error('Stale');
		// Retire the request before inspecting the outcome, including malformed replies.
		frame = undefined;
		if (!integer(usage.elapsedMs, 0, timeoutMs - 1)) throw new Error('Timeout');
		if (!integer(usage.peakPages, 0, memoryPages)) throw new Error('OutOfMemory');
		if (reply.kind === 'failure' && exact(reply, 'kind', 'sequence', 'reason')
			&& failures.some(reason => reason === reply.reason)) {
			throw new Error(String(reply.reason));
		}
		if (reply.kind !== 'tile' || !exact(reply, 'kind', 'sequence', 'tile')) throw new Error('InvalidReply');
		const { tile } = reply;
		if (!exact(tile, 'width', 'height', 'sha256') || !integer(tile.width, 1, 4096)
			|| !integer(tile.height, 1, 4096) || !digest(tile.sha256)
			|| tile.width * tile.height * 4 > usage.peakPages * 65536) {
			throw new Error('InvalidTile');
		}
		frame = { extent: pending.extent, ready: true };
		return { width: tile.width, height: tile.height, sha256: tile.sha256 };
	}

	function editable() {
		if (signed !== false) throw new Error('SignedBytes');
		if (admission !== 'SafeEditable') throw new Error('ReadOnly');
	}

	/** Only the host supplies the successful server audit, separately from the message. */
	function validate(message: unknown, serverAudit?: CopyAudit): void {
		if (!record(message)) throw new Error('InvalidMessage');
		const { ready, extent } = current(message.sequence);
		if (!ready) throw new Error('NotReady');
		switch (message.kind) {
			case 'selectionHitTest':
				if (!exact(message, 'kind', 'sequence', 'point') || !inside(message.point, extent)) {
					throw new Error('InvalidGeometry');
				}
				return;
			case 'annotationOverlay':
			case 'imeCaret':
				editable();
				if (!exact(message, 'kind', 'sequence', 'rect') || !rectangle(message.rect, extent)) {
					throw new Error('InvalidGeometry');
				}
				return;
			case 'accessibilityMirror':
				if (!exact(message, 'kind', 'sequence', 'focus', 'binding') || !editorBinding(message.binding)) {
					throw new Error('InvalidMirror');
				}
				if (!rectangle(message.focus, extent)) throw new Error('InvalidGeometry');
				return;
			case 'saveRedactedCopy':
				editable();
				if (!exact(message, 'kind', 'sequence', 'copySha256') || !digest(message.copySha256)
					|| serverAudit?.copySha256 !== message.copySha256
					|| redactionStatus(serverAudit) !== 'verified_zero_text') throw new Error('AuditRequired');
				return;
			case 'networkEgress': throw new Error('NetworkEgress');
			case 'replaceOriginal':
			case 'deleteVersion':
				if (deleteProtected || legalHold || worm) throw new Error('ProtectedVersion');
				editable();
				throw new Error('ServerOnly');
			case 'overrideAdmission': throw new Error('ServerOnly');
			default: throw new Error('InvalidMessage');
		}
	}

	return { begin, cancel, finish, validate };
}
