import { describe, expect, it } from 'vitest';
import {
	DEFAULT_VIEWPORT_MODE, openWasmViewport,
	type CopyAudit, type ViewportDocument, type ViewportInteraction, type WorkerReply
} from './wasmViewportBridge';

const document: ViewportDocument = {
	admission: 'SafeEditable', pageCount: 2, signed: false,
	deleteProtected: false, legalHold: false, worm: false
};
const budget = { memoryPages: 4, timeoutMs: 5000 };
const usage = { peakPages: 4, elapsedMs: 4999 };
const render = { page: 1, zoom: 1, dpi: 96 };
const extent = { x: 612, y: 792 };
const rect = { start: { x: 0, y: 0 }, end: extent };
const tile = { width: 256, height: 256, sha256: 'a'.repeat(64) };
const audit = { passed: true, fauxRedactionCount: 0, recoverableTextCount: 0 };
const copySha256 = 'b'.repeat(64);
const evidence: CopyAudit = { method: 'true_burn', copySha256, audit };

function open(overrides: Partial<ViewportDocument> = {}) {
	return openWasmViewport({ ...document, ...overrides }, budget, 'wasmQualification');
}

function success(sequence: number): WorkerReply {
	return { kind: 'tile', sequence, tile };
}

function ready(overrides: Partial<ViewportDocument> = {}) {
	const view = open(overrides);
	const { sequence } = view.begin(render, extent);
	view.finish(success(sequence), usage);
	return { view, sequence };
}

describe('PdfSet offline viewport qualification', () => {
	it('keeps Phase A active by default and refuses rejected or empty documents', () => {
		expect(DEFAULT_VIEWPORT_MODE).toBe('phaseA');
		expect(() => openWasmViewport(document, budget)).toThrow('Disabled');
		expect(() => open({ admission: 'Rejected' })).toThrow('Rejected');
		for (const pageCount of [0, 1.5, Infinity, 2 ** 32]) {
			expect(() => open({ pageCount })).toThrow('InvalidPage');
		}
	});

	it('bounds the host memory and deadline before dispatch', () => {
		for (const limits of [
			{ memoryPages: 0 }, { memoryPages: 4097 }, { memoryPages: NaN },
			{ timeoutMs: 0 }, { timeoutMs: 5001 }, { timeoutMs: 1.5 }
		]) {
			expect(() => openWasmViewport(document, { ...budget, ...limits }, 'wasmQualification'))
				.toThrow('InvalidBudget');
		}
	});

	it('snapshots server admission, host limits and displayed dimensions', () => {
		const facts = { ...document, signed: true };
		const limits = { ...budget };
		const size = { ...extent };
		const view = openWasmViewport(facts, limits, 'wasmQualification');
		facts.signed = false;
		limits.memoryPages++;
		const first = view.begin(render, size);
		expect(() => view.finish(success(first.sequence), { ...usage, peakPages: 5 })).toThrow('OutOfMemory');
		const { sequence } = view.begin(render, size);
		size.x++;
		view.finish(success(sequence), usage);
		expect(() => view.validate({ kind: 'selectionHitTest', sequence, point: size })).toThrow('InvalidGeometry');
		expect(() => view.validate({ kind: 'imeCaret', sequence, rect })).toThrow('SignedBytes');
	});

	it('checks one-based pages, finite scales and trusted point dimensions', () => {
		const view = open();
		view.begin({ page: 2, zoom: 8, dpi: 600 }, { x: 1, y: 14400 });
		view.begin({ page: 1, zoom: 0.1, dpi: 36 }, extent);
		for (const change of [
			{ page: 0 }, { page: 3 }, { page: 1.5 }, { page: NaN },
			{ zoom: 0.09 }, { zoom: 8.01 }, { zoom: NaN },
			{ dpi: 35 }, { dpi: 601 }, { dpi: Infinity }, { url: 'external' }
		]) {
			expect(() => view.begin({ ...render, ...change }, extent)).toThrow();
		}
		for (const x of [0, 14401, NaN, Infinity]) {
			expect(() => view.begin(render, { ...extent, x })).toThrow('InvalidGeometry');
		}
	});

	it('supersedes every render, rejects replay and cancels pending or ready frames', () => {
		const view = open();
		const first = view.begin(render, extent);
		expect(first).toEqual({ kind: 'render', sequence: 1, ...render });
		const { sequence } = view.begin({ ...render, dpi: 144 }, extent);
		expect(sequence).toBe(2);
		expect(() => view.cancel(first.sequence)).toThrow('Stale');
		expect(() => view.finish(success(first.sequence), usage)).toThrow('Stale');
		const hit = { kind: 'selectionHitTest', sequence, point: extent };
		expect(() => view.validate(hit)).toThrow('NotReady');
		expect(view.finish(success(sequence), usage)).toEqual(tile);
		expect(() => view.finish(success(sequence), usage)).toThrow('Stale');
		view.validate(hit);
		expect(view.cancel(sequence)).toEqual({ kind: 'cancel', sequence });
		expect(() => view.validate(hit)).toThrow('Stale');
		const next = view.begin(render, extent);
		view.cancel(next.sequence);
		expect(() => view.finish(success(next.sequence), usage)).toThrow('Stale');
	});

	it('consumes failures, over-budget results and malformed replies exactly once', () => {
		const view = open();
		for (const change of [
			{ elapsedMs: 5000 }, { elapsedMs: NaN }, { elapsedMs: -1 },
			{ peakPages: 5 }, { peakPages: 3 }, { peakPages: Infinity }, { peakPages: 3.5 }
		]) {
			const { sequence } = view.begin(render, extent);
			expect(() => view.finish(success(sequence), { ...usage, ...change })).toThrow();
			expect(() => view.finish(success(sequence), usage)).toThrow('Stale');
		}
		for (const reply of [
			{ kind: 'failure', reason: 'Trap' }, { kind: 'failure', reason: 'Cancelled' },
			{ kind: 'other', tile }, { kind: 'tile', tile, usage },
			{ kind: 'tile', tile: { ...tile, width: 0 } },
			{ kind: 'tile', tile: { ...tile, width: 1, height: 4097 } },
			{ kind: 'tile', tile: { ...tile, sha256: 'invalid' } },
			{ kind: 'tile', tile: { ...tile, url: 'external' } }
		]) {
			const { sequence } = view.begin(render, extent);
			expect(() => view.finish({ sequence, ...reply }, usage)).toThrow();
			expect(() => view.finish(success(sequence), usage)).toThrow('Stale');
		}
	});

	it('bounds selection, annotation and IME rectangles to the displayed page', () => {
		const { view, sequence } = ready();
		const hit = { kind: 'selectionHitTest', sequence, point: extent };
		view.validate(hit);
		for (const point of [{ x: -1, y: 1 }, { x: 1, y: 793 }, { x: NaN, y: 1 }, { x: 2, y: Infinity }]) {
			expect(() => view.validate({ ...hit, point })).toThrow('InvalidGeometry');
		}
		for (const kind of ['annotationOverlay', 'imeCaret']) {
			view.validate({ kind, sequence, rect });
			for (const end of [{ x: 0, y: 1 }, { x: 1, y: 0 }, { x: 613, y: 2 }, { x: 1, y: NaN }]) {
				expect(() => view.validate({ kind, sequence, rect: { ...rect, end } })).toThrow('InvalidGeometry');
			}
		}
		view.begin(render, extent);
		expect(() => view.validate(hit)).toThrow('Stale');
	});

	it('limits focus mirrors to bounded editor navigation and meaningful labels', () => {
		const { view, sequence } = ready();
		const shortcut = { key: 'Tab', shift: false, ctrl: false, alt: false, meta: false } as const;
		const mirror = {
			kind: 'accessibilityMirror', sequence, focus: rect,
			binding: { scope: 'Editor', command: 'FocusNext', shortcut, announcement: 'Next region' }
		} satisfies ViewportInteraction;
		view.validate(mirror);
		for (const change of [
			{ scope: 'Toolbar' }, { shortcut: { ...shortcut, ctrl: true } },
			{ announcement: '\u200b' }, { announcement: '\u202ehidden' }, { announcement: '頁'.repeat(86) }
		]) {
			expect(() => view.validate({ ...mirror, binding: { ...mirror.binding, ...change } }))
				.toThrow('InvalidMirror');
		}
	});

	it('keeps signed and P01 read-only documents selectable but immutable', () => {
		for (const overrides of [{ signed: true }, { admission: 'ReadOnly' }] as const) {
			const { view, sequence } = ready(overrides);
			view.validate({ kind: 'selectionHitTest', sequence, point: extent });
			for (const message of [
				{ kind: 'annotationOverlay', rect }, { kind: 'imeCaret', rect },
				{ kind: 'saveRedactedCopy', copySha256 }, { kind: 'replaceOriginal' }
			]) {
				expect(() => view.validate({ sequence, ...message }, evidence)).toThrow(/SignedBytes|ReadOnly/);
			}
		}
	});

	it('denies egress, extra fields, admission overrides and original version mutations', () => {
		const { view, sequence } = ready();
		for (const kind of ['networkEgress', 'fetch', 'overrideAdmission', 'deleteVersion', 'replaceOriginal']) {
			expect(() => view.validate({ kind, sequence })).toThrow();
		}
		const hit = { kind: 'selectionHitTest', sequence, point: extent };
		expect(() => view.validate({ ...hit, admission: 'SafeEditable' })).toThrow();
		expect(() => view.validate({ ...hit, point: { ...extent, url: 'external' } })).toThrow();
		for (const protection of [{ deleteProtected: true }, { legalHold: true }, { worm: true }]) {
			const protectedView = ready(protection);
			expect(() => protectedView.view.validate({ kind: 'deleteVersion', sequence: protectedView.sequence }))
				.toThrow('ProtectedVersion');
		}
	});

	it('requires separate successful server evidence for exactly the burned copy', () => {
		const { view, sequence } = ready();
		const save = { kind: 'saveRedactedCopy', sequence, copySha256 };
		expect(() => view.validate({ ...save, audit }, evidence)).toThrow('AuditRequired');
		for (const receipt of [
			undefined, { ...evidence, audit: undefined }, { ...evidence, method: 'overlay' as const },
			{ ...evidence, copySha256: tile.sha256 }, { ...evidence, audit: { ...audit, passed: false } },
			{ ...evidence, audit: { ...audit, fauxRedactionCount: 1 } },
			{ ...evidence, audit: { ...audit, recoverableTextCount: 1 } }
		]) {
			expect(() => view.validate(save, receipt)).toThrow('AuditRequired');
		}
		view.validate(save, evidence);
	});
});
