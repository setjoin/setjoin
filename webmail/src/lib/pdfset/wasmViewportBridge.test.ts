import { SvelteSet } from 'svelte/reactivity';
import { describe, expect, it } from 'vitest';
import {
	DEFAULT_VIEWPORT_MODE, nextViewportSequence, openWasmViewport,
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
		for (const page of [0, 3, 1.5, NaN]) {
			expect(() => view.begin({ ...render, page }, extent)).toThrow('InvalidPage');
		}
		for (const change of [
			{ zoom: 0.09 }, { zoom: 8.01 }, { zoom: NaN },
			{ dpi: 35 }, { dpi: 601 }, { dpi: Infinity }
		]) {
			expect(() => view.begin({ ...render, ...change }, extent)).toThrow('InvalidScale');
		}
		const extra = { ...render, url: 'external' };
		expect(() => view.begin(extra, extent)).toThrow('InvalidRender');
		for (const x of [0, 14401, NaN, Infinity]) {
			expect(() => view.begin(render, { ...extent, x })).toThrow('InvalidGeometry');
		}
	});

	it('issues the last unsigned sequence once and refuses to wrap', () => {
		const last = nextViewportSequence(0xffff_fffe);
		expect(last).toBe(0xffff_ffff);
		expect(() => nextViewportSequence(last)).toThrow('SequenceExhausted');
	});

	it('rejects malformed sequence fields without consuming a different request', () => {
		const view = open();
		const { sequence } = view.begin(render, extent);
		const invalid = [0, -1, 1.5, NaN, Infinity, 2 ** 32, '1', null];
		for (const token of invalid) {
			expect(() => view.finish({ kind: 'tile', sequence: token, tile }, usage)).toThrow('InvalidReply');
		}
		expect(view.finish(success(sequence), usage)).toEqual(tile);
		for (const token of invalid) {
			expect(() => view.validate({ kind: 'selectionHitTest', sequence: token, point: extent }))
				.toThrow('InvalidMessage');
		}
		view.validate({ kind: 'selectionHitTest', sequence, point: extent });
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
		for (const [change, expected] of [
			[{ elapsedMs: 5000 }, 'Timeout'], [{ elapsedMs: NaN }, 'Timeout'], [{ elapsedMs: -1 }, 'Timeout'],
			[{ peakPages: 5 }, 'OutOfMemory'], [{ peakPages: 3 }, 'InvalidTile'],
			[{ peakPages: Infinity }, 'OutOfMemory'], [{ peakPages: 3.5 }, 'OutOfMemory']
		] as const) {
			const { sequence } = view.begin(render, extent);
			expect(() => view.finish(success(sequence), { ...usage, ...change })).toThrow(expected);
			expect(() => view.finish(success(sequence), usage)).toThrow('Stale');
		}
		for (const [reply, expected] of [
			[{ kind: 'failure', reason: 'Trap' }, 'Trap'],
			[{ kind: 'failure', reason: 'Cancelled' }, 'Cancelled'],
			[{ kind: 'failure', reason: 'Unknown' }, 'InvalidReply'],
			[{ kind: 'other', tile }, 'InvalidReply'],
			[{ kind: 'tile', tile, usage }, 'InvalidReply'],
			[{ kind: 'tile', tile: { ...tile, width: 0 } }, 'InvalidTile'],
			[{ kind: 'tile', tile: { ...tile, width: 1, height: 4097 } }, 'InvalidTile'],
			[{ kind: 'tile', tile: { ...tile, sha256: 'invalid' } }, 'InvalidTile'],
			[{ kind: 'tile', tile: { ...tile, url: 'external' } }, 'InvalidTile']
		] as const) {
			const { sequence } = view.begin(render, extent);
			expect(() => view.finish({ sequence, ...reply }, usage)).toThrow(expected);
			expect(() => view.finish(success(sequence), usage)).toThrow('Stale');
		}
	});

	it('requires a record with a sequence and accepts null-prototype records', () => {
		const view = open();
		const { sequence } = view.begin(render, extent);
		for (const reply of [null, [], Object.create(null)]) {
			expect(() => view.finish(reply, usage)).toThrow('InvalidReply');
		}
		const reply = Object.assign(Object.create(null), success(sequence));
		expect(view.finish(reply, usage)).toEqual(tile);
		view.validate(Object.assign(Object.create(null), { kind: 'selectionHitTest', sequence, point: extent }));
	});

	it('consumes a matching sequence even on a malformed reply envelope', () => {
		const view = open();
		const { sequence } = view.begin(render, extent);
		const malformed = Object.assign([], success(sequence));
		expect(() => view.finish(malformed, usage)).toThrow('InvalidReply');
		expect(() => view.finish(success(sequence), usage)).toThrow('Stale');

		const next = view.begin(render, extent);
		expect(() => view.finish(malformed, usage)).toThrow('Stale');
		expect(view.finish(success(next.sequence), usage)).toEqual(tile);
	});

	it('cannot publish an old tile over a render started while reading the result', () => {
		const view = open();
		const first = view.begin(render, extent);
		const smaller = { x: 100, y: 100 };
		let sequence = 0;
		const superseded = new Proxy(tile, {
			get(target, key) {
				if (key === 'width') sequence = view.begin({ ...render, page: 2 }, smaller).sequence;
				return Reflect.get(target, key);
			}
		});
		expect(() => view.finish({ ...success(first.sequence), tile: superseded }, usage)).toThrow('Stale');
		const hit = { kind: 'selectionHitTest', sequence, point: extent };
		expect(() => view.validate(hit)).toThrow('NotReady');
		expect(view.finish(success(sequence), usage)).toEqual(tile);
		expect(() => view.validate(hit)).toThrow('InvalidGeometry');
	});

	it('rejects an interaction if its frame is retired while reading the point', () => {
		const { view, sequence } = ready();
		const point = new Proxy(extent, {
			get(target, key) {
				if (key === 'x') view.retire(sequence);
				return Reflect.get(target, key);
			}
		});
		expect(() => view.validate({ kind: 'selectionHitTest', sequence, point })).toThrow('Stale');
	});

	it('uses the same values for validation, tile output and copy verification', () => {
		function singleRead<T extends object>(value: T): T {
			const seen = new SvelteSet<PropertyKey>();
			return new Proxy(value, {
				get(target, key) {
					if (seen.has(key)) throw new Error(`Repeated read of ${String(key)}`);
					seen.add(key);
					return Reflect.get(target, key);
				}
			});
		}
		const view = open();
		const { sequence } = view.begin(render, extent);
		const reply = singleRead({ kind: 'tile', sequence, tile: singleRead(tile) });
		expect(view.finish(reply, singleRead(usage))).toEqual(tile);
		view.validate(singleRead({ kind: 'saveRedactedCopy', sequence, copySha256 }), evidence);
	});

	it('rejects accessors without invoking them, even before dispatch by sequence or kind', () => {
		const view = open();
		const accessor = { get() { throw new Error('GetterInvoked'); } };
		const first = view.begin(render, extent);
		const noToken = Object.defineProperty(success(first.sequence), 'sequence', accessor);
		expect(() => view.finish(noToken, usage)).toThrow('InvalidReply');
		const noKind = Object.defineProperty(success(first.sequence), 'kind', accessor);
		expect(() => view.finish(noKind, usage)).toThrow('InvalidReply');
		expect(() => view.finish(success(first.sequence), usage)).toThrow('Stale');

		const second = view.begin(render, extent);
		const badUsage = Object.defineProperty({ ...usage }, 'peakPages', accessor);
		expect(() => view.finish(success(second.sequence), badUsage)).toThrow('OutOfMemory');
		const third = view.begin(render, extent);
		const badTile = Object.defineProperty({ ...tile }, 'width', accessor);
		expect(() => view.finish({ ...success(third.sequence), tile: badTile }, usage)).toThrow('InvalidTile');

		const { sequence } = view.begin(render, extent);
		view.finish(success(sequence), usage);
		const save = { kind: 'saveRedactedCopy', sequence, copySha256 };
		for (const field of ['kind', 'sequence']) {
			const message = Object.defineProperty({ ...save }, field, accessor);
			expect(() => view.validate(message, evidence)).toThrow('InvalidMessage');
		}
		const receipt = Object.defineProperty({ ...evidence }, 'copySha256', accessor);
		expect(() => view.validate(save, receipt)).toThrow('AuditRequired');
		const message = Object.defineProperty(save, 'copySha256', accessor);
		expect(() => view.validate(message, evidence)).toThrow('AuditRequired');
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
		view.validate({ ...mirror, binding: { ...mirror.binding, announcement: '頁\u{e0100}' } });
		for (const [key, shift, command] of [
			['Tab', true, 'FocusPrevious'], ['Home', false, 'FocusFirst'], ['End', false, 'FocusLast'],
			['ArrowLeft', false, 'FocusPrevious'], ['ArrowUp', false, 'FocusPrevious'],
			['ArrowRight', false, 'FocusNext'], ['ArrowDown', false, 'FocusNext']
		] as const) {
			const binding = { ...mirror.binding, command, shortcut: { ...shortcut, key, shift } };
			view.validate({ ...mirror, binding });
			const changed = { ...binding, shortcut: { ...binding.shortcut, shift: !shift } };
			expect(() => view.validate({ ...mirror, binding: changed })).toThrow('InvalidMirror');
		}
		for (const change of [
			{ scope: 'Toolbar' }, { shortcut: { ...shortcut, ctrl: true } },
			{ shortcut: { ...shortcut, key: 'Home' } }, { shortcut: { ...shortcut, key: 'End' } },
			{ shortcut: { ...shortcut, key: 'Tab', shift: true } },
			{ shortcut: { ...shortcut, key: 'ArrowUp' }, command: 'FocusLast' },
			{ announcement: '\u200b' }, { announcement: '\u{e0100}' }, { announcement: ' \u2061 ' },
			{ announcement: '\u202ehidden' }, { announcement: '頁'.repeat(86) }
		]) {
			expect(() => view.validate({ ...mirror, binding: { ...mirror.binding, ...change } }))
				.toThrow('InvalidMirror');
		}
	});

	it('keeps signed and P01 read-only documents selectable but immutable', () => {
		for (const [overrides, expected] of [
			[{ signed: true }, 'SignedBytes'], [{ admission: 'ReadOnly' }, 'ReadOnly']
		] as const) {
			const { view, sequence } = ready(overrides);
			view.validate({ kind: 'selectionHitTest', sequence, point: extent });
			for (const message of [
				{ kind: 'annotationOverlay', rect }, { kind: 'imeCaret', rect },
				{ kind: 'saveRedactedCopy', copySha256 }, { kind: 'replaceOriginal' }
			]) {
				expect(() => view.validate({ sequence, ...message }, evidence)).toThrow(expected);
			}
		}
	});

	it('denies egress, extra fields, admission overrides and original version mutations', () => {
		const { view, sequence } = ready();
		for (const [kind, expected] of [
			['networkEgress', 'NetworkEgress'], ['fetch', 'InvalidMessage'], ['overrideAdmission', 'ServerOnly'],
			['deleteVersion', 'ServerOnly'], ['replaceOriginal', 'ServerOnly']
		] as const) {
			expect(() => view.validate({ kind, sequence })).toThrow(expected);
		}
		const hit = { kind: 'selectionHitTest', sequence, point: extent };
		expect(() => view.validate({ ...hit, admission: 'SafeEditable' })).toThrow('InvalidGeometry');
		expect(() => view.validate({ ...hit, point: { ...extent, url: 'external' } })).toThrow('InvalidGeometry');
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
		const inherited: CopyAudit = Object.assign(Object.create({ copySha256 }), { method: 'true_burn', audit });
		expect(() => view.validate(save, inherited)).toThrow('AuditRequired');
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
