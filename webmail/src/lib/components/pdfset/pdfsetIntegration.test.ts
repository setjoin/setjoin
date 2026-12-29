import { afterEach, beforeEach, describe, expect, it, onTestFinished, vi } from 'vitest';
import {
	DEFAULT_VIEWPORT_MODE, openWasmViewport, type CopyAudit, type WorkerReply
} from '$lib/pdfset/wasmViewportBridge';
import { pdfAdmissionState } from '../office/pdf-admission/admission';
import { envelopeModel, type EnvelopeEvidence } from './envelope-status/envelopeModel';
import { redactionAuditModel } from './redaction-audit/redactionAuditModel';
import { viewportModel } from './wasm-viewport/viewportModel';
import {
	createWasmHostAdapter, type WasmHostOptions, type WasmRenderContext
} from './wasm-viewport/wasmHostAdapter';

const options = {
	wasmPath: '/assets/pdf/renderer.wasm',
	integrity: 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
	rendererCsp: "default-src 'none'; connect-src 'none'",
	tile: { width: 128, height: 128 },
	budget: { memoryPages: 2, timeoutMs: 50 },
	document: {
		authorized: true, admission: 'SafeEditable', signed: false, pageCount: 2,
		deleteProtected: false, legalHold: false, worm: false
	}
} satisfies WasmHostOptions;
const input = { page: 1, zoom: 1, dpi: 96 };
const extent = { x: 612, y: 792 };
const signedSha256 = 'a'.repeat(64);
const copySha256 = 'b'.repeat(64);
const opened = {
	result: 'unwrapped', truncated: false, signatureVerified: true,
	signedSha256, unwrappedSha256: signedSha256, signedByteLength: 2048, unwrappedByteLength: 2048
} satisfies EnvelopeEvidence;
const clean = {
	method: 'true_burn', copySha256,
	audit: { passed: true, fauxRedactionCount: 0, recoverableTextCount: 0 }
} satisfies CopyAudit;

function openHost(document: WasmHostOptions['document'] = options.document) {
	const host = createWasmHostAdapter({ ...options, enabled: true, document });
	onTestFinished(host.close);
	return host;
}

async function renderTile({ request, tile }: WasmRenderContext): Promise<WorkerReply> {
	return { kind: 'tile', sequence: request.sequence, tile: { ...tile, sha256: 'c'.repeat(64) } };
}

describe('PdfSet Phase A admission and Phase B qualification', () => {
	beforeEach(() => {
		vi.useFakeTimers();
	});

	afterEach(() => {
		vi.restoreAllMocks();
		vi.useRealTimers();
	});

	it('keeps the viewport, host, bridge and envelope off by default even with valid inputs', () => {
		expect(DEFAULT_VIEWPORT_MODE).toBe('phaseA');
		expect(pdfAdmissionState(options.document).admission).toBe('SafeEditable');
		expect(viewportModel(options)).toEqual({ status: 'disabled' });
		expect(() => createWasmHostAdapter(options)).toThrow('Disabled');
		expect(() => openWasmViewport(options.document, options.budget)).toThrow('Disabled');
		expect(envelopeModel({ evidence: opened })).toEqual({ status: 'disabled', canExport: false });
	});

	it('keeps selectable text at the edges of a rotated crop after fractional zoom', async () => {
		// The host supplies the displayed extent in points and the text layer in tile pixels.
		const crop = { width: 80, height: 125 };
		const rotated = { x: crop.height, y: crop.width };
		const request = { page: 1, zoom: 1.6, dpi: 72 };
		const tile = { width: 200, height: 128 };
		const run = {
			x: 93 * request.zoom, y: 67 * request.zoom,
			width: 32 * request.zoom, height: 13 * request.zoom, text: 'Edge'
		};
		const config = { ...options, enabled: true, tile, textLayer: [run] };
		expect(viewportModel(config)).toMatchObject({
			status: 'ready', textLayer: [{ x: 148.8, y: 107.2, width: 51.2, height: 20.8, text: 'Edge' }]
		});
		for (const change of [{ width: 51.21 }, { height: 20.81 }]) {
			expect(viewportModel({ ...config, textLayer: [{ ...run, ...change }] }).status).toBe('invalid');
		}

		const host = createWasmHostAdapter(config);
		onTestFinished(host.close);
		const { sequence } = await host.render(request, rotated, renderTile);
		const hit = { kind: 'selectionHitTest', sequence, point: rotated };
		host.validate(hit);
		for (const point of [{ x: 125.01, y: 80 }, { x: 125, y: 80.01 }]) {
			expect(() => host.validate({ ...hit, point })).toThrow('InvalidGeometry');
		}
	});

	it('requires the unwrapped PDF to match the signed SHA-256 even for an intact envelope', () => {
		const check = (change: Partial<EnvelopeEvidence>) =>
			envelopeModel({ featureEnabled: true, evidence: { ...opened, ...change } });
		expect(check({ result: 'encrypted_outer_intact' })).toEqual({
			status: 'encrypted_outer_intact', canExport: false
		});
		expect(check({ unwrappedSha256: copySha256 })).toEqual({ status: 'tampered', canExport: false });
		expect(check({ unwrappedByteLength: 2047 })).toEqual({ status: 'tampered', canExport: false });
		expect(check({ signatureVerified: false })).toEqual({
			status: 'signature_unverified', canExport: false
		});
		expect(check({})).toEqual({ status: 'unwrapped_verified', canExport: true, signedSha256 });
	});

	it.each([
		{ admission: 'SafeEditable', signed: true, error: 'SignedBytes' },
		{ admission: 'ReadOnly', signed: false, error: 'ReadOnly' }
	] as const)('propagates ReadOnly through dispatch and blocks edits with $error', async ({
		admission, signed, error
	}) => {
		const document = {
			...options.document, admission, signed, copySha256,
			redaction: { method: clean.method, audit: { ...clean.audit, copySha256 } },
			outerEnvelope: signed ? { encrypted: true, signatureBytesPreserved: true } : undefined
		};
		const state = pdfAdmissionState(document);
		expect(state).toMatchObject({
			admission: 'ReadOnly', redaction: 'verified_zero_text', copyGatePassed: false
		});
		if (signed) {
			expect(state.envelope).toBe('preserved');
			expect(envelopeModel({ featureEnabled: true, evidence: opened }).canExport).toBe(true);
		}
		const host = openHost(document);
		const dispatch = vi.fn(renderTile);
		const { sequence } = await host.render(input, extent, dispatch);
		expect(host.admission).toBe(state.admission);
		expect(dispatch.mock.calls[0][0].admission).toBe(state.admission);
		host.validate({ kind: 'selectionHitTest', sequence, point: extent });
		const rect = { start: { x: 0, y: 0 }, end: extent };
		expect(() => host.validate({ kind: 'annotationOverlay', sequence, rect })).toThrow(error);
		expect(() => host.validate({ kind: 'saveRedactedCopy', sequence, copySha256 }, clean)).toThrow(error);
	});

	it.each([
		{ method: 'true_burn', fauxRedactionCount: 0, recoverableTextCount: 0, status: 'verified' },
		{ method: 'true_burn', fauxRedactionCount: 1, recoverableTextCount: 0, status: 'faux' },
		{ method: 'true_burn', fauxRedactionCount: 0, recoverableTextCount: 1, status: 'rejected' },
		{ method: 'overlay', fauxRedactionCount: 0, recoverableTextCount: 0, status: 'rejected' }
	] as const)('checks $method across save, export and the bridge ($status)', async ({
		method, fauxRedactionCount, recoverableTextCount, status
	}) => {
		const audit = { passed: true, fauxRedactionCount, recoverableTextCount };
		const receipt = { method, copySha256, audit };
		const decision = redactionAuditModel({
			currentRevision: copySha256,
			audit: { ...audit, revision: copySha256, method, status: 'completed' }
		});
		expect(decision.status).toBe(status);
		expect(decision.canSave).toBe(status === 'verified');
		const document = {
			...options.document, copySha256,
			redaction: { method, audit: { ...audit, copySha256 } }
		};
		expect(pdfAdmissionState(document).copyGatePassed).toBe(decision.canSave);
		const host = openHost(document);
		const { sequence, tile } = await host.render(input, extent, renderTile);
		expect(viewportModel({
			...options, enabled: true, tile,
			redaction: {
				true_burn: method === 'true_burn', faux_redaction_count: fauxRedactionCount,
				recoverable_text_count: recoverableTextCount
			}
		})).toMatchObject({
			status: 'ready',
			banner: { status: decision.canSave ? 'verified' : 'rejected', canDownloadOrExport: decision.canSave }
		});
		const save = { kind: 'saveRedactedCopy', sequence, copySha256 };
		if (decision.canSave) {
			host.validate(save, receipt);
			expect(() => host.validate({ ...save, copySha256: signedSha256 }, receipt)).toThrow('AuditRequired');
		} else {
			expect(() => host.validate(save, receipt)).toThrow('AuditRequired');
		}
	});

	it('gives the deadline precedence over a dispatcher rejection before the timer runs', async () => {
		const host = openHost();
		const { timeoutMs } = options.budget;
		const dispatch = vi.fn(renderTile).mockRejectedValue(new Error('Trap'));
		let now = 0;
		vi.spyOn(performance, 'now').mockImplementation(() => now);
		// Move only the monotonic clock while each rejected promise is queued.
		const early = host.render(input, extent, dispatch);
		now += timeoutMs - 1;
		await expect(early).rejects.toThrow('Trap');
		const [first] = dispatch.mock.calls[0];
		expect(first.channelSignal.aborted).toBe(false);
		const late = host.render(input, extent, dispatch);
		now += timeoutMs;
		await expect(late).rejects.toThrow('Timeout');
		const [second] = dispatch.mock.calls[1];
		expect(second.signal.aborted).toBe(true);
		expect(first.channelSignal.reason).toEqual(new Error('Timeout'));
		expect(second.signal.reason).toBe(first.channelSignal.reason);
		await expect(host.render(input, extent, renderTile)).rejects.toThrow('Closed');
		expect(vi.getTimerCount()).toBe(0);
	});

	it('aborts the idle channel once on close and retires the last completed tile', async () => {
		const host = openHost();
		const dispatch = vi.fn(renderTile);
		const terminate = vi.fn();
		await host.render(input, extent, dispatch);
		const [first] = dispatch.mock.calls[0];
		first.channelSignal.addEventListener('abort', terminate);
		const { sequence } = await host.render({ ...input, page: 2 }, extent, dispatch);
		const [second] = dispatch.mock.calls[1];
		expect(second.channelSignal).toBe(first.channelSignal);
		expect(second.signal).not.toBe(first.signal);
		expect(terminate).not.toHaveBeenCalled();
		const save = { kind: 'saveRedactedCopy', sequence, copySha256 };
		host.validate(save, clean);
		host.close();
		host.close();
		expect(terminate).toHaveBeenCalledTimes(1);
		expect(first.channelSignal.aborted).toBe(true);
		expect(first.channelSignal.reason).toEqual(new Error('Cancelled'));
		expect(first.signal.aborted).toBe(false);
		expect(second.signal.aborted).toBe(false);
		expect(() => host.validate(save, clean)).toThrow('Closed');
		await expect(host.render(input, extent, dispatch)).rejects.toThrow('Closed');
		expect(dispatch).toHaveBeenCalledTimes(2);
	});
});
