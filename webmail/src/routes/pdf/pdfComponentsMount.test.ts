import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { WasmWorkerRequest } from '$lib/components/pdfset/wasm-viewport/wasmWorker';
import { authGeneration, user } from '$lib/stores/auth';
import { discoveryRevision, jmapSession, sessionResolved } from '$lib/stores/session';
import type { JmapSession } from '$lib/types/jmap';
import Page from './+page.svelte';
import type { PdfPageContext } from './pdfPage';

const email = 'pdf-member@example.test';
const enabled = { pdfPhaseAEnabled: true, pdfWasmEnabled: true };
const wasm = {
	pageCount: 1,
	wasmPath: '/assets/pdf/renderer.wasm',
	integrity: 'sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=',
	rendererCsp: "default-src 'none'; connect-src 'none'",
	budget: { memoryPages: 2, timeoutMs: 50 },
	tile: { width: 128, height: 128 },
	textLayer: [{ x: 0, y: 0, width: 100, height: 20, text: 'Preview text' }]
};

function session(pdfset = true): JmapSession {
	const apps = { mail: false, pdf: true };
	const features = { assist: false, pdfset };
	return {
		username: email, accounts: {}, primaryAccounts: {}, capabilities: {},
		apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '',
		effectiveCapabilities: { apps, features }
	};
}

function context(): PdfPageContext & { wasm: typeof wasm } {
	return {
		userId: 7, authGeneration: get(authGeneration), discoveryRevision: get(discoveryRevision),
		tenantId: 4, versionId: 11, wasm,
		version: {
			tenantId: 4, authorized: true, signed: false, admission: 'SafeEditable',
			protection: {
				versionId: 11, deleteProtected: false, legalHoldActive: false,
				wormActive: false, effectiveDeleteProtected: false
			}
		},
		request: { commitCopy: vi.fn(), exportCopy: vi.fn() }
	};
}

function verifiedContext() {
	const pdf = context();
	const copySha256 = 'a'.repeat(64);
	pdf.version.copySha256 = copySha256;
	pdf.version.redaction = {
		method: 'true_burn',
		audit: { copySha256, passed: true, fauxRedactionCount: 0, recoverableTextCount: 0 }
	};
	return pdf;
}

function heldRequest() {
	let reject: (error: Error) => void;
	const result = new Promise<void>((_, fail) => { reject = fail; });
	const handler = vi.fn<() => Promise<void>>().mockReturnValueOnce(result).mockResolvedValue(undefined);
	return { handler, fail: () => reject(new Error('Host failure')) };
}

function expectNoExtras(container: HTMLElement) {
	expect(container.querySelector('[data-envelope-status], canvas, iframe, object, embed')).toBeNull();
	expect(screen.queryByRole('button', { name: 'Save redacted copy' })).toBeNull();
	expect(screen.queryByText(/PDF preview unavailable/)).toBeNull();
	expect(screen.queryByText('Preview text')).toBeNull();
}

// #1521 qualification uses synthetic RGBA8 pixels. Keep a copy of the actual
// listener so a queued reply can run even after removeEventListener and terminate.
const size = { width: 2, height: 1 };
const fresh = [17, 31, 47, 255, 63, 79, 95, 255];
const reply = { kind: 'tile', sequence: 1, tile: { ...size, sha256: 'c'.repeat(64) } };

function heldWorker() {
	const worker = Object.assign(new EventTarget(), {
		postMessage: vi.fn<(message: WasmWorkerRequest) => void>(), terminate: vi.fn()
	});
	const added = vi.spyOn(worker, 'addEventListener');
	const removed = vi.spyOn(worker, 'removeEventListener');
	return {
		worker,
		createWorker: vi.fn(() => worker),
		get job() { return worker.postMessage.mock.calls[0][0]; },
		queuedReply() {
			const listener = added.mock.calls.find(([name]) => name === 'message')?.[1];
			if (typeof listener !== 'function') throw new Error('Missing message listener');
			const event = new MessageEvent('message', { data: reply });
			return () => listener.call(worker, event);
		},
		send(data: unknown = reply) {
			worker.dispatchEvent(new MessageEvent('message', { data }));
		},
		expectRetired() {
			expect(worker.terminate).toHaveBeenCalledOnce();
			expect(added.mock.calls.map(([name]) => name).sort()).toEqual(['error', 'message', 'messageerror']);
			expect(removed.mock.calls).toEqual(added.mock.calls);
		}
	};
}

function qualified(worker: ReturnType<typeof heldWorker>, page = 1, pdf = context()) {
	return {
		pdfWasmEnabled: true,
		pdf: {
			...pdf,
			wasm: {
				...wasm, pageCount: 2, tile: size,
				textLayer: [{ x: 0, y: 0, ...size, text: `Preview page ${page}` }],
				qualification: {
					input: { page, zoom: 1, dpi: 96 }, extent: { x: 612, y: 792 },
					createWorker: worker.createWorker
				}
			}
		}
	};
}

function capturePaint() {
	const putImageData = vi.fn();
	const clearRect = vi.fn();
	const context = {
		createImageData(width: number, height: number) {
			return { width, height, data: new Uint8ClampedArray(width * height * 4) };
		},
		putImageData,
		clearRect
	};
	vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(context as unknown as CanvasRenderingContext2D);
	return putImageData;
}

async function flushRender() {
	await vi.advanceTimersByTimeAsync(0);
	await tick();
}

beforeEach(() => {
	vi.stubGlobal('fetch', vi.fn());
	user.set({ email, userId: 7, isAdmin: false, hasMailbox: true, accountType: 'member' });
	jmapSession.set(session());
	sessionResolved.set(true);
});

afterEach(() => {
	cleanup();
	user.set(null);
	jmapSession.set(null);
	sessionResolved.set(false);
	const network = globalThis.fetch;
	vi.unstubAllGlobals();
	expect(network).not.toHaveBeenCalled();
});

describe('PDF page component opt-ins', () => {
	it.each([undefined, false, 1, 'true'])('keeps the original document controls for %j', flag => {
		const flags = flag === undefined ? {} : {
			pdfPhaseAEnabled: flag as boolean, pdfWasmEnabled: flag as boolean
		};
		const { container } = render(Page, { data: { pdf: context(), ...flags } });
		expect(screen.getByText('Version details')).toBeVisible();
		expect(screen.getAllByRole('button')).toHaveLength(4);
		expectNoExtras(container);
	});

	it.each(['pdfPhaseAEnabled', 'pdfWasmEnabled'])('never reads an inherited %s getter', flag => {
		const readFlag = vi.fn(() => { throw new Error('Inherited flag read'); });
		const data = { pdf: context() };
		Object.setPrototypeOf(data, Object.defineProperty({}, flag, { get: readFlag }));
		const { container } = render(Page, { data });
		expect(readFlag).not.toHaveBeenCalled();
		expect(screen.getByText('Version details')).toBeVisible();
		expect(screen.getAllByRole('button')).toHaveLength(4);
		expectNoExtras(container);
	});

	it('withdraws Phase A without evaluating a throwing host flag getter', async () => {
		const pdf = verifiedContext();
		const { container, rerender } = render(Page, { data: { pdf, pdfPhaseAEnabled: true } });
		expect(screen.getByRole('button', { name: 'Save redacted copy' })).toBeEnabled();
		const read = vi.fn(() => { throw new Error('Unexpected flag read'); });
		await rerender({ data: Object.defineProperty({ pdf }, 'pdfPhaseAEnabled', { get: read }) });
		expect(read).not.toHaveBeenCalled();
		expectNoExtras(container);
		expect(screen.getByRole('button', { name: 'Save new copy' })).toBeEnabled();
	});

	it('shows the audit gate without signature warnings for an unsigned PDF', () => {
		const { container } = render(Page, { data: { pdf: verifiedContext(), pdfPhaseAEnabled: true } });
		expect(screen.getByRole('button', { name: 'Save redacted copy' })).toBeEnabled();
		expect(container.querySelector('[data-envelope-status]')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Export signed PDF' })).toBeNull();
		expect(screen.queryByText(/Export blocked/)).toBeNull();
	});

	it('withdraws signed-byte verification when the envelope or restored payload disagrees', async () => {
		const pdf = verifiedContext();
		pdf.request = { ...pdf.request, overwrite: vi.fn(), deleteVersion: vi.fn() };
		const digest = 'b'.repeat(64);
		const opened = {
			result: 'unwrapped', truncated: false, signatureVerified: true,
			signedSha256: digest, unwrappedSha256: digest, signedByteLength: 2048, unwrappedByteLength: 2048
		} as const;
		const intact = { encrypted: true, signatureBytesPreserved: true };
		function data(outerEnvelope?: typeof intact, evidence: PdfPageContext['envelopeEvidence'] = opened) {
			const version = { ...pdf.version, signed: true, outerEnvelope };
			return { pdfPhaseAEnabled: true, pdf: { ...pdf, version, envelopeEvidence: evidence } };
		}
		const { container, rerender } = render(Page, { data: data(intact) });
		const status = () => container.querySelector('[data-envelope-status]');
		expect(status()).toHaveAttribute('data-envelope-status', 'unwrapped_verified');
		expect(screen.getByText(/Signature bytes preserved verbatim/)).toBeVisible();
		for (const [change, expected] of [
			[data(), 'signature_unverified'],
			[data({ ...intact, encrypted: false }), 'signature_unverified'],
			[data({ ...intact, signatureBytesPreserved: false }), 'signature_unverified'],
			[data(intact, { ...opened, unwrappedSha256: 'c'.repeat(64) }), 'tampered'],
			[data(intact, { ...opened, unwrappedByteLength: 2047 }), 'tampered'],
			[data(undefined, { ...opened, truncated: true }), 'tampered'],
			[data(undefined, { ...opened, result: 'wrong_key' }), 'wrong_key']
		] as const) {
			await rerender({ data: change });
			expect(screen.getByText(/signature preservation are unverified/)).toBeVisible();
			expect(status()).toHaveAttribute('data-envelope-status', expected);
			expect(screen.queryByText('Signature verified')).toBeNull();
			expect(screen.queryByRole('toolbar')).toBeNull();
			for (const action of screen.getAllByRole('button')) expect(action).toBeDisabled();
		}
		await rerender({ data: data(intact) });
		expect(status()).toHaveAttribute('data-envelope-status', 'unwrapped_verified');
		for (const action of screen.getAllByRole('button')) expect(action).toBeDisabled();
		// An unsigned claim cannot unlock an original that still carries signed envelope facts.
		const version = { ...pdf.version, signed: false, outerEnvelope: intact };
		await rerender({ data: { pdfPhaseAEnabled: true, pdf: { ...pdf, version } } });
		expect(screen.getByText(/This PDF is unavailable/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		for (const handler of Object.values(pdf.request)) expect(handler).not.toHaveBeenCalled();
	});

	it('keeps the original locked until the last independent retention guard clears', async () => {
		const pdf = verifiedContext();
		const overwrite = vi.fn();
		const deleteVersion = vi.fn();
		function data(deleteProtected: boolean, legalHoldActive: boolean, wormActive: boolean) {
			const protection = { ...pdf.version.protection, deleteProtected, legalHoldActive, wormActive };
			const version = { ...pdf.version, protection };
			return { pdf: { ...pdf, version, request: { overwrite, deleteVersion } } };
		}
		const { rerender } = render(Page, { data: data(false, false, false) });
		const replace = screen.getByRole('button', { name: 'Overwrite original' });
		const remove = screen.getByRole('button', { name: 'Delete version' });
		expect(replace).toBeEnabled();
		expect(remove).toBeEnabled();
		for (const protectedData of [data(true, true, true), data(false, true, true), data(false, false, true)]) {
			await rerender({ data: protectedData });
			expect(replace).toBeDisabled();
			expect(remove).toBeDisabled();
			await fireEvent.click(replace);
			await fireEvent.click(remove);
		}
		expect(overwrite).not.toHaveBeenCalled();
		expect(deleteVersion).not.toHaveBeenCalled();
		await rerender({ data: data(false, false, false) });
		expect(replace).toBeEnabled();
		expect(remove).toBeEnabled();
	});

	it('mounts the real status, blocked gate and offline viewport only for the current version', async () => {
		const pdf = context();
		pdf.version.signed = true;
		pdf.version.outerEnvelope = { encrypted: true, signatureBytesPreserved: true };
		const { container } = render(Page, { data: { pdf, ...enabled } });
		expect(container.querySelector('[data-envelope-status]'))
			.toHaveAttribute('data-envelope-status', 'signature_unverified');
		expect(screen.getByRole('button', { name: 'Export signed PDF' })).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Save redacted copy' })).toBeDisabled();
		expect(screen.getByRole('alert')).toHaveTextContent('Save blocked');
		expect(screen.getByRole('region', { name: 'PDF page text' })).toHaveTextContent('Preview text');
		expect(container.querySelector('canvas')).toHaveAttribute('width', '128');
		expect(screen.getByText(/Redactions unverified/)).toBeVisible();
		expect(pdf.request?.commitCopy).not.toHaveBeenCalled();
		expect(pdf.request?.exportCopy).not.toHaveBeenCalled();

		jmapSession.set(session());
		await tick();
		expect(screen.getByText(/This PDF is unavailable/)).toBeVisible();
		expectNoExtras(container);
	});

	it('requires the current copy and its granted save handler independently of WASM', async () => {
		const pdf = verifiedContext();
		const data = { pdf, pdfPhaseAEnabled: true };
		const { container, rerender } = render(Page, { data });
		expect(container.querySelector('canvas')).toBeNull();
		const save = screen.getByRole('button', { name: 'Save redacted copy' });
		expect(save).toBeEnabled();
		await fireEvent.click(save);
		expect(pdf.request?.commitCopy).toHaveBeenCalledOnce();

		await rerender({ data: { ...data, pdf: { ...pdf, request: {} } } });
		expect(save).toBeDisabled();
		const version = { ...pdf.version, copySha256: 'b'.repeat(64) };
		await rerender({ data: { ...data, pdf: { ...pdf, version } } });
		expect(save).toBeDisabled();
	});

	it.each(['version', 'tenant', 'discovery'])('isolates saves of identical bytes across a %s change', async change => {
		const first = heldRequest();
		const second = heldRequest();
		const pdf = verifiedContext();
		pdf.request = { commitCopy: first.handler };
		const { rerender } = render(Page, { data: { pdf, pdfPhaseAEnabled: true } });
		const save = () => screen.getByRole('button', { name: 'Save new copy' });
		const audited = () => screen.getByRole('button', { name: 'Save redacted copy' });
		const failure = 'Could not save the copy. Try again.';
		save().click();
		audited().click();
		await tick();
		expect(first.handler).toHaveBeenCalledOnce();
		expect(save()).toBeDisabled();
		expect(audited()).toBeDisabled();

		if (change === 'discovery') jmapSession.set(session());
		const next = verifiedContext();
		if (change === 'version') {
			next.versionId = 12;
			next.version.protection = { ...next.version.protection, versionId: 12 };
		} else if (change === 'tenant') {
			next.tenantId = 5;
			next.version.tenantId = 5;
		}
		next.request = { commitCopy: second.handler };
		await rerender({ data: { pdf: next, pdfPhaseAEnabled: true } });
		expect(save()).toBeEnabled();
		expect(audited()).toBeEnabled();
		await fireEvent.click(save());
		first.fail();
		await tick();
		expect(screen.queryByText(failure)).toBeNull();
		expect(save()).toBeDisabled();
		expect(audited()).toBeDisabled();
		second.fail();
		await tick();
		expect(screen.getByText(failure)).toBeVisible();
		expect(audited()).toBeEnabled();
		await fireEvent.click(audited());
		expect(second.handler).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(failure)).toBeNull();
	});

	it.each([
		['exportCopy', 'Export copy'], ['overwrite', 'Overwrite original'], ['deleteVersion', 'Delete version']
	] as const)('handles duplicate submissions and host failures for %s', async (action, name) => {
		const pdf = verifiedContext();
		const held = heldRequest();
		pdf.request = { ...pdf.request, [action]: held.handler };
		render(Page, { data: { pdf } });
		const button = screen.getByRole('button', { name });
		const failure = `${name} — The request failed.`;
		button.click();
		button.click();
		await tick();
		expect(held.handler).toHaveBeenCalledOnce();
		expect(button).toBeDisabled();
		expect(screen.getByRole('button', { name: 'Save new copy' })).toBeEnabled();
		held.fail();
		await tick();
		expect(screen.getByText(failure)).toBeVisible();
		expect(screen.queryByText(/Host failure/)).toBeNull();
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(held.handler).toHaveBeenCalledTimes(2);
		expect(screen.queryByText(failure)).toBeNull();
	});

	it('reports only preview failure when an audited copy can still be exported', async () => {
		const pdf = verifiedContext();
		pdf.wasm = { ...wasm, rendererCsp: '' };
		const { container } = render(Page, { data: { pdf, ...enabled } });
		expect(screen.getByText('PDF preview unavailable.')).toBeVisible();
		expect(container.querySelector('canvas')).toBeNull();
		expect(screen.queryByText(/Download and export are blocked/)).toBeNull();
		const exportCopy = screen.getByRole('button', { name: 'Export copy' });
		expect(exportCopy).toBeEnabled();
		await fireEvent.click(exportCopy);
		expect(pdf.request?.exportCopy).toHaveBeenCalledOnce();
	});

	it('retires the WASM preview on a policy change and clears the warning on opt-out', async () => {
		const pdf = context();
		const { container, rerender } = render(Page, { data: { pdf, pdfWasmEnabled: true } });
		expect(screen.getByText('Preview text')).toBeVisible();
		expect(container.querySelector('[data-envelope-status]')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Save redacted copy' })).toBeNull();
		const invalid = { ...pdf, wasm: { ...wasm, rendererCsp: '' } };
		await rerender({ data: { pdf: invalid, pdfWasmEnabled: true } });
		expect(screen.getByText(/PDF preview unavailable/)).toBeVisible();
		expect(container.querySelector('canvas')).toBeNull();
		expect(screen.queryByText('Preview text')).toBeNull();
		await rerender({ data: { pdf, pdfWasmEnabled: false } });
		expectNoExtras(container);
	});

	it('never bypasses viewer admission or treats samples as a document', async () => {
		jmapSession.set(session(false));
		const { container, rerender } = render(Page, { data: { pdf: context(), ...enabled } });
		expect(screen.getByText(/PDF viewer disabled/)).toBeVisible();
		expectNoExtras(container);
		jmapSession.set(session());
		await rerender({ data: enabled });
		expect(screen.getByRole('region', { name: 'Sample pages' })).toBeVisible();
		expectNoExtras(container);
	});
});

describe('PdfSet offline worker qualification (#1521, ARCH-048)', () => {
	beforeEach(() => {
		vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout', 'performance'] });
	});

	afterEach(() => {
		cleanup();
		vi.restoreAllMocks();
		vi.useRealTimers();
	});

	it('disables only Phase B during a held render', async () => {
		const paint = capturePaint();
		const held = heldWorker();
		const pdf = verifiedContext();
		const data = { ...qualified(held, 1, pdf), pdfPhaseAEnabled: true };
		const { container, rerender, unmount } = render(Page, { data });
		expect(held.worker.postMessage).toHaveBeenCalledOnce();
		expect(held.worker.terminate).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(1);
		expect(container.querySelector('[aria-busy="true"]')).not.toBeNull();
		expect(screen.getByRole('button', { name: 'Save redacted copy' })).toBeEnabled();
		new Uint8Array(held.job.memory.buffer).set(fresh);
		const late = held.queuedReply();

		function expectRolledBack() {
			held.expectRetired();
			expect(vi.getTimerCount()).toBe(0);
			expect(held.createWorker).toHaveBeenCalledOnce();
			expect(held.worker.postMessage).toHaveBeenCalledOnce();
			expect(paint).not.toHaveBeenCalled();
			expect(container.querySelector('[aria-busy="true"], canvas')).toBeNull();
			expect(screen.queryByText('Preview page 1')).toBeNull();
			expect(screen.queryByText(/PDF preview unavailable/)).toBeNull();
			expect(screen.getByRole('button', { name: 'Save redacted copy' })).toBeEnabled();
			expect(screen.getByRole('button', { name: 'Export copy' })).toBeEnabled();
			expect(pdf.request?.commitCopy).not.toHaveBeenCalled();
			expect(pdf.request?.exportCopy).not.toHaveBeenCalled();
		}

		await rerender({ data: { ...data, pdfWasmEnabled: false } });
		expectRolledBack();
		late();
		await vi.advanceTimersByTimeAsync(wasm.budget.timeoutMs + 1);
		await tick();
		expectRolledBack();
		await unmount();
		held.expectRetired();
		expect(vi.getTimerCount()).toBe(0);
	});

	it.each(['reply', 'crash'])('drops a delivered %s when the WASM opt-in is withdrawn', async outcome => {
		const paint = capturePaint();
		const held = heldWorker();
		const data = { ...qualified(held, 1, verifiedContext()), pdfPhaseAEnabled: true };
		const { container, rerender } = render(Page, { data });
		const late = held.queuedReply();
		new Uint8Array(held.job.memory.buffer).set(fresh);
		if (outcome === 'reply') held.send();
		else held.worker.dispatchEvent(new Event('error', { cancelable: true }));

		const read = vi.fn(() => true);
		const rollback = Object.defineProperty({ ...data }, 'pdfWasmEnabled', { get: read });
		await rerender({ data: rollback });
		late();
		await flushRender();
		expect(read).not.toHaveBeenCalled();
		held.expectRetired();
		expect(held.createWorker).toHaveBeenCalledOnce();
		expect(vi.getTimerCount()).toBe(0);
		expect(paint).not.toHaveBeenCalled();
		expect(container.querySelector('[aria-busy="true"], canvas')).toBeNull();
		expect(screen.queryByText('Preview page 1')).toBeNull();
		expect(screen.queryByText(/PDF preview unavailable/)).toBeNull();
		expect(screen.getByRole('button', { name: 'Save redacted copy' })).toBeEnabled();
		expect(screen.getByRole('button', { name: 'Export copy' })).toBeEnabled();
	});

	it('replaces a held page with isolated memory and paints only the new sequence 1', async () => {
		const paint = capturePaint();
		const old = heldWorker();
		const next = heldWorker();
		const { container, rerender, unmount } = render(Page, { data: qualified(old) });
		expect(old.job.request).toEqual({ kind: 'render', page: 1, zoom: 1, dpi: 96, sequence: 1 });
		expect(Object.keys(old.job).sort()).toEqual(['admission', 'integrity', 'memory', 'request', 'tile', 'wasmPath']);
		expect(old.job.memory.buffer).toBeInstanceOf(SharedArrayBuffer);
		new Uint8Array(old.job.memory.buffer).fill(200);
		const late = old.queuedReply();
		expect(container.querySelector('[aria-busy="true"]')).not.toBeNull();
		expect(container.querySelector('canvas')).toBeNull();
		expect(screen.queryByText('Preview page 1')).toBeNull();

		await rerender({ data: qualified(next, 2) });
		old.expectRetired();
		expect(vi.getTimerCount()).toBe(1);
		expect(next.job.request).toEqual({ kind: 'render', page: 2, zoom: 1, dpi: 96, sequence: 1 });
		expect(next.job.memory.buffer).not.toBe(old.job.memory.buffer);
		const bytes = new Uint8Array(next.job.memory.buffer);
		expect(bytes[0]).toBe(0);
		bytes.set(fresh);
		late();
		await flushRender();
		expect(next.worker.terminate).not.toHaveBeenCalled();
		expect(paint).not.toHaveBeenCalled();
		expect(screen.queryByText('Preview page 2')).toBeNull();
		expect(screen.queryByText(/PDF preview unavailable/)).toBeNull();

		const duplicate = next.queuedReply();
		next.send();
		await flushRender();
		next.expectRetired();
		expect(vi.getTimerCount()).toBe(0);
		expect(container.querySelector('canvas')).toHaveAttribute('width', '2');
		expect(screen.getByRole('region', { name: 'PDF page text' })).toHaveTextContent('Preview page 2');
		expect(screen.queryByText('Preview page 1')).toBeNull();
		expect(paint).toHaveBeenCalledWith({ ...size, data: new Uint8ClampedArray(fresh) }, 0, 0);
		bytes.fill(0);
		late();
		duplicate();
		await flushRender();
		expect(paint).toHaveBeenCalledOnce();
		expect(Array.from(paint.mock.calls[0][0].data)).toEqual(fresh);
		await unmount();
		old.expectRetired();
		next.expectRetired();
	});

	it('keeps thumbnail order and keyboard selection when a pending page turn gives way to samples', async () => {
		const { container, rerender } = render(Page, { data: enabled });
		const first = screen.getByRole('button', { name: /Source page 1/ });
		const second = screen.getByRole('button', { name: /Source page 2/ });
		first.focus();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		await fireEvent.keyDown(second, { key: 'ArrowUp', shiftKey: true });
		expect(second).toHaveFocus();

		const previous = heldWorker();
		const next = heldWorker();
		await rerender({ data: qualified(previous) });
		expect(second).not.toBeInTheDocument();
		const latePrevious = previous.queuedReply();
		await rerender({ data: qualified(next, 2) });
		previous.expectRetired();
		expect(next.job.request.page).toBe(2);
		const lateNext = next.queuedReply();
		await rerender({ data: enabled });
		next.expectRetired();
		const restored = screen.getByRole('button', { name: /Source page 2/ });
		expect(restored).toHaveAttribute('aria-current', 'page');
		expect(restored).toHaveAttribute('tabindex', '0');
		restored.focus();
		await fireEvent.keyDown(restored, { key: 'ArrowRight' });
		lateNext();
		latePrevious();
		await flushRender();

		const selected = screen.getByRole('button', { name: /Source page 1/ });
		expect(selected).toHaveFocus();
		expect(selected).toHaveAttribute('aria-current', 'page');
		expect(selected).toHaveAttribute('tabindex', '0');
		expect(restored).toHaveAttribute('tabindex', '-1');
		expect(screen.queryByText(/Preview page [12]/)).toBeNull();
		expectNoExtras(container);
	});

	it.each(['revocation', 'unmount'])('ignores a queued callback after %s and reopening', async reason => {
		const paint = capturePaint();
		const old = heldWorker();
		const first = render(Page, { data: qualified(old) });
		const late = old.queuedReply();
		if (reason === 'revocation') {
			jmapSession.set(session(false));
			await tick();
			expect(screen.getByText(/PDF viewer disabled/)).toBeVisible();
		} else {
			await first.unmount();
		}
		old.expectRetired();
		expect(vi.getTimerCount()).toBe(0);
		const next = heldWorker();
		if (reason === 'revocation') {
			jmapSession.set(session());
			await first.rerender({ data: qualified(next) });
		} else {
			render(Page, { data: qualified(next) });
		}
		expect(old.job.request.sequence).toBe(1);
		expect(next.job.request.sequence).toBe(1);
		expect(next.job.memory).not.toBe(old.job.memory);
		late();
		await flushRender();
		expect(paint).not.toHaveBeenCalled();
		expect(next.worker.terminate).not.toHaveBeenCalled();
		expect(screen.queryByText('Preview page 1')).toBeNull();
		new Uint8Array(next.job.memory.buffer).set(fresh);
		next.send();
		await flushRender();
		expect(paint).toHaveBeenCalledOnce();
		expect(paint).toHaveBeenCalledWith({ ...size, data: new Uint8ClampedArray(fresh) }, 0, 0);
		expect(screen.getByText('Preview page 1')).toBeVisible();
		old.expectRetired();
		next.expectRetired();
		expect(vi.getTimerCount()).toBe(0);
	});

	it('drops a delivered reply when the version changes before publication', async () => {
		const paint = capturePaint();
		const old = heldWorker();
		const next = heldWorker();
		const { container, rerender } = render(Page, { data: qualified(old) });
		const pdf = context();
		pdf.versionId = 12;
		pdf.version.protection = { ...pdf.version.protection, versionId: 12 };
		pdf.version.signed = true;
		old.send();
		await rerender({ data: qualified(next, 1, pdf) });
		await flushRender();
		old.expectRetired();
		expect(next.job.admission).toBe('ReadOnly');
		expect(container.querySelector('canvas')).toBeNull();
		expect(paint).not.toHaveBeenCalled();
		next.send();
		await flushRender();
		next.expectRetired();
		expect(paint).toHaveBeenCalledOnce();
		expect(screen.getByRole('button', { name: 'Save new copy' })).toBeDisabled();
		await rerender({ data: { pdf, pdfWasmEnabled: false } });
		expect(container.querySelector('canvas')).toBeNull();
		expect(screen.queryByText('Preview page 1')).toBeNull();
	});

	it('terminates exactly at the deadline without affecting a separately approved export', async () => {
		const paint = capturePaint();
		const held = heldWorker();
		const pdf = verifiedContext();
		const { container } = render(Page, { data: qualified(held, 1, pdf) });
		const late = held.queuedReply();
		await vi.advanceTimersByTimeAsync(wasm.budget.timeoutMs - 1);
		expect(held.worker.terminate).not.toHaveBeenCalled();
		await vi.advanceTimersByTimeAsync(1);
		held.expectRetired();
		late();
		await flushRender();
		expect(vi.getTimerCount()).toBe(0);
		expect(paint).not.toHaveBeenCalled();
		expect(container.querySelector('canvas')).toBeNull();
		expect(screen.queryByText('Preview page 1')).toBeNull();
		expect(screen.getByText('PDF preview unavailable.')).toBeVisible();
		await fireEvent.click(screen.getByRole('button', { name: 'Export copy' }));
		expect(pdf.request?.exportCopy).toHaveBeenCalledOnce();
		held.expectRetired();
	});

	it.each(['error', 'messageerror', 'post', 'null', 'malformed', 'size', 'sequence', 'failure', 'canvas'])(
		'clears the channel and shows no page or text after %s failure', async failure => {
			const paint = capturePaint();
			const held = heldWorker();
			if (failure === 'post') held.worker.postMessage.mockImplementation(() => { throw new Error('DataCloneError'); });
			if (failure === 'canvas') vi.spyOn(HTMLCanvasElement.prototype, 'getContext').mockReturnValue(null);
			const { container } = render(Page, { data: qualified(held) });
			const late = held.queuedReply();
			switch (failure) {
				case 'error': case 'messageerror': held.worker.dispatchEvent(new Event(failure)); break;
				case 'null': held.send(null); break;
				case 'malformed': held.send({ kind: 'tile', sequence: 1 }); break;
				case 'size': held.send({ ...reply, tile: { ...reply.tile, width: 1 } }); break;
				case 'sequence': held.send({ ...reply, sequence: 2 }); break;
				case 'failure': held.send({ kind: 'failure', sequence: 1, reason: 'Trap' }); break;
				case 'canvas': held.send(); break;
			}
			late();
			await flushRender();
			held.expectRetired();
			expect(vi.getTimerCount()).toBe(0);
			expect(paint).not.toHaveBeenCalled();
			expect(screen.getByText('PDF preview unavailable.')).toBeVisible();
			expect(container.querySelector('canvas')).toBeNull();
			expect(screen.queryByText('Preview page 1')).toBeNull();
		}
	);

	it.each(['disabled', 'policy', 'admission', 'page', 'extent'])('does not create a worker for invalid %s', async reason => {
		const held = heldWorker();
		const data = qualified(held);
		switch (reason) {
			case 'disabled': data.pdfWasmEnabled = false; break;
			case 'policy': data.pdf.wasm.rendererCsp = ''; break;
			case 'admission': data.pdf.version.admission = 'Rejected'; break;
			case 'page': data.pdf.wasm.qualification.input.page = 3; break;
			case 'extent': data.pdf.wasm.qualification.extent.x = 0; break;
		}
		const { container } = render(Page, { data });
		await flushRender();
		expect(held.createWorker).not.toHaveBeenCalled();
		expect(vi.getTimerCount()).toBe(0);
		expect(container.querySelector('canvas')).toBeNull();
		expect(screen.queryByText('Preview page 1')).toBeNull();
		if (reason === 'disabled' || reason === 'admission') expectNoExtras(container);
		else expect(screen.getByText('PDF preview unavailable.')).toBeVisible();
	});
});
