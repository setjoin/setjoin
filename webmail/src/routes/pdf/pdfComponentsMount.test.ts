import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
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

function expectNoExtras(container: HTMLElement) {
	expect(container.querySelector('[data-envelope-status], canvas, iframe, object, embed')).toBeNull();
	expect(screen.queryByRole('button', { name: 'Save redacted copy' })).toBeNull();
	expect(screen.queryByText(/PDF preview unavailable/)).toBeNull();
	expect(screen.queryByText('Preview text')).toBeNull();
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

	it('shows the audit gate without signature warnings for an unsigned PDF', () => {
		const { container } = render(Page, { data: { pdf: verifiedContext(), pdfPhaseAEnabled: true } });
		expect(screen.getByRole('button', { name: 'Save redacted copy' })).toBeEnabled();
		expect(container.querySelector('[data-envelope-status]')).toBeNull();
		expect(screen.queryByRole('button', { name: 'Export signed PDF' })).toBeNull();
		expect(screen.queryByText(/Export blocked/)).toBeNull();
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
