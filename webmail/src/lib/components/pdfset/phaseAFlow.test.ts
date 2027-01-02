import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { get } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { authGeneration, user } from '$lib/stores/auth';
import { discoveryRevision, jmapSession, sessionResolved } from '$lib/stores/session';
import PdfSetPage from '../../../routes/pdf/+page.svelte';
import type { PdfPageContext } from '../../../routes/pdf/pdfPage';
import { pdfAdmissionState } from '../office/pdf-admission/admission';
import PdfEnvelopeStatus from './envelope-status/PdfEnvelopeStatus.svelte';
import type { EnvelopeEvidence } from './envelope-status/envelopeModel';
import PdfRedactionAuditGate from './redaction-audit/PdfRedactionAuditGate.svelte';
import type { RedactionAudit } from './redaction-audit/redactionAuditModel';
import { viewportKeyCommand } from './wasm-viewport/wasmHostAdapter';

type Version = PdfPageContext['version'];

const copySha256 = 'a'.repeat(64);
const clean = {
	revision: copySha256, status: 'completed', method: 'true_burn',
	passed: true, fauxRedactionCount: 0, recoverableTextCount: 0
} as const satisfies RedactionAudit;

function versionFor(receipt: Extract<RedactionAudit, { status: 'completed' }>): Version {
	const { revision, method, visualOnly, passed, fauxRedactionCount, recoverableTextCount } = receipt;
	return {
		tenantId: 4, authorized: true, admission: 'SafeEditable', signed: false,
		protection: {
			versionId: 11, deleteProtected: false, legalHoldActive: false,
			wormActive: false, effectiveDeleteProtected: false
		},
		copySha256: revision,
		redaction: {
			method, visualOnly,
			audit: { copySha256: revision, passed, fauxRedactionCount, recoverableTextCount }
		}
	};
}

function openPage(initial?: Version) {
	const email = 'member@example.test';
	const apps = { mail: false, pdf: true };
	const features = { assist: false, pdfset: true };
	user.set({ email, userId: 7, isAdmin: false, hasMailbox: true, accountType: 'member' });
	jmapSession.set({
		username: email, accounts: {}, primaryAccounts: {}, capabilities: {},
		apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '',
		effectiveCapabilities: { apps, features }
	});
	sessionResolved.set(true);
	const request = { commitCopy: vi.fn(), exportCopy: vi.fn(), overwrite: vi.fn(), deleteVersion: vi.fn() };
	const scope = {
		userId: 7, tenantId: 4, versionId: 11, request,
		authGeneration: get(authGeneration), discoveryRevision: get(discoveryRevision)
	};
	const data = (version?: Version, envelopeEvidence?: EnvelopeEvidence) => ({
		pdf: version && { ...scope, version, envelopeEvidence }
	});
	const { rerender } = render(PdfSetPage, { data: data(initial) });
	const show = (version: Version, evidence?: EnvelopeEvidence) => rerender({ data: data(version, evidence) });
	return { request, show };
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

// The route and the standalone save gate consume different projections of the same audit.
function openAuditedCopy() {
	const page = openPage(versionFor(clean));
	const onSave = vi.fn<(revision: string) => void>();
	const gate = render(PdfRedactionAuditGate, {
		props: { currentRevision: copySha256, audit: clean, onSave }
	});
	return { ...page, gate, onSave };
}

afterEach(() => {
	cleanup();
	user.set(null);
	jmapSession.set(null);
	sessionResolved.set(false);
});

describe('PdfSet Phase A decision flow (#1533)', () => {
	it('leaves focus and history alone during IME composition, then locks the rail on P01 ReadOnly', async () => {
		const { show, request } = openPage();
		const rail = screen.getByRole('region', { name: 'Sample pages' });
		const [first, second] = within(rail).getAllByRole('button');
		first.focus();
		for (const key of ['ArrowDown', 'r', 'Delete']) {
			expect(await fireEvent.keyDown(first, { key, isComposing: true })).toBe(true);
		}
		expect(first).toHaveFocus();
		expect(first).toHaveAttribute('aria-current', 'page');
		expect(button('Undo')).toBeDisabled();
		await fireEvent.keyDown(first, { key: 'ArrowDown' });
		expect(second).toHaveFocus();
		await fireEvent.keyDown(second, { key: 'r' });
		expect(second).toHaveTextContent('90°');
		expect(button('Undo')).toBeEnabled();

		const locked = { ...versionFor(clean), admission: 'ReadOnly' } satisfies Version;
		await show(locked);
		expect(rail).not.toBeInTheDocument();
		expect(screen.queryByRole('toolbar')).toBeNull();
		expect(screen.getByText('Read-only')).toBeVisible();
		expect(pdfAdmissionState(locked)).toMatchObject({
			admission: 'ReadOnly', redaction: 'verified_zero_text', copyGatePassed: false
		});
		for (const name of ['Save new copy', 'Export copy', 'Overwrite original', 'Delete version']) {
			expect(button(name)).toBeDisabled();
			await fireEvent.click(button(name));
		}
		for (const handler of Object.values(request)) expect(handler).not.toHaveBeenCalled();
		await show({ ...locked, authorized: false });
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.getByText(/This PDF is unavailable/)).toBeVisible();
	});

	it.each([
		{ change: { fauxRedactionCount: 1 }, status: 'faux' },
		{ change: { recoverableTextCount: 1 }, status: 'rejected' },
		{ change: { method: 'overlay' }, status: 'rejected' },
		{ change: { visualOnly: true }, status: 'rejected' },
		{ change: { passed: false }, status: 'rejected' }
	] as const)('revokes save and export after audit change $change', async ({ change, status }) => {
		const { show, request, gate, onSave } = openAuditedCopy();
		const save = button('Save redacted copy');
		expect(save).toBeEnabled();
		expect(button('Save new copy')).toBeEnabled();

		const audit = { ...clean, ...change };
		const version = versionFor(audit);
		await show(version);
		await gate.rerender({ audit });
		expect(pdfAdmissionState(version).copyGatePassed).toBe(false);
		expect(gate.container.querySelector('[data-redaction-status]'))
			.toHaveAttribute('data-redaction-status', status);
		expect(screen.getByRole('alert')).toHaveTextContent('Save blocked');
		expect(screen.getByText(/Export and save are blocked/)).toBeVisible();
		for (const action of [save, button('Save new copy'), button('Export copy'), button('Overwrite original')]) {
			expect(action).toBeDisabled();
			await fireEvent.click(action);
		}
		expect(onSave).not.toHaveBeenCalled();
		expect(request.commitCopy).not.toHaveBeenCalled();
		expect(request.exportCopy).not.toHaveBeenCalled();
		expect(request.overwrite).not.toHaveBeenCalled();
	});

	it('requires a new burn audit with zero faux redactions and zero recoverable text after edits', async () => {
		const { show, request, gate, onSave } = openAuditedCopy();
		const revision = 'b'.repeat(64);
		const edited = { ...versionFor(clean), copySha256: revision };
		await show({ ...edited, redaction: undefined });
		await gate.rerender({ currentRevision: revision, audit: null });
		expect(screen.getByRole('alert')).toHaveTextContent('Run the redaction audit');
		expect(button('Save redacted copy')).toBeDisabled();
		expect(button('Save new copy')).toBeDisabled();

		await show(edited);
		await gate.rerender({ audit: clean });
		expect(screen.getByRole('alert')).toHaveTextContent('copy has changed');
		expect(button('Save redacted copy')).toBeDisabled();
		expect(button('Save new copy')).toBeDisabled();
		expect(button('Export copy')).toBeDisabled();
		await fireEvent.click(button('Save redacted copy'));
		await fireEvent.click(button('Save new copy'));
		expect(onSave).not.toHaveBeenCalled();
		expect(request.commitCopy).not.toHaveBeenCalled();

		const audit = { ...clean, revision };
		await show(versionFor(audit));
		await gate.rerender({ audit });
		await fireEvent.click(button('Save redacted copy'));
		await fireEvent.click(button('Save new copy'));
		expect(onSave).toHaveBeenCalledExactlyOnceWith(revision);
		expect(request.commitCopy).toHaveBeenCalledOnce();
		expect(request.overwrite).not.toHaveBeenCalled();
	});

	it('exports only the unchanged signed original while the redacted copy stays locked', async () => {
		const signed = {
			...versionFor(clean), signed: true,
			outerEnvelope: { encrypted: true, signatureBytesPreserved: true }
		};
		const { show, request } = openPage(signed);
		expect(pdfAdmissionState(signed)).toMatchObject({
			admission: 'ReadOnly', envelope: 'preserved', copyGatePassed: false
		});
		function expectLockedCopy() {
			expect(button('Export copy')).toBeDisabled();
			expect(button('Save new copy')).toBeDisabled();
			expect(button('Overwrite original')).toBeDisabled();
			expect(button('Delete version')).toBeDisabled();
		}
		// ARCH-048 requires restoration of the exact signed PDF before claiming preservation.
		function expectUnverified() {
			expect(screen.getByText(/Outer envelope encryption and signature preservation are unverified/)).toBeVisible();
			expect(screen.queryByText(/Signature bytes preserved verbatim/)).toBeNull();
			expectLockedCopy();
		}
		expectUnverified();
		const signedSha256 = 'c'.repeat(64);
		const opened = {
			result: 'unwrapped', truncated: false, signatureVerified: true,
			signedSha256, unwrappedSha256: signedSha256, signedByteLength: 2048, unwrappedByteLength: 2048
		} satisfies EnvelopeEvidence;
		const onExport = vi.fn<(digest: string) => void>();
		const envelope = render(PdfEnvelopeStatus, {
			props: { evidence: opened, onExport }
		});
		expect(screen.queryByRole('button', { name: 'Export signed PDF' })).toBeNull();
		const intact = { ...opened, result: 'encrypted_outer_intact' } satisfies EnvelopeEvidence;
		await show(signed, intact);
		await envelope.rerender({ featureEnabled: true, evidence: intact });
		expectUnverified();
		const original = button('Export signed PDF');
		expect(original).toBeDisabled();
		await show(signed, opened);
		await envelope.rerender({ evidence: opened });
		expect(screen.getByText(/Signature bytes preserved verbatim/)).toBeVisible();
		expect(original).toBeEnabled();
		expectLockedCopy();
		await fireEvent.click(original);
		expect(onExport).toHaveBeenCalledExactlyOnceWith(signedSha256);

		await show({ ...signed, outerEnvelope: { encrypted: true, signatureBytesPreserved: false } }, opened);
		expectUnverified();
		await show(signed, opened);
		expect(screen.getByText(/Signature bytes preserved verbatim/)).toBeVisible();
		expectLockedCopy();
		for (const change of [
			{ unwrappedSha256: copySha256 }, { unwrappedByteLength: 2047 }, { signatureVerified: false },
			{ truncated: true }
		]) {
			const evidence = { ...opened, ...change };
			await show(signed, evidence);
			await envelope.rerender({ evidence });
			expectUnverified();
			expect(original).toHaveAccessibleDescription(/Export blocked/);
			expect(original).toBeDisabled();
			await fireEvent.click(original);
		}
		expect(onExport).toHaveBeenCalledOnce();
		for (const handler of Object.values(request)) expect(handler).not.toHaveBeenCalled();
	});

	it('defers viewport activation and navigation to the IME and native shortcuts', () => {
		for (const [key, command] of [['Enter', 'Activate'], ['Escape', 'Cancel'], ['ArrowDown', 'FocusNext']]) {
			expect(viewportKeyCommand({ key, isComposing: true })).toBeNull();
			expect(viewportKeyCommand({ key, isComposing: false, keyCode: 229 })).toBeNull();
			expect(viewportKeyCommand({ key, isComposing: false })).toBe(command);
		}
		for (const flag of ['defaultPrevented', 'repeat', 'ctrlKey', 'altKey', 'metaKey', 'shiftKey']) {
			expect(viewportKeyCommand({ key: 'Enter', isComposing: false, [flag]: true })).toBeNull();
		}
		expect(viewportKeyCommand({ key: 'Tab', isComposing: false })).toBeNull();
	});
});
