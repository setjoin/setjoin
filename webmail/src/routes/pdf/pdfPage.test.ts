import { cleanup, fireEvent, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { get } from 'svelte/store';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale, switchLocale, type Locale } from '$lib/i18n';
import { pageTitle } from '$lib/nav/pageTitle';
import { pdfLabels } from '$lib/pdf/labels';
import { authGeneration, user } from '$lib/stores/auth';
import { discoveryRevision, jmapSession, sessionResolved } from '$lib/stores/session';
import type { JmapSession } from '$lib/types/jmap';
import Page from './+page.svelte';
import { pageLabels, pdfPageState, type PdfPageContext } from './pdfPage';

const email = 'member@example.test';
const copySha256 = 'a'.repeat(64);
const audit = { passed: true, recoverableTextCount: 0, fauxRedactionCount: 0, copySha256 };
const scope = { userId: 7, authGeneration: 2, discoveryRevision: 3 };
const enabled = { pdfset: true };

function context(): PdfPageContext {
	return {
		...scope, tenantId: 4, versionId: 11,
		version: {
			tenantId: 4, authorized: true, signed: false, admission: 'SafeEditable',
			protection: {
				versionId: 11, deleteProtected: false, legalHoldActive: false,
				wormActive: false, effectiveDeleteProtected: false
			},
			copySha256, redaction: { method: 'true_burn', audit }
		},
		request: {
			deleteVersion: vi.fn(), overwrite: vi.fn(), exportCopy: vi.fn(), commitCopy: vi.fn()
		}
	};
}

function session(flag?: boolean): JmapSession {
	const apps = { mail: false, pdf: true };
	const features = { assist: false, ...(flag === undefined ? {} : { pdfset: flag }) };
	return {
		username: email, accounts: {}, primaryAccounts: {}, capabilities: {},
		apiUrl: '', downloadUrl: '', uploadUrl: '', eventSourceUrl: '', state: '',
		effectiveCapabilities: { apps, features }
	};
}

function openPage(flag?: boolean, pdf?: PdfPageContext) {
	user.set({ email, userId: scope.userId, isAdmin: false, hasMailbox: true, accountType: 'member' });
	jmapSession.set(session(flag));
	sessionResolved.set(true);
	const current = pdf && {
		...pdf, authGeneration: get(authGeneration), discoveryRevision: get(discoveryRevision)
	};
	return render(Page, { data: { pdf: current } });
}

function button(name: string) {
	return screen.getByRole('button', { name });
}

afterEach(() => {
	cleanup();
	user.set(null);
	jmapSession.set(null);
	sessionResolved.set(false);
	setLocale('en');
	vi.clearAllMocks();
});

describe('PdfSet viewer admission', () => {
	it('uses Scheme B for the PdfSet sample, document and tab', async () => {
		const languages = ['zh', 'en', 'de'] as const;
		async function checkName(language: Locale) {
			await switchLocale(language);
			await tick();
			const heading = screen.getByRole('heading', { level: 1 });
			expect(heading).toBeVisible();
			expect(heading).toHaveAccessibleName('PdfSet / 合集 PDF');
			for (const path of ['/pdf', '/pdf/']) {
				expect(pageTitle(path)).toBe('PdfSet / 合集 PDF · Setjoin');
			}
		}

		const sample = openPage(true);
		for (const language of languages) {
			await checkName(language);
			const labels = pdfLabels[language];
			const rail = screen.getByRole('region', { name: labels.rail });
			expect(within(rail).getAllByRole('button')[0]).toHaveAttribute('aria-current', 'page');
			expect(button(labels.undo)).toBeDisabled();
			expect(sample.container.querySelector('canvas, iframe, object, embed')).toBeNull();
		}
		await sample.unmount();

		const pdf = context();
		const viewer = openPage(true, pdf);
		for (const language of languages) {
			await checkName(language);
			expect(screen.queryByRole('region', { name: pdfLabels[language].rail })).toBeNull();
			expect(screen.getByRole('heading', { name: pageLabels[language].summary })).toBeVisible();
			for (const action of ['deleteVersion', 'overwrite', 'exportCopy', 'commitCopy'] as const) {
				expect(button(pageLabels[language][action])).toBeEnabled();
				expect(pdf.request?.[action]).not.toHaveBeenCalled();
			}
		}
		await viewer.unmount();
	});

	it.each([undefined, false])('keeps an app grant separate from viewer opt-in (%s)', flag => {
		const { container } = openPage(flag, context());
		expect(screen.getByText(/PDF viewer disabled/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		expect(screen.queryByText('Version details')).toBeNull();
		expect(container.querySelector('canvas, iframe, object, embed')).toBeNull();
	});

	it('labels the disconnected sample and never infers a document from a feature flag', () => {
		openPage();
		expect(screen.getByText(/PDF viewer disabled/)).toBeVisible();
		expect(screen.getByRole('region', { name: 'Sample pages' })).toBeVisible();
		expect(screen.queryByRole('button', { name: 'Export copy' })).toBeNull();
		expect(pdfPageState(enabled, scope)).toEqual({ kind: 'empty' });
		for (const features of [undefined, {}, { pdfset: 'true' }, { pdfset: 1 }]) {
			expect(pdfPageState(features, scope, context())).toEqual({ kind: 'disabled' });
		}
	});

	it('withholds version details on stale, rejected, revoked or cross-tenant data', () => {
		const pdf = context();
		const { version } = pdf;
		for (const invalid of [
			{ ...pdf, userId: 8 }, { ...pdf, authGeneration: 1 }, { ...pdf, discoveryRevision: 2 },
			{ ...pdf, tenantId: 5 }, { ...pdf, versionId: 12 },
			{ ...pdf, version: { ...version, authorized: false } },
			{ ...pdf, version: { ...version, admission: 'Rejected' as const } }
		]) {
			expect(pdfPageState(enabled, scope, invalid)).toEqual({ kind: 'unavailable' });
		}
		expect(pdfPageState(enabled, { ...scope, userId: undefined }, pdf)).toEqual({ kind: 'unavailable' });
	});

	it('denies an incomplete Drive protection response even when the effective flag is false', () => {
		const pdf = context();
		Reflect.deleteProperty(pdf.version.protection, 'legalHoldActive');
		expect(pdfPageState(enabled, scope, pdf)).toEqual({ kind: 'unavailable' });
	});

	it('retires the displayed version even when replacement discovery repeats the grant', async () => {
		openPage(true, context());
		expect(button('Delete version')).toBeEnabled();
		jmapSession.set(session(true));
		await tick();
		expect(screen.getByText(/This PDF is unavailable/)).toBeVisible();
		expect(screen.queryByRole('button')).toBeNull();
		jmapSession.set(session(false));
		await tick();
		expect(screen.getByText(/PDF viewer disabled/)).toBeVisible();
	});
});

describe('PdfSet version safeguards', () => {
	it('allows only granted actions for an editable version with a matching audit', async () => {
		const pdf = context();
		delete pdf.request?.deleteVersion;
		openPage(true, pdf);
		expect(screen.getByText('Verified · No recoverable text')).toBeVisible();
		expect(button('Delete version')).toBeDisabled();
		expect(button('Overwrite original')).toBeEnabled();
		await fireEvent.click(button('Export copy'));
		await fireEvent.click(button('Save new copy'));
		expect(pdf.request?.exportCopy).toHaveBeenCalledOnce();
		expect(pdf.request?.commitCopy).toHaveBeenCalledOnce();
	});

	it('blocks every edit for ReadOnly even with a passing audit and action handlers', () => {
		const pdf = context();
		pdf.version.admission = 'ReadOnly';
		openPage(true, pdf);
		expect(screen.getByText('Read-only')).toBeVisible();
		expect(screen.queryByRole('toolbar')).toBeNull();
		for (const action of screen.getAllByRole('button')) expect(action).toBeDisabled();
	});

	it.each(['deleteProtected', 'legalHoldActive', 'wormActive', 'effectiveDeleteProtected'] as const)(
		'prevents deletion and overwrite independently for %s', field => {
			const pdf = context();
			pdf.version.protection[field] = true;
			openPage(true, pdf);
			expect(screen.getByText('Delete-Protected Version')).toBeVisible();
			expect(button('Delete version')).toBeDisabled();
			expect(button('Overwrite original')).toBeDisabled();
			expect(button('Export copy')).toBeEnabled();
		}
	);

	it('rejects visual-only covers despite a nominally successful zero-count audit', async () => {
		const pdf = context();
		pdf.version.redaction = { method: 'true_burn', visualOnly: true, audit };
		openPage(true, pdf);
		expect(screen.getByText('0 faux redactions required')).toBeVisible();
		expect(screen.getByText('Rejected · unsafe redaction')).toBeVisible();
		expect(screen.getByText(/Export and save are blocked/)).toBeVisible();
		for (const name of ['Export copy', 'Save new copy', 'Overwrite original']) {
			expect(button(name)).toBeDisabled();
			await fireEvent.click(button(name));
		}
		expect(pdf.request?.exportCopy).not.toHaveBeenCalled();
		expect(pdf.request?.commitCopy).not.toHaveBeenCalled();
		expect(pdf.request?.overwrite).not.toHaveBeenCalled();
	});

	it('withholds copy actions on missing, unsafe or mismatched evidence', () => {
		const pdf = context();
		for (const redaction of [
			undefined, { method: 'overlay', audit }, { method: 'true_burn' },
			{ method: 'true_burn', audit: { ...audit, passed: false } },
			{ method: 'true_burn', audit: { ...audit, fauxRedactionCount: 1 } },
			{ method: 'true_burn', audit: { ...audit, recoverableTextCount: 1 } },
			{ method: 'true_burn', audit: { ...audit, copySha256: 'b'.repeat(64) } }
		] as const) {
			pdf.version.redaction = redaction;
			const state = pdfPageState(enabled, scope, pdf);
			if (state.kind !== 'document') throw new Error('Expected an admitted version');
			expect(state.redaction).not.toBe('verified_zero_text');
			expect(state.requests.exportCopy).toBeUndefined();
			expect(state.requests.commitCopy).toBeUndefined();
			expect(state.requests.overwrite).toBeUndefined();
		}
	});

	it('shows the verified outer envelope and preserves signed read-only status across locales', async () => {
		const pdf = context();
		pdf.version.signed = true;
		pdf.version.outerEnvelope = { encrypted: true, signatureBytesPreserved: true };
		pdf.envelopeEvidence = {
			result: 'unwrapped', truncated: false, signatureVerified: true,
			signedSha256: copySha256, unwrappedSha256: copySha256,
			signedByteLength: 1024, unwrappedByteLength: 1024
		};
		expect(pdfPageState(enabled, scope, pdf)).toMatchObject({ kind: 'document', envelopeVerified: true });
		openPage(true, pdf);
		expect(screen.getByText('Signed PDF')).toBeVisible();
		expect(screen.getByText('Read-only')).toBeVisible();
		expect(screen.getByText('Outer envelope encryption verified. Signature bytes preserved verbatim.')).toBeVisible();
		for (const action of screen.getAllByRole('button')) expect(action).toBeDisabled();
		setLocale('zh');
		await tick();
		expect(screen.getByText(/签名字节原样保留/)).toBeVisible();
	});

	it('shows an unverified envelope when both outer flags are true but evidence is missing', () => {
		const pdf = context();
		pdf.version.signed = true;
		pdf.version.outerEnvelope = { encrypted: true, signatureBytesPreserved: true };
		expect(pdfPageState(enabled, scope, pdf)).toMatchObject({ kind: 'document', envelopeVerified: false });
		openPage(true, pdf);
		expect(screen.getByText(pageLabels.en.unknownEnvelope)).toBeVisible();
		expect(screen.queryByText(pageLabels.en.verifiedEnvelope)).toBeNull();
	});

	it.each([undefined, { encrypted: true, signatureBytesPreserved: false },
		{ encrypted: false, signatureBytesPreserved: true }])('never infers envelope proof from signing alone (%j)', proof => {
		const pdf = context();
		pdf.version.signed = true;
		pdf.version.outerEnvelope = proof;
		openPage(true, pdf);
		expect(screen.getByText(/Outer envelope encryption and signature preservation are unverified/)).toBeVisible();
		expect(screen.queryByText(/preserved verbatim/)).toBeNull();
	});
});
