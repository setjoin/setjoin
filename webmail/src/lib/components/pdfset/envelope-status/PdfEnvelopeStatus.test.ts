import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import PdfEnvelopeStatus from './PdfEnvelopeStatus.svelte';
import { envelopeModel, type EnvelopeEvidence, type EnvelopeProps } from './envelopeModel';

const digest = '0123456789abcdef'.repeat(4);
const changed = digest.slice(0, -1) + '0';
const opened = {
	result: 'unwrapped',
	truncated: false,
	signatureVerified: true,
	signedSha256: digest,
	unwrappedSha256: digest,
	signedByteLength: 2048,
	unwrappedByteLength: 2048
} satisfies EnvelopeEvidence;

function evaluate(change: Partial<EnvelopeEvidence>) {
	return envelopeModel({ featureEnabled: true, evidence: { ...opened, ...change } });
}

describe('envelopeModel', () => {
	it('defaults off without reading evidence', () => {
		const disabled = { status: 'disabled', canExport: false };
		expect(envelopeModel()).toEqual(disabled);
		expect(envelopeModel({
			get evidence(): never { throw new Error('Unexpected evidence read'); }
		})).toEqual(disabled);
	});

	it('blocks export without reading inherited signature verification', () => {
		const evidence = { ...opened };
		Reflect.deleteProperty(evidence, 'signatureVerified');
		const read = vi.fn(() => true);
		Object.setPrototypeOf(evidence, Object.defineProperty({}, 'signatureVerified', { get: read }));
		expect(envelopeModel({ featureEnabled: true, evidence })).toEqual({
			status: 'signature_unverified', canExport: false
		});
		expect(read).not.toHaveBeenCalled();
	});

	it('blocks inherited verification exposed while reading the opened digest', () => {
		const read = vi.fn(() => true);
		const evidence = {
			...opened,
			signatureVerified: false,
			get unwrappedSha256() {
				Reflect.deleteProperty(this, 'signatureVerified');
				return digest;
			}
		};
		Object.setPrototypeOf(evidence, Object.defineProperty({}, 'signatureVerified', { get: read }));
		expect(envelopeModel({ featureEnabled: true, evidence })).toEqual({
			status: 'signature_unverified', canExport: false
		});
		expect(read).not.toHaveBeenCalled();
	});

	it('blocks export if reading the digest invalidates the earlier truncation check', () => {
		const evidence = {
			...opened,
			truncated: false,
			get unwrappedSha256() {
				this.truncated = true;
				return digest;
			}
		};
		expect(envelopeModel({ featureEnabled: true, evidence })).toEqual({
			status: 'signature_unverified', canExport: false
		});
	});

	it('blocks a truncation getter substituted during the digest read without invoking it', () => {
		const read = vi.fn(() => true);
		const evidence = {
			...opened,
			get unwrappedSha256() {
				Object.defineProperty(this, 'truncated', { get: read });
				return digest;
			}
		};
		expect(envelopeModel({ featureEnabled: true, evidence })).toEqual({
			status: 'signature_unverified', canExport: false
		});
		expect(read).not.toHaveBeenCalled();
	});

	it.each([
		{ change: { featureEnabled: false }, status: 'disabled' },
		{ change: { evidence: null }, status: 'signature_unverified' }
	])('blocks export if the host withdraws %j during verification', ({ change, status }) => {
		const props: EnvelopeProps = {
			featureEnabled: true,
			evidence: {
				...opened,
				get unwrappedSha256() {
					Object.assign(props, change);
					return digest;
				}
			}
		};
		expect(envelopeModel(props)).toEqual({ status, canExport: false });
	});

	it('returns the exact signed digest only after verifying the opened copy', () => {
		expect(evaluate({})).toEqual({
			status: 'unwrapped_verified', canExport: true, signedSha256: digest
		});
	});

	it.each(['encrypted_outer_intact', 'wrong_key', 'tampered'] as const)(
		'preserves %s even with matching digests and a verified signature', (result) => {
			expect(evaluate({ result })).toEqual({ status: result, canExport: false });
		}
	);

	it.each([
		{ unwrappedSha256: changed }, { signedSha256: changed }, { truncated: true },
		{ unwrappedByteLength: 2047 }, { unwrappedByteLength: 2049 }
	])('rejects changed, truncated or extended data %j', (change) => {
		expect(evaluate(change)).toEqual({ status: 'tampered', canExport: false });
		expect(evaluate({ ...change, result: 'encrypted_outer_intact' }).status).toBe('tampered');
	});

	it.each([
		undefined, null, '', digest.slice(1), digest + '0', digest.toUpperCase(),
		'g' + digest.slice(1), ' ' + digest, digest + ' ', digest + '\n', digest + '\r\n',
		'0x' + digest, 42, { toString: () => digest }
	])('rejects missing or noncanonical SHA-256 evidence %j on either or both sides', (value) => {
		const hash = value as string | null | undefined;
		expect(evaluate({ signedSha256: hash }).canExport).toBe(false);
		expect(evaluate({ unwrappedSha256: hash }).canExport).toBe(false);
		expect(evaluate({ signedSha256: hash, unwrappedSha256: hash })).toEqual({
			status: 'signature_unverified', canExport: false
		});
	});

	it.each([
		{ result: 'unwrapped_verified' }, { result: undefined }, { result: 'unknown' },
		{ signatureVerified: false }, { signatureVerified: 1 }, { signatureVerified: 'true' },
		{ signatureVerified: undefined }, { truncated: undefined }, { truncated: 'false' },
		{ truncated: 0 }, { signedByteLength: undefined }, { unwrappedByteLength: undefined }
	])('requires explicit verification and complete evidence %j', (change) => {
		expect(evaluate(change as Partial<EnvelopeEvidence>)).toEqual({
			status: 'signature_unverified', canExport: false
		});
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '2048', null])(
		'blocks even matching invalid lengths %j', (length) => {
			expect(evaluate({
				signedByteLength: length as number, unwrappedByteLength: length as number
			}).canExport).toBe(false);
		}
	);
});

describe('PdfEnvelopeStatus', () => {
	afterEach(() => {
		cleanup();
		setLocale('en');
	});

	it.each([undefined, false, null, 1, 'true'])('renders nothing for featureEnabled=%j', (flag) => {
		const props = { featureEnabled: flag, evidence: opened } as EnvelopeProps;
		const { container } = render(PdfEnvelopeStatus, { props });
		expect(container.childElementCount).toBe(0);
		expect(container.textContent).toBe('');
	});

	it('binds the export request to the verified digest and removes the UI on opt-out', async () => {
		const onExport = vi.fn();
		const props = { featureEnabled: true, evidence: opened, onExport };
		const { container, rerender } = render(PdfEnvelopeStatus, { props });
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('data-envelope-status', 'unwrapped_verified');
		expect(screen.getByText('Signature verified')).toBeVisible();
		expect(container.innerHTML).not.toContain(digest);
		const button = screen.getByRole('button', { name: 'Export signed PDF' });
		expect(button).toHaveAttribute('aria-describedby', status.id);
		expect(button).toBeEnabled();
		await fireEvent.click(button);
		expect(onExport).toHaveBeenCalledOnce();
		expect(onExport).toHaveBeenCalledWith(digest);
		await rerender({ featureEnabled: false });
		expect(container.childElementCount).toBe(0);
	});

	it('keeps export disabled without a host callback', () => {
		render(PdfEnvelopeStatus, { props: { featureEnabled: true, evidence: opened } });
		expect(screen.getByText('Signature verified')).toBeVisible();
		expect(screen.getByRole('button')).toBeDisabled();
	});

	it.each([
		{ evidence: { result: 'encrypted_outer_intact' }, status: 'encrypted_outer_intact', text: 'intact' },
		{ evidence: { result: 'wrong_key' }, status: 'wrong_key', text: 'key' },
		{ evidence: { ...opened, truncated: true }, status: 'tampered', text: 'incomplete' },
		{ evidence: { ...opened, unwrappedSha256: changed }, status: 'tampered', text: 'changed' },
		{ evidence: { ...opened, signatureVerified: false }, status: 'signature_unverified', text: 'signature' },
		{ evidence: { ...opened, signedSha256: null }, status: 'signature_unverified', text: 'signed bytes' },
		{ evidence: null, status: 'signature_unverified', text: 'signature' }
	] as const)('revokes trust and export on transition to $status', async ({ evidence, status, text }) => {
		const onExport = vi.fn();
		const props = { featureEnabled: true, evidence: opened, onExport };
		const { rerender } = render(PdfEnvelopeStatus, { props });
		const banner = screen.getByRole('status');
		expect(screen.getByText('Signature verified')).toBeVisible();
		await rerender({ evidence });
		expect(banner).toHaveAttribute('data-envelope-status', status);
		expect(banner).toHaveTextContent(text);
		expect(banner).toHaveTextContent('Export blocked.');
		expect(screen.queryByText('Signature verified')).toBeNull();
		const button = screen.getByRole('button');
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(onExport).not.toHaveBeenCalled();
		await rerender({ evidence: opened });
		expect(button).toBeEnabled();
	});

	it('rechecks the evidence on click even before the host rerenders', async () => {
		const onExport = vi.fn();
		let observed = digest;
		const evidence = { ...opened, get unwrappedSha256() { return observed; } };
		render(PdfEnvelopeStatus, { props: { featureEnabled: true, evidence, onExport } });
		const button = screen.getByRole('button');
		expect(button).toBeEnabled();
		observed = changed;
		await fireEvent.click(button);
		expect(onExport).not.toHaveBeenCalled();
	});

	it('updates localized status and action text while remaining blocked', async () => {
		render(PdfEnvelopeStatus, { props: { featureEnabled: true } });
		const banner = screen.getByRole('status');
		expect(banner).toHaveTextContent('Export blocked.');
		setLocale('zh');
		await tick();
		expect(banner).toHaveTextContent('已禁止导出。');
		expect(screen.getByRole('button', { name: '导出已签名的 PDF' })).toBeDisabled();
		setLocale('de');
		await tick();
		expect(banner).toHaveTextContent('Export gesperrt.');
		expect(screen.getByRole('button', { name: 'Signierte PDF exportieren' })).toBeDisabled();
	});
});
