import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import PdfAdmissionBadge from './PdfAdmissionBadge.svelte';
import type { PdfAdmissionVersion } from './admission';

const version: PdfAdmissionVersion = { authorized: true, admission: 'SafeEditable', signed: false };
const signed = {
	...version, signed: true, outerEnvelope: { encrypted: true, signatureBytesPreserved: true }
};

afterEach(cleanup);

describe('PdfAdmissionBadge', () => {
	it('announces admission changes and clears signed details when access is revoked', async () => {
		const { rerender } = render(PdfAdmissionBadge, { version: null, locale: 'en' });
		expect(screen.getByRole('region', { name: 'PDF safety check' })).toBeVisible();
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Rejected');
		expect(status).not.toHaveTextContent('Redaction audit');

		await rerender({ version: signed });
		expect(status).toHaveTextContent('Read-only');
		expect(status).toHaveTextContent('Signed PDF');
		expect(status).toHaveTextContent('Envelope encrypted');
		expect(status).toHaveTextContent('preserves every byte of the PDF, including the signature');
		await rerender({ version: { ...signed, outerEnvelope: undefined } });
		expect(status).toHaveTextContent('We couldn’t confirm');
		expect(status).not.toHaveTextContent('preserves every byte');

		await rerender({ version: { ...signed, authorized: false } });
		expect(status).toHaveTextContent('Rejected');
		expect(status).not.toHaveTextContent(/Signed PDF|Envelope|Redaction audit/);
		expect(screen.queryByRole('button')).toBeNull();
	});

	it('withdraws a passing audit when the proposed copy changes and never prints digests', async () => {
		const copySha256 = 'a'.repeat(64);
		const audit = { passed: true, fauxRedactionCount: 0, recoverableTextCount: 0, copySha256 };
		const redaction = { method: 'true_burn', audit } as const;
		const { rerender, container } = render(PdfAdmissionBadge, { version, locale: 'en' });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Editable');
		expect(status).toHaveTextContent('Unverified');
		expect(status).toHaveTextContent('can’t save or export');
		await rerender({ version: { ...version, copySha256, redaction } });
		expect(status).toHaveTextContent('Passed');
		expect(status).toHaveTextContent('no faux redactions or recoverable text');
		expect(container.innerHTML).not.toContain(copySha256);
		await rerender({ version: { ...version, copySha256: 'b'.repeat(64), redaction } });
		expect(status).toHaveTextContent('Audit required');
		expect(status).toHaveTextContent('can’t save or export');
		await rerender({ version: { ...version, copySha256, redaction: { ...redaction, visualOnly: true } } });
		expect(status).toHaveTextContent('Failed');
		expect(status).not.toHaveTextContent('Passed');
	});

	it('uses distinct label IDs and formal localized instructions', () => {
		render(PdfAdmissionBadge, { version, locale: 'zh' });
		render(PdfAdmissionBadge, { version: signed, locale: 'de' });
		const zh = screen.getByRole('region', { name: 'PDF 安全检查' });
		const de = screen.getByRole('region', { name: 'PDF-Sicherheitsprüfung' });
		expect(zh.getAttribute('aria-labelledby')).not.toEqual(de.getAttribute('aria-labelledby'));
		expect(zh).toHaveAttribute('lang', 'zh');
		expect(zh).toHaveTextContent('您才能保存或导出');
		expect(de).toHaveAttribute('lang', 'de');
		expect(de).toHaveTextContent('Schreibgeschützt');
		expect(de).toHaveTextContent('Sie können keine geschwärzte Kopie');
	});
});
