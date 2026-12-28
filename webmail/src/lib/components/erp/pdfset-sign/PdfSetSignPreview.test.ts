import { cleanup, render, screen, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { setLocale } from '$lib/i18n';
import PdfSetSignPreview from './PdfSetSignPreview.svelte';
import { company, envelope, first, second, third } from './fixtures';

const props = { enabled: true, company, envelope };
const request = vi.fn();

function expectOpaque(container: HTMLElement) {
	expect(screen.getByRole('status').textContent?.trim()).toBe('This envelope is unavailable.');
	expect(screen.queryByRole('list')).toBeNull();
	expect(container.querySelector('time')).toBeNull();
	for (const value of [envelope.documentName, first.name, second.name, third.name, first.signedAt]) {
		expect(container.innerHTML).not.toContain(value);
	}
}

beforeEach(() => {
	request.mockClear();
	vi.stubGlobal('fetch', request);
});

afterEach(() => {
	cleanup();
	vi.unstubAllGlobals();
	setLocale('en');
	expect(request).not.toHaveBeenCalled();
});

describe('PdfSetSignPreview', () => {
	it('renders nothing until explicitly enabled and removes the entire preview when disabled', async () => {
		const { container, rerender } = render(PdfSetSignPreview, { company, envelope });
		expect(container.textContent).toBe('');
		expect(screen.queryByRole('region')).toBeNull();
		await rerender({ enabled: true });
		expect(screen.getByRole('status')).toHaveTextContent('Next to sign Ren');
		await rerender({ enabled: false });
		expect(screen.queryByRole('status')).toBeNull();
		expect(container.innerHTML).not.toContain(envelope.documentName);
	});

	it('announces progress and completion on the same live region without exposing internal evidence', async () => {
		const { container, rerender } = render(PdfSetSignPreview, props);
		const status = screen.getByRole('status');
		expect(status).toHaveAttribute('aria-live', 'polite');
		expect(status).toHaveAttribute('aria-atomic', 'true');
		expect(status).toHaveTextContent('Signed 1 / 3');
		expect(status).toHaveTextContent('Read-only PDF');
		const list = screen.getByRole('list', { name: 'Signing order' });
		const rows = within(list).getAllByRole('listitem');
		expect(rows[0]).toHaveTextContent(first.name);
		expect(rows[1]).toHaveAttribute('aria-current', 'step');
		expect(rows[2]).toHaveTextContent('Waiting');
		expect(container.innerHTML).not.toContain(envelope.pdf.sha256);
		expect(container.innerHTML).not.toContain(company.companyId);
		expect(container.innerHTML).not.toContain(company.envelopeId);
		expect(screen.queryByRole('button')).toBeNull();

		const done = { ...second, signedAt: '2026-12-28T00:16:00Z' };
		await rerender({ envelope: { ...envelope, signers: [first, done, third] } });
		expect(status).toHaveTextContent('Next to sign Kim');
		expect(rows[2]).toHaveAttribute('aria-current', 'step');
		const last = { ...third, signedAt: '2026-12-28T00:17:00Z' };
		await rerender({ envelope: { ...envelope, signers: [first, done, last] } });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent('All signers have signed.');
		expect(status).not.toHaveTextContent('Next to sign');
		expect(screen.queryByRole('listitem', { current: 'step' })).toBeNull();
	});

	it('withdraws the prior order and byte match as soon as the evidence changes', async () => {
		const { rerender } = render(PdfSetSignPreview, props);
		const status = screen.getByRole('status');
		await rerender({ envelope: { ...envelope, signers: [first, third] } });
		expect(status).toHaveTextContent('Please check the signing order');
		expect(screen.queryByRole('list')).toBeNull();
		await rerender({ envelope: { ...envelope, pdf: { ...envelope.pdf, byteLength: 8193 } } });
		expect(status).toHaveTextContent('could not be verified');
		expect(status).not.toHaveTextContent('Read-only PDF');
		expect(screen.queryByRole('list')).toBeNull();
	});

	it.each([
		{ change: 'authorization is revoked', grant: { ...company, authorized: false } },
		{ change: 'the company changes', grant: { ...company, companyId: 'other' } },
		{ change: 'the access revision changes', grant: { ...company, accessRevision: 'new' } }
	])('clears the visible preview when $change with the same envelope', async ({ grant }) => {
		const { rerender, container } = render(PdfSetSignPreview, props);
		expect(screen.getByRole('status')).toHaveTextContent(envelope.documentName);
		expect(screen.getByRole('list')).toHaveTextContent(first.name);
		expect(container.querySelector('time')).toHaveAttribute('datetime', first.signedAt);

		await rerender({ company: grant });
		expectOpaque(container);
	});

	it('clears protected text, attributes and dates on revocation, including stale replies', async () => {
		const { rerender, container } = render(PdfSetSignPreview, props);
		await rerender({ envelope: { ...envelope, revoked: true } });
		expectOpaque(container);
		await rerender({ company: { ...company, accessRevision: 'new' }, envelope: { ...envelope } });
		expectOpaque(container);
		await rerender({ company, envelope: { ...envelope, pdf: { ...envelope.pdf, authorized: false } } });
		expectOpaque(container);
	});

	it('updates the card heading, language, UTC dates and instructions in place', async () => {
		render(PdfSetSignPreview, props);
		const region = screen.getByRole('region', { name: 'PdfSet signature preview' });
		const status = screen.getByRole('status');
		const heading = within(region).getByRole('heading', { level: 2 });
		expect(region).toHaveAttribute('lang', 'en');
		expect(region).toHaveTextContent('Dec 28, 2026, 00:15:42 UTC');

		setLocale('zh');
		await tick();
		expect(region).toHaveAttribute('lang', 'zh');
		expect(region).toHaveAccessibleName('版集电子签名预览');
		expect(heading).toHaveTextContent('版集电子签名预览');
		expect(status).toHaveTextContent('下一位签署人 Ren');
		expect(region).toHaveTextContent('您可以');
		expect(region).toHaveTextContent(/2026年12月28日.*00:15:42 UTC/);

		setLocale('de');
		await tick();
		expect(region).toHaveAttribute('lang', 'de');
		expect(region).toHaveAccessibleName('PdfSet-Signaturvorschau');
		expect(heading).toHaveTextContent('PdfSet-Signaturvorschau');
		expect(status).toHaveTextContent('Als Nächstes unterzeichnet Ren');
		expect(region).toHaveTextContent('können Sie');
		expect(region).toHaveTextContent(/28\.12\.2026.*00:15:42 UTC/);
	});
});
