import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import PdfSetSignPreview from './PdfSetSignPreview.svelte';
import { copy } from './copy';
import { validateEnvelope, type SignEnvelope } from './envelope';
import { company, envelope, first, proof, second, third } from './fixtures';

const countersigner = { ...second, signedAt: '2026-12-28T00:16:00Z' };
const witness = { ...third, signedAt: '2026-12-28T00:17:00Z' };
const signers = [first, countersigner, witness];
const complete: SignEnvelope = { ...envelope, signers };
const { pdf } = complete;

afterEach(() => cleanup());

function expectWithheld(container: HTMLElement, state: 'unverified' | 'invalidOrder' | 'unavailable') {
	expect(screen.getByRole('status').textContent?.trim()).toBe(copy.en[state]);
	expect(screen.queryByRole('list')).toBeNull();
	expect(container.querySelector('time')).toBeNull();
	const markup = container.innerHTML;
	for (const value of [complete.documentName, copy.en.preserved, copy.en.complete, pdf.sha256]) {
		expect(markup).not.toContain(value);
	}
	for (const signer of signers) {
		expect(markup).not.toContain(signer.name);
		expect(markup).not.toContain(signer.signedAt);
	}
}

describe('PdfSet signature envelope tampering (#1976)', () => {
	const changes: Record<string, Partial<SignEnvelope['pdf']>> = {
		'one changed digest digit at the same length': {
			outerEnvelope: { ...proof, restoredSha256: proof.restoredSha256.slice(0, -1) + 'b' }
		},
		'an extra byte with the same digest': {
			outerEnvelope: { ...proof, restoredByteLength: pdf.byteLength + 1 }
		},
		'matching bytes from a different version': {
			outerEnvelope: { ...proof, pdfVersionId: 'version-previous' }
		},
		'an unencrypted copy': { outerEnvelope: { ...proof, encrypted: false } },
		'an unencrypted copy reporting encryption on read': {
			outerEnvelope: new Proxy({ ...proof, encrypted: false }, {
				get(target, key) {
					return key === 'encrypted' ? true : Reflect.get(target, key);
				}
			})
		},
		'missing restoration evidence': { outerEnvelope: null },
		'editable admission after signing': { admission: 'SafeEditable' }
	};

	it.each(Object.entries(changes))('withdraws completion for %s', async (_, change) => {
		const { container, rerender } = render(PdfSetSignPreview, { enabled: true, company, envelope });
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent('Next to sign Ren');
		expect(status).toHaveTextContent(copy.en.preserved);

		const altered = { ...complete, pdf: { ...pdf, ...change } };
		expect(validateEnvelope(company, altered)).toStrictEqual({ state: 'unverified' });
		await rerender({ envelope: altered });
		expectWithheld(container, 'unverified');

		await rerender({ envelope: complete });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(copy.en.complete);
		expect(status).toHaveTextContent(copy.en.preserved);
		expect(screen.getAllByRole('listitem')).toHaveLength(signers.length);
		expect(Array.from(container.querySelectorAll('time'), time => time.dateTime))
			.toEqual(signers.map(signer => signer.signedAt));

		// A late reply must withdraw even a previously verified completion.
		await rerender({ envelope: altered });
		expectWithheld(container, 'unverified');
	});

	it('withdraws completion for an unreadable proof and recovers with fresh evidence', async () => {
		const { container, rerender } = render(PdfSetSignPreview, {
			enabled: true, company, envelope: complete
		});
		const status = screen.getByRole('status');
		expect(status).toHaveTextContent(copy.en.complete);
		expect(status).toHaveTextContent(copy.en.preserved);

		const { proxy, revoke } = Proxy.revocable(proof, {});
		const unreadable = { ...complete, pdf: { ...pdf, outerEnvelope: proxy } };
		revoke();
		expect(validateEnvelope(company, unreadable)).toStrictEqual({ state: 'unavailable' });
		await rerender({ envelope: unreadable });
		expectWithheld(container, 'unavailable');

		await rerender({ envelope: complete });
		expect(screen.getByRole('status')).toBe(status);
		expect(status).toHaveTextContent(copy.en.complete);
		expect(status).toHaveTextContent(copy.en.preserved);
	});

	it('hides signer and integrity diagnostics once the linked PDF grant is lost', async () => {
		const { container, rerender } = render(PdfSetSignPreview, {
			enabled: true, company, envelope: complete
		});
		expect(screen.getByRole('status')).toHaveTextContent(copy.en.complete);

		const skipped = { ...complete, signers: [first, second, witness] };
		await rerender({ envelope: skipped });
		expectWithheld(container, 'invalidOrder');

		const denied = { ...pdf, authorized: false };
		await rerender({ envelope: { ...skipped, pdf: denied } });
		expectWithheld(container, 'unavailable');

		await rerender({ envelope: { ...complete, pdf: { ...denied, outerEnvelope: null } } });
		expectWithheld(container, 'unavailable');
	});
});
