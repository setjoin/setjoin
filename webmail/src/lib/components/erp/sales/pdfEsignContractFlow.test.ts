import { cleanup, render, screen } from '@testing-library/svelte/svelte5';
import { afterEach, describe, expect, it } from 'vitest';
import PdfSetSignPreview from '../pdfset-sign/PdfSetSignPreview.svelte';
import { validateEnvelope, type SignEnvelope } from '../pdfset-sign/envelope';
import { company, envelope, first, proof, second, third } from '../pdfset-sign/fixtures';

const countersigner = { ...second, signedAt: '2026-12-28T00:15:42.000Z' };
const witness = { ...third, signedAt: '2026-12-28T00:15:42.001Z' };
const contract: SignEnvelope = { ...envelope, signers: [first, countersigner, witness] };
const { pdf } = contract;
const maxBytes = 64 * 1024 * 1024;

afterEach(() => cleanup());

describe('PdfSet sales contract integrity (#1976)', () => {
	it('accepts equal UTC instants in sequence but rejects a one-millisecond reversal', () => {
		expect(validateEnvelope(company, contract)).toStrictEqual({
			state: 'complete',
			documentName: contract.documentName,
			preserved: true,
			signedCount: 3,
			steps: [
				{ name: first.name, order: 1, signedAt: first.signedAt },
				{ name: second.name, order: 2, signedAt: countersigner.signedAt },
				{ name: third.name, order: 3, signedAt: witness.signedAt }
			]
		});
		const early = { ...witness, signedAt: '2026-12-28T00:15:41.999Z' };
		expect(validateEnvelope(company, { ...contract, signers: [first, countersigner, early] }))
			.toStrictEqual({ state: 'invalidOrder' });
	});

	// Keep both lengths equal so a mismatch cannot mask a missing range check.
	it.each([
		{ byteLength: 0, state: 'unverified' },
		{ byteLength: 1, state: 'complete' },
		{ byteLength: 1.5, state: 'unverified' },
		{ byteLength: maxBytes, state: 'complete' },
		{ byteLength: maxBytes + 1, state: 'unverified' }
	])('checks matching signed and restored lengths of $byteLength bytes', ({ byteLength, state }) => {
		const outerEnvelope = { ...proof, restoredByteLength: byteLength };
		const result = validateEnvelope(company, { ...contract, pdf: { ...pdf, byteLength, outerEnvelope } });
		if (state === 'complete') {
			expect(result).toMatchObject({ state, signedCount: 3, preserved: true });
		} else {
			expect(result).toStrictEqual({ state });
		}
	});

	it.each(['a'.repeat(63), 'a'.repeat(65), 'A'.repeat(64), 'g'.repeat(64)])(
		'rejects matching noncanonical SHA-256 evidence %s', sha256 => {
			const outerEnvelope = { ...proof, restoredSha256: sha256 };
			expect(validateEnvelope(company, { ...contract, pdf: { ...pdf, sha256, outerEnvelope } }))
				.toStrictEqual({ state: 'unverified' });
		}
	);

	it('requires encrypted proof for the newly admitted read-only version even if the bytes match', () => {
		const pdfVersionId = 'version-next';
		const grant = { ...company, pdfVersionId };
		const updated = { ...contract, pdfVersionId, pdf: { ...pdf, pdfVersionId } };
		expect(validateEnvelope(grant, contract)).toStrictEqual({ state: 'unavailable' });
		expect(validateEnvelope(grant, updated)).toStrictEqual({ state: 'unverified' });

		const outerEnvelope = { ...proof, pdfVersionId };
		const current = { ...updated, pdf: { ...updated.pdf, outerEnvelope } };
		expect(validateEnvelope(grant, current)).toMatchObject({ state: 'complete', preserved: true });
		expect(validateEnvelope(grant, {
			...current, pdf: { ...current.pdf, admission: 'SafeEditable' }
		})).toStrictEqual({ state: 'unverified' });
		expect(validateEnvelope(grant, {
			...current, pdf: { ...current.pdf, outerEnvelope: { ...outerEnvelope, encrypted: false } }
		})).toStrictEqual({ state: 'unverified' });
	});
});

describe('PdfSet contract revocation (#1976)', () => {
	it('withholds integrity and signer diagnostics when any grant is withdrawn', () => {
		const altered = { ...contract, pdf: { ...pdf, sha256: 'b'.repeat(64) } };
		const skipped = { ...contract, signers: [first, second, witness] };
		expect(validateEnvelope(company, altered)).toStrictEqual({ state: 'unverified' });
		expect(validateEnvelope(company, skipped)).toStrictEqual({ state: 'invalidOrder' });

		for (const snapshot of [altered, skipped]) {
			expect(validateEnvelope({ ...company, authorized: false }, snapshot))
				.toStrictEqual({ state: 'unavailable' });
			expect(validateEnvelope(company, { ...snapshot, revoked: true }))
				.toStrictEqual({ state: 'unavailable' });
			expect(validateEnvelope(company, {
				...snapshot, pdf: { ...snapshot.pdf, authorized: false }
			})).toStrictEqual({ state: 'unavailable' });
		}
	});

	it('clears a completed preview and requires both snapshots to follow the new grant', async () => {
		const { container, rerender } = render(PdfSetSignPreview, {
			enabled: true, company, envelope: contract
		});
		function expectHidden(message = /^This envelope is unavailable\.$/) {
			const status = screen.getByRole('status');
			expect(status).toHaveTextContent(message);
			expect(status).not.toHaveTextContent('Read-only PDF');
			expect(screen.queryByRole('list')).toBeNull();
			expect(container.querySelector('time')).toBeNull();
			for (const value of [contract.documentName, first.name, second.name, third.name, witness.signedAt]) {
				expect(container.innerHTML).not.toContain(value);
			}
		}

		expect(screen.getByRole('status')).toHaveTextContent('All signers have signed.');
		expect(screen.getByRole('list')).toHaveTextContent(witness.name);
		expect(container.innerHTML).toContain(witness.signedAt);
		await rerender({ company: null });
		expectHidden();

		const accessRevision = 'revision-next';
		const renewed = { ...company, accessRevision };
		const fresh = { ...contract, accessRevision, pdf: { ...pdf, accessRevision } };
		await rerender({ company: renewed, envelope: contract });
		expectHidden();
		await rerender({ envelope: { ...fresh, pdf } });
		expectHidden();
		await rerender({ envelope: { ...contract, pdf: fresh.pdf } });
		expectHidden();

		const truncated = { ...proof, restoredByteLength: pdf.byteLength - 1 };
		await rerender({ envelope: { ...fresh, pdf: { ...fresh.pdf, outerEnvelope: truncated } } });
		expectHidden(/could not be verified/);

		await rerender({ envelope: fresh });
		expect(screen.getByRole('status')).toHaveTextContent(contract.documentName);
		expect(screen.getByRole('status')).toHaveTextContent('Read-only PDF');
		expect(screen.getAllByRole('listitem')).toHaveLength(3);
		await rerender({ envelope: contract });
		expectHidden();
	});
});
