import { describe, expect, it } from 'vitest';
import { noteLimit, projectLedger, validatePreview, type SealContract } from './sealLedger';
import { fixture, tombstone } from './sealLedger.fixtures';

const { context, snapshot, entry, usage } = fixture();
const { seal, approval, pdfSet, driveVersion } = entry;

function project(changes: Partial<SealContract> = {}) {
	return projectLedger(true, context, { ...snapshot, entries: [{ ...entry, ...changes }] });
}

describe('CompanyTx seal ledger projection', () => {
	it('requires an explicit gate, effective capability and matching principal', () => {
		expect(projectLedger(false, context, snapshot)).toBeNull();
		expect(projectLedger(true, null, snapshot)).toBeNull();
		expect(projectLedger(true, context, tombstone)).toBeNull();
		expect(projectLedger(true, { ...context, capability: 'revoked' }, snapshot)).toBeNull();
		for (const key of ['identityId', 'companyId', 'tenantId'] as const) {
			expect(projectLedger(true, { ...context, [key]: 'other' }, snapshot)).toBeNull();
			expect(projectLedger(true, { ...context, [key]: '' }, { ...snapshot, [key]: '' })).toBeNull();
		}
		expect(projectLedger(true, context, { ...snapshot, entries: [entry, entry] })).toBeNull();
	});

	it('projects opaque tombstones for revoked, foreign and unrelated references', () => {
		const entries = [
			{ ...entry, access: 'revoked' as const },
			{ ...entry, companyId: 'other' },
			{ ...entry, seal: tombstone },
			{ ...entry, approval: tombstone },
			{ ...entry, pdfSet: tombstone },
			{ ...entry, driveVersion: tombstone },
			{ ...entry, usage: tombstone },
			{ ...entry, seal: { ...seal, tenantId: 'other' } },
			{ ...entry, approval: { ...approval, contractId: 'other' } },
			{ ...entry, approval: { ...approval, sealId: 'other' } },
			{ ...entry, pdfSet: { ...pdfSet, companyId: 'other' } },
			{ ...entry, driveVersion: { ...driveVersion, tenantId: 'other' } },
			{ ...entry, usage: { ...usage, companyId: 'other' } }
		];
		const ledger = projectLedger(true, context, { ...snapshot, entries });
		expect(ledger?.rows).toEqual(entries.map(() => tombstone));
		expect(validatePreview(ledger, entry.id, 'Review')).toBeNull();
	});

	it('keeps approval, signing and recorded use distinct and non-actionable', () => {
		const unsigned = { pdfSet: null, driveVersion: null };
		for (const decision of ['pending', 'rejected'] as const) {
			const ledger = project({ ...unsigned, approval: { ...approval, decision, approvedAt: null } });
			expect(ledger?.rows[0]).toMatchObject({ stage: decision, evidence: null });
			expect(validatePreview(ledger, entry.id, 'Review')).toBeNull();
		}
		expect(project(unsigned)?.rows[0]).toMatchObject({ stage: 'unsigned', evidence: null });
		const recorded = project({ usage });
		expect(recorded?.rows[0]).toMatchObject({ stage: 'recorded', evidence: { usage } });
		expect(validatePreview(recorded, entry.id, 'Repeat')).toBeNull();
	});

	it('rejects inconsistent approvals, signatures, archived bytes and audit chronology', () => {
		const cases: Partial<SealContract>[] = [
			{ sourceSha256: 'c'.repeat(64) },
			{ approval: { ...approval, decision: 'rejected' } },
			{ approval: { ...approval, approvedAt: null } },
			{ pdfSet: null },
			{ pdfSet: { ...pdfSet, verified: false } },
			{ pdfSet: { ...pdfSet, approvalId: 'other' } },
			{ pdfSet: { ...pdfSet, sourceSha256: 'c'.repeat(64) } },
			{ pdfSet: { ...pdfSet, signedAt: approval.approvedAt - 1 } },
			{ pdfSet: { ...pdfSet, signedAt: Number.NaN } },
			{ pdfSet: { ...pdfSet, signer: '  ' } },
			{ driveVersion: null },
			{ driveVersion: { ...driveVersion, sha256: entry.sourceSha256 } },
			{ driveVersion: { ...driveVersion, byteLength: pdfSet.signedBytes + 1 } },
			{ pdfSet: { ...pdfSet, signedBytes: 0 }, driveVersion: { ...driveVersion, byteLength: 0 } },
			{ usage: { ...usage, signedSha256: entry.sourceSha256 } },
			{ usage: { ...usage, recordedAt: pdfSet.signedAt - 1 } }
		];
		for (const sha256 of [entry.sourceSha256, 'f'.repeat(63), 'z'.repeat(64)]) {
			cases.push({ pdfSet: { ...pdfSet, signedSha256: sha256 }, driveVersion: { ...driveVersion, sha256 } });
		}
		for (const changes of cases) {
			const ledger = project(changes);
			expect(ledger?.rows[0]).toMatchObject({ stage: 'mismatch', evidence: null });
			expect(validatePreview(ledger, entry.id, 'Review')).toBeNull();
		}
	});

	it('accepts only a bounded review of a ready entry and omits client identity fields', () => {
		const ledger = project();
		const readOnly = projectLedger(true, { ...context, capability: 'read' }, snapshot);
		expect(validatePreview(readOnly, entry.id, 'Review')).toBeNull();
		expect(validatePreview(ledger, 'unknown', 'Review')).toBeNull();
		expect(validatePreview(ledger, entry.id, '   ')).toBeNull();
		expect(validatePreview(ledger, entry.id, 'a'.repeat(noteLimit + 1))).toBeNull();
		expect(validatePreview(ledger, entry.id, '  Checked  ')).toEqual({
			contractId: entry.id, sealId: seal.id, approvalId: approval.id,
			pdfSetReceiptId: pdfSet.id, driveVersionId: driveVersion.id,
			signedSha256: pdfSet.signedSha256, note: 'Checked'
		});
	});
});
