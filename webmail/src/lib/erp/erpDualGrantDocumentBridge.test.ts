// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	ERP_DUAL_GRANT_DOCUMENT_BRIDGE_POSTURE,
	evaluateDocumentBridge,
	snapshotDocumentManifest,
	type DocumentManifest,
	type DocumentReference,
	type DocumentRequest,
	type DocumentRights,
	type DocumentRoute,
} from './erpDualGrantDocumentBridge';

const binding = {
	referenceId: 'ref-a', recordId: 'order-a', fieldId: 'evidence',
	fileId: 'file-a', versionId: 'version-2',
} as const;
const reference: DocumentReference = {
	...binding, byteLength: 517, sourceChecksum: 'a'.repeat(64), targetDigest: 'b'.repeat(64),
	audience: ['member-a'], onHold: false, retainThrough: '2024-06-14',
};
const held: DocumentReference = {
	...reference, referenceId: 'ref-b', recordId: 'order-b', onHold: true,
};
const manifest: DocumentManifest = {
	companyId: 'company-a', revision: 7, receiptId: 'inventory-7', references: [reference, held],
};
const request: DocumentRequest = {
	...binding, companyId: manifest.companyId, actorId: 'member-a', expectedRevision: 7,
	operation: 'direct',
};
const grant = {
	companyId: manifest.companyId, actorId: request.actorId, revision: 7,
	status: 'active', expiresOn: '2024-07-01',
} as const;
const rights: DocumentRights = {
	asOf: '2024-06-15',
	membership: { ...grant, receiptId: 'membership-7', role: 'reader' },
	document: {
		...grant, receiptId: 'document-7', permission: 'read',
		recordId: binding.recordId, fieldId: binding.fieldId,
	},
	file: {
		...grant, receiptId: 'file-7', permission: 'read', displayName: 'Evidence.pdf',
		fileId: binding.fileId, versionId: binding.versionId,
		byteLength: reference.byteLength, targetDigest: reference.targetDigest,
	},
};
const custodian: DocumentRights = {
	...rights,
	membership: { ...rights.membership, role: 'custodian' },
	document: { ...rights.document, permission: 'manage' },
	file: { ...rights.file, permission: 'manage' },
};
const routes: readonly DocumentRoute[] = ['direct', 'download', 'search', 'thumbnail', 'old-link'];
const denied = { kind: 'denied' } as const;

function decide(operation: DocumentRequest['operation'], evidence = rights, inventory = manifest) {
	return evaluateDocumentBridge(inventory, { ...request, operation }, evidence);
}

describe('T28.AC1 synthetic record and file version binding', () => {
	it('keeps Stage-0 disabled with live verification pending', () => {
		expect(ERP_DUAL_GRANT_DOCUMENT_BRIDGE_POSTURE).toEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		});
		expect(Object.isFrozen(ERP_DUAL_GRANT_DOCUMENT_BRIDGE_POSTURE)).toBe(true);
	});

	it('pins detached, deeply frozen rows and leaves caller objects writable', () => {
		const audience = ['member-a'];
		const row = { ...reference, audience, extra: { ignored: true } };
		const input = { ...manifest, references: [row] };
		const snapshot = snapshotDocumentManifest(input);
		if (!snapshot) throw new Error('Expected a pinned manifest');
		for (const part of [snapshot, snapshot.references, snapshot.references[0], snapshot.references[0].audience]) {
			expect(Object.isFrozen(part)).toBe(true);
		}
		input.revision++;
		input.references.pop();
		row.fileId = 'file-b';
		row.extra.ignored = false;
		audience.push('member-b');
		expect(snapshot).toEqual({ ...manifest, references: [reference] });
	});

	it('tracks a rename by the same version and returns only the permitted projection', () => {
		const file = { ...rights.file, displayName: '凭证 2.pdf' };
		for (const route of routes) {
			expect(decide(route)).toMatchObject({ kind: 'visible', displayName: 'Evidence.pdf' });
			const result = decide(route, { ...rights, file });
			expect(result).toEqual({
				kind: 'visible', route, referenceId: binding.referenceId, fileId: binding.fileId,
				versionId: binding.versionId, displayName: '凭证 2.pdf',
			});
			expect(Object.isFrozen(result)).toBe(true);
		}
		expect(Object.isFrozen(file)).toBe(false);
	});

	it('rejects retargeting, stale links and a principal outside the pinned audience', () => {
		for (const change of [
			{ referenceId: held.referenceId }, { recordId: held.recordId }, { fieldId: 'notes' },
			{ fileId: 'file-b' }, { versionId: 'version-3' }, { companyId: 'company-b' },
			{ expectedRevision: 6 }, { actorId: '' },
		]) {
			expect(evaluateDocumentBridge(manifest, { ...request, ...change, operation: 'old-link' }, rights))
				.toEqual(denied);
		}
		const restricted = { ...reference, audience: ['member-b'] };
		expect(decide('direct', custodian, { ...manifest, references: [restricted] })).toEqual(denied);
	});

	it('rejects malformed pins and ambiguous inventory even when the requested row is sound', () => {
		for (const change of [
			{ referenceId: '' }, { recordId: ' order-b' }, { fieldId: 'bad/field' },
			{ fileId: 'file\n' }, { versionId: '..' }, { sourceChecksum: 'invalid' },
			{ targetDigest: 'b'.repeat(63) }, { audience: [] }, { audience: [''] },
			{ audience: ['member-a', 'member-a'] }, { retainThrough: '2024-02-30' },
			{ referenceId: reference.referenceId }, { recordId: reference.recordId },
			{ sourceChecksum: 'c'.repeat(64) }, { targetDigest: 'd'.repeat(64) },
			{ fileId: 'file-b', byteLength: 518 },
		]) {
			const invalid = { ...manifest, references: [reference, { ...held, ...change }] };
			expect(snapshotDocumentManifest(invalid)).toBeNull();
			expect(decide('search', rights, invalid)).toEqual(denied);
		}
		expect(snapshotDocumentManifest({ ...manifest, references: [reference, reference] })).toBeNull();
	});

	it('requires explicit retention evidence and both complete checksums on a single pin', () => {
		for (const change of [
			{ onHold: 'false' }, { onHold: undefined }, { retainThrough: undefined },
			{ sourceChecksum: 'a'.repeat(63) }, { targetDigest: 'z'.repeat(64) },
		]) {
			const invalid = { ...reference, ...change } as DocumentReference;
			expect(decide('unlink', custodian, { ...manifest, references: [invalid] })).toEqual(denied);
		}
	});

	it('rejects invalid numbers even if both observations agree', () => {
		for (const value of [NaN, Infinity, -Infinity, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			const inventory = { ...manifest, references: [{ ...reference, byteLength: value }] };
			const file = { ...rights.file, byteLength: value };
			expect(decide('direct', { ...rights, file }, inventory)).toEqual(denied);
			expect(snapshotDocumentManifest({ ...manifest, revision: value })).toBeNull();
			expect(evaluateDocumentBridge(manifest, { ...request, expectedRevision: value }, rights)).toEqual(denied);
		}
		expect(snapshotDocumentManifest({ ...manifest, revision: 0 })).toBeNull();
	});
});

describe('T28.AC2 current rights on every route', () => {
	for (const side of ['document', 'file', 'membership'] as const) {
		it(`denies every route independently on loss of ${side} evidence`, () => {
			for (const change of [
				{ status: 'revoked' }, { status: 'unknown' }, { expiresOn: rights.asOf },
				{ expiresOn: '2024-06-14' }, { expiresOn: '2024-09-31' },
				{ companyId: 'company-b' }, { actorId: 'member-b' }, { revision: 6 },
				{ revision: Infinity }, { receiptId: '' }, { receiptId: manifest.receiptId },
			]) {
				const evidence = { ...custodian, [side]: { ...custodian[side], ...change } };
				for (const operation of [...routes, 'retention', 'unlink'] as const) {
					expect(decide(operation, evidence)).toEqual(denied);
				}
			}
			expect(decide('direct', { ...rights, [side]: undefined })).toEqual(denied);
		});
	}

	it('fails closed on mismatched resource receipts, missing inventory or unknown values', () => {
		for (const change of [
			{ fileId: 'file-b' }, { versionId: 'version-3' }, { byteLength: 518 },
			{ targetDigest: 'c'.repeat(64) }, { displayName: '' }, { permission: 'unknown' },
			{ receiptId: rights.document.receiptId },
		]) {
			const file = { ...rights.file, ...change } as DocumentRights['file'];
			expect(decide('download', { ...rights, file })).toEqual(denied);
		}
		for (const change of [{ recordId: 'order-b' }, { fieldId: 'notes' }, { permission: 'unknown' }]) {
			const document = { ...rights.document, ...change } as DocumentRights['document'];
			expect(decide('thumbnail', { ...rights, document })).toEqual(denied);
		}
		const membership = { ...rights.membership, role: 'unknown' } as unknown as DocumentRights['membership'];
		expect(decide('search', { ...rights, membership })).toEqual(denied);
		expect(decide('unknown' as DocumentRequest['operation'])).toEqual(denied);
		expect(decide('direct', { ...rights, asOf: '2024-06-31' })).toEqual(denied);
		expect(decide('direct', rights, { ...manifest, receiptId: '' })).toEqual(denied);
		const missing = decide('direct', rights, { ...manifest, references: [] });
		expect(missing).toEqual(denied);
		expect(Object.isFrozen(missing)).toBe(true);
	});
});

describe('T28.AC3 retention and host-owned reclamation', () => {
	it('keeps the hold independent of the inclusive retention deadline', () => {
		for (const policy of [
			{ onHold: true, retainThrough: null },
			{ onHold: true, retainThrough: '2024-06-14' },
			{ onHold: false, retainThrough: '2024-06-15' },
			{ onHold: false, retainThrough: '2024-06-16' },
		]) {
			const inventory = { ...manifest, references: [{ ...reference, ...policy }] };
			const result = decide('retention', rights, inventory);
			expect(result).toEqual({ kind: 'retention', referenceId: binding.referenceId, ...policy, protected: true });
			expect(Object.isFrozen(result)).toBe(true);
			expect(decide('unlink', custodian, inventory)).toEqual(denied);
		}
	});

	it('requires a custodian with both manage grants even after retention expires', () => {
		for (const side of ['membership', 'document', 'file'] as const) {
			expect(decide('unlink', { ...custodian, [side]: rights[side] })).toEqual(denied);
		}
		expect(decide('retention')).toMatchObject({ protected: false });
		const proposal = decide('unlink', custodian);
		expect(proposal).toEqual({
			kind: 'propose-unlink', companyId: manifest.companyId, referenceId: binding.referenceId,
			manifestReceiptId: manifest.receiptId, expectedRevision: 7, deleteBytes: false,
		});
		expect(Object.isFrozen(proposal)).toBe(true);
		expect(manifest.references).toEqual([reference, held]);
	});

	it('preserves an independently authorized held reference after revocation and host unlink', () => {
		const revoked = { ...rights, document: { ...rights.document, status: 'revoked' } } as const;
		expect(decide('old-link', revoked)).toEqual(denied);
		const peer = { ...request, referenceId: held.referenceId, recordId: held.recordId };
		const peerRights = {
			...custodian,
			document: { ...custodian.document, recordId: held.recordId, receiptId: 'peer-document-7' },
		};
		expect(evaluateDocumentBridge(manifest, peer, peerRights)).toMatchObject({ kind: 'visible' });

		// A later synthetic host observation contains just the surviving reference.
		const next = { ...manifest, receiptId: 'inventory-8', revision: 8, references: [held] };
		const refreshed = {
			...peerRights,
			membership: { ...peerRights.membership, receiptId: 'membership-8', revision: 8 },
			document: { ...peerRights.document, receiptId: 'document-8', revision: 8 },
			file: { ...peerRights.file, receiptId: 'file-8', revision: 8 },
		};
		expect(decide('old-link', rights, next)).toEqual(denied);
		const removed = { ...request, expectedRevision: 8, operation: 'old-link' } as const;
		const originalRights = {
			...refreshed,
			document: { ...refreshed.document, recordId: request.recordId, receiptId: 'original-document-8' },
		};
		expect(evaluateDocumentBridge(next, removed, originalRights)).toEqual(denied);
		const current = { ...peer, expectedRevision: 8 };
		expect(evaluateDocumentBridge(next, current, refreshed)).toMatchObject({ kind: 'visible' });
		expect(evaluateDocumentBridge(next, { ...current, operation: 'retention' }, refreshed))
			.toMatchObject({ protected: true, onHold: true });
		expect(evaluateDocumentBridge(next, { ...current, operation: 'unlink' }, refreshed)).toEqual(denied);
	});
});
