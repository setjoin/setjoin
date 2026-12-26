import { createHash } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import {
	confirmPolicyOperation, previewPolicyOperation, verifyExportMetadata,
	type ManifestEntry, type PolicyMessage, type PolicySnapshot,
} from './policyArchiveExport';

const mailbox = { tenantId: 'tenant-a', mailboxId: 'box-1' };
const actor = { ...mailbox, userId: 'user-1', role: 'member' } as const;
const grant = {
	...mailbox, userId: actor.userId, grantId: 'g1', revision: 'r1',
	status: 'active', permission: 'mail.export', preservesOriginals: true,
	from: '2024-01-01', before: '2024-06-01', messageIds: ['b', 'a'],
} as const;
const first: PolicyMessage = {
	...mailbox, id: 'a', receivedOn: grant.from, bytes: 100, attachmentCount: 0,
	sha256: 'a'.repeat(64), held: true, retainThrough: '2024-06-14',
	sensitivity: 'allow', dlp: 'allow',
};
const second: PolicyMessage = {
	...first, id: 'b', receivedOn: '2024-05-31', bytes: 250, attachmentCount: 2,
	sha256: 'b'.repeat(64), held: false, retainThrough: '2024-06-15',
};
const request: PolicySnapshot = {
	operation: 'export', actor, grant, asOf: '2024-06-15', messages: [second, first],
};
const archive: PolicySnapshot = {
	...request, operation: 'archive', actor: { ...actor, role: 'admin' },
	grant: { ...grant, permission: 'compliance.write' },
};

function preview(input = request) {
	const result = previewPolicyOperation(input);
	if (result.kind !== 'preview') throw new Error(result.reason);
	return result;
}

function exportManifest() {
	const result = confirmPolicyOperation(request, preview());
	if (result.kind !== 'export-manifest') throw new Error('Expected a synthetic manifest');
	return result;
}

function changeFirst(change: Partial<PolicyMessage>, input = request): PolicySnapshot {
	return { ...input, messages: [second, { ...first, ...change }] };
}

describe('policy archive preview', () => {
	it('counts held mail even after retention expires and preserves every original', () => {
		const reviewed = preview(archive);
		expect(reviewed).toMatchObject({
			...mailbox, from: grant.from, before: grant.before, messageIds: ['a', 'b'],
			messageCount: 2, heldCount: 1, retainedCount: 1, bytes: 350, attachmentCount: 2,
		});
		expect(confirmPolicyOperation(archive, reviewed)).toEqual({
			kind: 'server-archive', preserveOriginals: true, preview: reviewed,
		});
		expect(preview(changeFirst({ retainThrough: 'permanent' }, archive)).retainedCount).toBe(2);
		expect(preview(changeFirst({ retainThrough: 'none' }, archive)).heldCount).toBe(1);
		expect(confirmPolicyOperation({
			...archive, grant: { ...grant, permission: 'compliance.write', preservesOriginals: false },
		}, reviewed)).toEqual({ kind: 'refused', reason: 'preservation-required' });
	});

	it('requires the authenticated tenant, mailbox, user, role and operation-specific permission', () => {
		const denied: PolicySnapshot[] = [
			{ ...request, actor: { ...actor, tenantId: 'other' } },
			{ ...request, actor: { ...actor, mailboxId: 'other' } },
			{ ...request, actor: { ...actor, userId: 'other' } },
			{ ...request, actor: { ...actor, role: 'guest' } },
			{ ...archive, actor },
			{ ...archive, grant },
			{ ...archive, operation: 'export' },
		];
		for (const input of denied) {
			expect(previewPolicyOperation(input)).toEqual({ kind: 'refused', reason: 'unauthorized' });
		}
	});

	it('refuses partial selection, duplicates, foreign rows and invalid or out-of-window dates', () => {
		const invalid: PolicySnapshot[] = [
			{ ...request, grant: { ...grant, messageIds: [] }, messages: [] },
			{ ...request, grant: { ...grant, messageIds: ['a', 'a'] } },
			{ ...request, messages: [first, first] },
			{ ...request, messages: [first] },
			{ ...request, grant: { ...grant, from: grant.before } },
			{ ...request, grant: { ...grant, before: '2024-06-16' } },
			changeFirst({ id: 'c' }), changeFirst({ tenantId: 'other' }), changeFirst({ mailboxId: 'other' }),
			changeFirst({ receivedOn: '2023-12-31' }), changeFirst({ receivedOn: grant.before }),
			changeFirst({ receivedOn: '2024-02-30' }),
		];
		for (const input of invalid) {
			expect(previewPolicyOperation(input)).toEqual({ kind: 'refused', reason: 'invalid-scope' });
		}
	});

	it('fails closed on missing policy state and unsafe counts or hashes', () => {
		const incomplete: (PolicySnapshot | null)[] = [
			null,
			{ ...request, grant: null }, { ...request, grant: { ...grant, status: 'unknown' } },
			{ ...request, grant: { ...grant, revision: '' } }, { ...request, asOf: 'invalid' },
			changeFirst({ held: null }, archive), changeFirst({ retainThrough: null }, archive),
			changeFirst({ retainThrough: '2024-04-31' }), changeFirst({ sensitivity: 'unknown' }),
			changeFirst({ dlp: 'unknown' }),
		];
		for (const input of incomplete) {
			expect(previewPolicyOperation(input)).toEqual({ kind: 'refused', reason: 'incomplete-policy' });
		}
		for (const change of [
			{ bytes: -1 }, { bytes: Number.MAX_SAFE_INTEGER }, { attachmentCount: 1.5 },
			{ attachmentCount: Number.MAX_SAFE_INTEGER }, { sha256: 'x'.repeat(64) }, { sha256: '' },
		]) {
			expect(previewPolicyOperation(changeFirst(change))).toEqual({ kind: 'refused', reason: 'invalid-metadata' });
		}
	});
});

describe('controlled export', () => {
	it('binds deterministic SHA-256 metadata to a frozen, sorted selection without mutating inputs', () => {
		const manifest = exportManifest();
		const { entries, preview: reviewed } = manifest;
		const reordered = { ...request, grant: { ...grant, messageIds: ['a', 'b'] }, messages: [first, second] };
		expect(preview(reordered)).toEqual(reviewed);
		expect(request.messages.map(row => row.id)).toEqual(['b', 'a']);
		expect(entries).toEqual([
			{ ...mailbox, id: 'a', bytes: 100, attachmentCount: 0, sha256: first.sha256 },
			{ ...mailbox, id: 'b', bytes: 250, attachmentCount: 2, sha256: second.sha256 },
		]);
		for (const value of [manifest, reviewed, reviewed.messageIds, entries, ...entries]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(reviewed.scopeDigest).toMatch(/^[0-9a-f]{64}$/);
		const encoded = JSON.stringify(['mail-manifest-v1', reviewed.scopeDigest, entries]);
		expect(reviewed.manifestDigest).toBe(createHash('sha256').update(encoded).digest('hex'));
		const changed = preview(changeFirst({ sha256: 'c'.repeat(64) }));
		expect(changed.scopeDigest).toBe(reviewed.scopeDigest);
		expect(changed.manifestDigest).not.toBe(reviewed.manifestDigest);
	});

	it.each(['sensitivity', 'dlp'] as const)('blocks the entire export when %s denies one message', field => {
		const blocked = changeFirst({ [field]: 'block' });
		const refusal = { kind: 'refused', reason: field + '-blocked' };
		expect(previewPolicyOperation(blocked)).toEqual(refusal);
		expect(confirmPolicyOperation(blocked, preview())).toEqual(refusal);
		expect(verifyExportMetadata(blocked, exportManifest(), request.messages)).toEqual(refusal);
	});

	it('requires a fresh review after identity, grant, window, preservation or content changes', () => {
		const reviewed = preview();
		const changed: PolicySnapshot[] = [
			{ ...request, actor: { ...actor, userId: 'u2' }, grant: { ...grant, userId: 'u2' } },
			{ ...request, grant: { ...grant, revision: 'r2' } },
			{ ...request, grant: { ...grant, before: '2024-06-02' } },
			changeFirst({ held: false }), changeFirst({ retainThrough: 'none' }),
			changeFirst({ sha256: 'c'.repeat(64) }),
		];
		const stale = { kind: 'refused', reason: 'stale-preview' };
		for (const input of changed) expect(confirmPolicyOperation(input, reviewed)).toEqual(stale);
		expect(confirmPolicyOperation(request, { ...reviewed, messageIds: ['a'] })).toEqual(stale);
		expect(confirmPolicyOperation(request, { ...reviewed, bytes: 1 })).toEqual(stale);
		expect(confirmPolicyOperation(request, preview(archive))).toEqual(stale);
	});

	it.each(['cancelled', 'revoked'] as const)('invalidates preview and manifest when %s', status => {
		const current = { ...request, grant: { ...grant, status } };
		const refusal = { kind: 'refused', reason: status };
		expect(previewPolicyOperation(current)).toEqual(refusal);
		expect(confirmPolicyOperation(current, preview())).toEqual(refusal);
		expect(verifyExportMetadata(current, exportManifest(), request.messages)).toEqual(refusal);
	});

	it('reconciles unordered metadata and rejects missing, duplicate, extra or tampered entries', () => {
		const manifest = exportManifest();
		expect(verifyExportMetadata(request, manifest, [second, first])).toEqual({
			kind: 'metadata-match', manifestDigest: manifest.preview.manifestDigest,
		});
		const mismatches: ManifestEntry[][] = [
			[first], [first, first], [first, second, first], [first, { ...second, id: 'c' }],
			[first, { ...second, tenantId: 'other' }], [first, { ...second, mailboxId: 'other' }],
			[first, { ...second, bytes: 249 }], [first, { ...second, attachmentCount: 1 }],
			[first, { ...second, sha256: first.sha256 }],
		];
		for (const entries of mismatches) {
			const refusal = { kind: 'refused', reason: 'manifest-mismatch' };
			expect(verifyExportMetadata(request, manifest, entries)).toEqual(refusal);
			expect(verifyExportMetadata(request, { ...manifest, entries }, entries)).toEqual(refusal);
		}
	});
});
