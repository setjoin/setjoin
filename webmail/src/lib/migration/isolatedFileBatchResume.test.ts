import { sha256 } from '@noble/hashes/sha2.js';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils.js';
import { describe, expect, it } from 'vitest';
import {
	approveFileBatch,
	dryRunFileBatch,
	setFileBatchPaused,
	stepFileBatch,
	type FileBatchCheckpoint,
	type FileBatchEvent,
	type FileBatchPreview,
	type FileBatchScope,
	type FileReceipt,
	type FileVersion,
} from './isolatedFileBatchResume';

const scope: FileBatchScope = {
	batchId: 'sample-2024-06-15', sourceId: 'fixture', stagingId: 'isolated',
	synthetic: true, hidden: true, pageSize: 2,
};
const abc = new Uint8Array([97, 98, 99]);
const first: FileVersion = {
	fileId: 'file-1', versionId: 'v1', name: 'draft.txt', permissionRevision: 'acl-1',
	sha256: 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
};
const second: FileVersion = { ...first, versionId: 'v2', name: 'renamed.txt' };
const other: FileVersion = { ...first, fileId: 'file-2' };
const miss = { type: 'lookup', receipt: null } as const;
const read = { type: 'read', after: first, bytes: abc } as const;

function approvalFor(preview: FileBatchPreview) {
	return {
		approved: true, reportSha256: preview.reportSha256,
		approvedReadOnlyLocationId: 'retained-originals',
	} as const;
}

function withMatchingDigest({ scope, rows, bindings }: FileBatchPreview): FileBatchPreview {
	const reportSha256 = bytesToHex(sha256(utf8ToBytes(JSON.stringify([scope, rows, bindings]))));
	return { scope, rows, bindings, reportSha256 };
}

function start(versions: readonly FileVersion[] = [first], receipts: readonly FileReceipt[] = []) {
	const preview = dryRunFileBatch(scope, versions, receipts);
	return approveFileBatch(preview, approvalFor(preview));
}

function receiptFor(batch: FileBatchCheckpoint, index: number): FileReceipt {
	const { key, source } = batch.items[index];
	return {
		key, targetVersionId: `staged-${index}`, name: source.name,
		permissionRevision: source.permissionRevision, sha256: source.sha256,
	};
}

function step(batch: FileBatchCheckpoint, index: number, event: FileBatchEvent) {
	return stepFileBatch(batch, batch.items[index], event);
}

function confirm(batch: FileBatchCheckpoint, index: number) {
	return step(batch, index, { type: 'lookup', receipt: receiptFor(batch, index) }).checkpoint;
}

describe('H05 synthetic isolated file preview', () => {
	it('reports differences without issuing writes and snapshots the input', () => {
		const source = { ...first };
		const receipt = { ...receiptFor(start(), 0) };
		const preview = dryRunFileBatch(scope, [source, second], [receipt, receipt]);
		source.name = 'changed';
		receipt.targetVersionId = 'changed';
		expect(preview.rows.map((row) => row.difference)).toEqual(['matched', 'missing']);
		expect(preview.rows[0].source.name).toBe(first.name);
		expect(preview.rows[0].existing?.targetVersionId).toBe('staged-0');
		expect(preview.bindings).toEqual([{ targetVersionId: 'staged-0', key: receipt.key, conflicted: false }]);
		expect(preview).not.toHaveProperty('write');
		expect(preview.reportSha256).toMatch(/^[a-f0-9]{64}$/);
		for (const value of [preview, preview.scope, preview.rows, preview.rows[0],
			preview.rows[0].source, preview.rows[0].existing, preview.bindings, preview.bindings[0]]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});

	it('revalidates isolation at approval even with a matching report digest', () => {
		const preview = dryRunFileBatch(scope, [first]);
		expect(withMatchingDigest(preview).reportSha256).toBe(preview.reportSha256);
		for (const patch of [{ synthetic: false }, { hidden: false }, { sourceId: scope.stagingId },
			{ pageSize: 0 }, { pageSize: 1.5 }, { batchId: '' }]) {
			const crafted = withMatchingDigest({ ...preview, scope: { ...scope, ...patch } });
			expect(() => approveFileBatch(crafted, approvalFor(crafted))).toThrow('Invalid isolated batch scope');
		}
	});

	it('rejects inconsistent rows and target bindings even when rehashed', () => {
		const receipt = receiptFor(start(), 0);
		const preview = dryRunFileBatch(scope, [first], [receipt]);
		const [row] = preview.rows;
		const [binding] = preview.bindings;
		for (const patch of [
			{ rows: [row, row] },
			{ rows: [{ ...row, key: 'unrelated' }] },
			{ rows: [{ ...row, source: { ...first, sha256: 'invalid' } }] },
			{ rows: [{ ...row, existing: { ...receipt, permissionRevision: 'changed' } }] },
			{ rows: [{ ...row, difference: 'missing' as const, existing: null }] },
			{ bindings: [] },
			{ bindings: [binding, binding] },
			{ bindings: [binding, { ...binding, key: 'outside', targetVersionId: 'a\0b' }] },
			{ bindings: [{ ...binding, conflicted: true }] },
			{ bindings: [binding, { ...binding, key: 'outside' }] },
			{ bindings: [binding, { ...binding, targetVersionId: 'another' }] },
		]) {
			const crafted = withMatchingDigest({ ...preview, ...patch });
			expect(() => approveFileBatch(crafted, approvalFor(crafted))).toThrow(RangeError);
		}
	});

	it('detaches and freezes checkpoint payloads from a mutable preview', () => {
		const receipt = receiptFor(start(), 0);
		const preview = structuredClone(dryRunFileBatch(scope, [first], [receipt]));
		const batch = approveFileBatch(preview, approvalFor(preview));
		const [item] = batch.items;
		expect(batch.scope).not.toBe(preview.scope);
		expect(item.source).not.toBe(preview.rows[0].source);
		expect(item.existing).not.toBe(preview.rows[0].existing);
		expect(batch.bindings).not.toBe(preview.bindings);
		expect(batch.bindings[0]).not.toBe(preview.bindings[0]);
		for (const value of [batch.scope, item.source, item.existing, batch.bindings, batch.bindings[0]]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});

	it('rejects embedded controls in identifiers', () => {
		const preview = dryRunFileBatch(scope, [first]);
		for (const code of [0, 9, 10, 13, 31, 127]) {
			const id = `a${String.fromCharCode(code)}b`;
			expect(() => dryRunFileBatch({ ...scope, sourceId: id }, [first])).toThrow();
			expect(() => dryRunFileBatch(scope, [{ ...first, versionId: id }])).toThrow();
			expect(() => approveFileBatch(preview, {
				...approvalFor(preview), approvedReadOnlyLocationId: id,
			})).toThrow();
		}
	});

	it('requires approval of the exact diff and an approved read-only destination', () => {
		const preview = dryRunFileBatch(scope, [first]);
		const approval = approvalFor(preview);
		const renamed = dryRunFileBatch(scope, [{ ...first, name: 'new.txt' }]);
		expect(renamed.rows[0].key).toBe(preview.rows[0].key);
		expect(() => approveFileBatch(renamed, approval)).toThrow();
		expect(() => approveFileBatch({ ...preview, rows: renamed.rows }, approval)).toThrow();
		expect(() => approveFileBatch(preview, { ...approval, approved: false })).toThrow();
		for (const approvedReadOnlyLocationId of ['', scope.stagingId]) {
			expect(() => approveFileBatch(preview, { ...approval, approvedReadOnlyLocationId })).toThrow();
		}
	});

	it('refuses unsafe scopes, ambiguous versions and malformed SHA-256 values', () => {
		for (const patch of [{ synthetic: false }, { hidden: false }, { stagingId: scope.sourceId },
			{ pageSize: 0 }, { pageSize: 1.5 }, { batchId: '' }]) {
			expect(() => dryRunFileBatch({ ...scope, ...patch }, [first])).toThrow();
		}
		expect(() => dryRunFileBatch(scope, [first, { ...first, name: 'duplicate' }])).toThrow();
		for (const sha256 of ['abc', 'z'.repeat(64), first.sha256 + '0']) {
			expect(() => dryRunFileBatch(scope, [{ ...first, sha256 }])).toThrow();
		}
	});
});

describe('H05 file and version checkpoints', () => {
	it('orders versions even for identical bytes and advances only fully confirmed pages', () => {
		const batch = start([first, second, other]);
		expect(batch.items[0].key).not.toBe(batch.items[1].key);
		expect(step(batch, 1, miss).checkpoint).toBe(batch);
		expect(step(batch, 2, miss).checkpoint).toBe(batch);
		expect(step(batch, 0, read).write).toBeNull();
		const ready = step(batch, 0, miss).checkpoint;
		const sent = step(ready, 0, read);
		expect(sent.write?.key).toBe(batch.items[0].key);
		expect(sent.write?.stagingId).toBe(scope.stagingId);
		expect(Object.isFrozen(sent.write)).toBe(true);
		expect(sent.checkpoint.items[0].state.status).toBe('awaiting-receipt');
		expect(step(sent.checkpoint, 0, read).write).toBeNull();
		const partial = confirm(sent.checkpoint, 0);
		expect(partial.cursor).toBe(0);
		expect(step(partial, 0, { type: 'retry' }).checkpoint).toBe(partial);
		expect(confirm(partial, 0)).toBe(partial);
		expect(step(partial, 2, miss).checkpoint).toBe(partial);
		const next = step(step(partial, 1, miss).checkpoint, 1, { ...read, after: second });
		expect(next.write?.source.name).toBe(second.name);
		expect(next.checkpoint.cursor).toBe(0);
		const page = confirm(next.checkpoint, 1);
		expect(page.cursor).toBe(2);
		expect(step(page, 0, miss).checkpoint).toBe(page);
		const done = confirm(page, 2);
		expect(done.cursor).toBe(3);
		expect(done.items.map((item) => item.state.status)).toEqual(['committed', 'committed', 'committed']);
		expect(batch.items[0].state.status).toBe('lookup');
	});

	it('recovers a lost write reply by lookup and fences pre-pause observations', () => {
		const batch = start([first, other]);
		const ready = step(step(batch, 0, miss).checkpoint, 1, miss).checkpoint;
		const sent = step(ready, 0, read).checkpoint;
		const paused = setFileBatchPaused(sent, true);
		expect(confirm(paused, 0)).toBe(paused);
		const resumed = setFileBatchPaused(paused, false);
		expect(resumed.items.map((row) => row.state.status)).toEqual(['lookup', 'lookup']);
		expect(stepFileBatch(resumed, sent.items[0], miss).checkpoint).toBe(resumed);
		expect(step(resumed, 1, { ...read, after: other }).write).toBeNull();
		const receipt = { ...receiptFor(resumed, 0) };
		const recovered = step(resumed, 0, { type: 'lookup', receipt });
		expect(recovered.write).toBeNull();
		const { checkpoint } = recovered;
		const state = checkpoint.items[0].state;
		if (state.status !== 'committed') throw new Error('Expected a reconciled receipt');
		receipt.name = 'changed';
		expect(state.receipt.name).toBe(first.name);
		for (const value of [recovered, checkpoint, checkpoint.approval, checkpoint.items,
			checkpoint.items[0], state, state.receipt]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(step(checkpoint, 0, read).write).toBeNull();
		expect(confirm(checkpoint, 1).cursor).toBe(2);
	});

	it('reuses the same key only after a confirmed miss on retry', () => {
		const sent = step(step(start(), 0, miss).checkpoint, 0, read);
		const retry = step(sent.checkpoint, 0, { type: 'retry' }).checkpoint;
		expect(retry.items[0].state.status).toBe('retry');
		expect(step(retry, 0, read).write).toBeNull();
		const ready = step(retry, 0, miss).checkpoint;
		const resent = step(ready, 0, read);
		const fresh = dryRunFileBatch({ ...scope, batchId: 'fresh', pageSize: 1 }, [first]);
		expect(resent.write?.key).toBe(fresh.rows[0].key);
		expect(resent.write?.key).toBe(sent.write?.key);
		const restarted = approveFileBatch(fresh, approvalFor(fresh));
		expect(stepFileBatch(restarted, start().items[0], miss).checkpoint).toBe(restarted);
		expect(stepFileBatch(resent.checkpoint, retry.items[0], miss).checkpoint).toBe(resent.checkpoint);
		expect(confirm(resent.checkpoint, 0).cursor).toBe(1);
	});

	it('rechecks only the changed item and never adopts new permissions or versions silently', () => {
		for (const after of [second, { ...first, name: 'moved' }, { ...first, permissionRevision: 'acl-2' }]) {
			const ready = step(start([first, other]), 0, miss).checkpoint;
			const result = step(ready, 0, { ...read, after });
			expect(result.write).toBeNull();
			expect(result.checkpoint.items[0].state).toEqual({
				status: 'recheck', reason: after.permissionRevision === first.permissionRevision ? 'source' : 'permissions',
			});
			const partial = confirm(result.checkpoint, 1);
			expect(partial.cursor).toBe(0);
			expect(partial.items[1].state.status).toBe('committed');
			expect(step(partial, 0, { type: 'recheck', current: after }).checkpoint).toBe(partial);
			expect(step(partial, 0, { type: 'retry' }).checkpoint).toBe(partial);
			const checked = step(partial, 0, { type: 'recheck', current: first }).checkpoint;
			expect(checked.items[0].state.status).toBe('lookup');
			expect(confirm(checked, 0).cursor).toBe(2);
		}
	});

	it('quarantines corrupt bytes and keeps the approved fallback without skipping the page', () => {
		const ready = step(start(), 0, miss).checkpoint;
		const failed = step(ready, 0, { ...read, bytes: new Uint8Array([97, 98, 100]) });
		expect(failed.write).toBeNull();
		expect(failed.checkpoint.items[0].state).toEqual({ status: 'quarantined', reason: 'integrity' });
		expect(failed.checkpoint.approval.approvedReadOnlyLocationId).toBe('retained-originals');
		expect(failed.checkpoint.cursor).toBe(0);
		expect(step(failed.checkpoint, 0, { type: 'retry' }).checkpoint).toBe(failed.checkpoint);
		expect(confirm(failed.checkpoint, 0)).toBe(failed.checkpoint);
	});

	it('keeps all conflicting target IDs unavailable to a missing sibling', () => {
		const receipt = receiptFor(start(), 0);
		const receipts = [receipt, { ...receipt, targetVersionId: 'staged-1' }, { ...receipt, key: 'outside' }];
		const preview = dryRunFileBatch(scope, [first, other], receipts);
		expect(preview.rows.map((row) => row.difference)).toEqual(['conflict', 'missing']);
		expect(preview.bindings).toHaveLength(3);
		expect(preview.bindings.every((binding) => binding.conflicted)).toBe(true);
		expect(dryRunFileBatch(scope, [first, other], [...receipts].reverse()).reportSha256).toBe(preview.reportSha256);
		const collisionOnly = dryRunFileBatch(scope, [first, other], [receipts[0], receipts[2]]);
		expect(collisionOnly.rows).toEqual(preview.rows);
		expect(collisionOnly.reportSha256).not.toBe(preview.reportSha256);
		const batch = approveFileBatch(preview, approvalFor(preview));
		expect(batch.items[0].state.status).toBe('quarantined');
		for (const targetVersionId of ['staged-0', 'staged-1']) {
			const { checkpoint } = step(batch, 1, {
				type: 'lookup', receipt: { ...receiptFor(batch, 1), targetVersionId },
			});
			expect(checkpoint.items[1].state).toEqual({ status: 'quarantined', reason: 'receipt-conflict' });
			expect(checkpoint.cursor).toBe(0);
		}
	});

	it('binds out-of-batch observations to the report and blocks reuse across resume', () => {
		const outside = receiptFor(start([other]), 0);
		const preview = dryRunFileBatch(scope, [first], [outside]);
		const empty = dryRunFileBatch(scope, [first]);
		expect(preview.rows).toEqual(empty.rows);
		expect(preview.reportSha256).not.toBe(empty.reportSha256);
		expect(() => approveFileBatch({ ...preview, bindings: [] }, approvalFor(preview))).toThrow();
		const batch = approveFileBatch(preview, approvalFor(preview));
		const resumed = setFileBatchPaused(setFileBatchPaused(batch, true), false);
		const blocked = confirm(resumed, 0);
		expect(blocked.items[0].state).toEqual({ status: 'quarantined', reason: 'receipt-conflict' });
		expect(blocked.cursor).toBe(0);
	});

	it('remembers a conflicted lookup even when the reply claims a sibling or malformed key', () => {
		const batch = start([first, other]);
		const sibling = receiptFor(batch, 1);
		for (const key of [sibling.key, '']) {
			const rejected = step(batch, 0, { type: 'lookup', receipt: { ...sibling, key } }).checkpoint;
			expect(rejected.items[0].state.status).toBe('quarantined');
			const blocked = confirm(rejected, 1);
			expect(blocked.items[1].state.status).toBe('quarantined');
			expect(blocked.cursor).toBe(0);
		}
	});

	it('fences a sibling key claimed by a misdirected receipt before or after its miss', () => {
		const initial = start([first, other]);
		for (const batch of [initial, step(initial, 1, miss).checkpoint]) {
			const receipt = receiptFor(batch, 1);
			const conflict = step(batch, 0, { type: 'lookup', receipt }).checkpoint;
			for (const event of [miss, { ...read, after: other }, {
				type: 'lookup', receipt: { ...receipt, targetVersionId: 'replacement' },
			}] as const) {
				const result = step(conflict, 1, event);
				expect(result.write).toBeNull();
				expect(result.checkpoint.cursor).toBe(0);
				expect(result.checkpoint.items[1].state).toStrictEqual({
					status: 'quarantined', reason: 'receipt-conflict',
				});
			}
		}
	});

	it('blocks missing, conflicting, misbound and reused target receipts', () => {
		const batch = start([first, other]);
		const receipt = receiptFor(batch, 0);
		const known = start([first], [receipt]);
		expect(step(known, 0, miss).checkpoint.items[0].state.status).toBe('quarantined');
		expect(confirm(known, 0).cursor).toBe(1);
		const duplicate = start([first], [receipt, { ...receipt, targetVersionId: 'another' }]);
		expect(duplicate.items[0].state.status).toBe('quarantined');
		for (const patch of [{ sha256: '0'.repeat(64) }, { key: batch.items[1].key },
			{ name: 'unrelated' }, { permissionRevision: 'wider' }, { targetVersionId: 'replaced' }]) {
			const failed = step(known, 0, { type: 'lookup', receipt: { ...receipt, ...patch } });
			expect(failed.checkpoint.items[0].state).toEqual({ status: 'quarantined', reason: 'receipt-conflict' });
			expect(failed.checkpoint.cursor).toBe(0);
		}
		const reused = step(confirm(batch, 0), 1, {
			type: 'lookup', receipt: { ...receipt, key: batch.items[1].key },
		});
		expect(reused.checkpoint.items[1].state.status).toBe('quarantined');
		const ambiguous = start([first, other], [receipt, { ...receipt, key: batch.items[1].key }]);
		expect(ambiguous.items.map((row) => row.difference)).toEqual(['conflict', 'conflict']);
	});
});
