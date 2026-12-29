// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	cancelFileBatch,
	cutoverFileBatch,
	fileBatchWriteVerdict,
	freezeFileBatch,
	rollbackFileBatch,
	type FileBatchPlan,
	type FileBatchState,
	type FileSnapshot,
	type FinalFileReview,
	type FreezeEvidence,
} from './fileBatchFreezeCutover';

const key = { batchId: 'batch-2024-06-15', freezeId: 'window-2' } as const;
const retained = { fileId: 'archive', approvedReadOnlyLocation: 'vault-1' };
const plan: FileBatchPlan = {
	...key, fileCutoverApproved: true, syntheticSource: true, isolatedTarget: true,
	approvedFileIds: ['notes', 'report'], retained: [retained],
};
const proof: FreezeEvidence = {
	...key, sourceReadOnly: true, targetReadOnly: true,
	oldClientWrite: false, offlineReplay: false, browserWrite: false,
};
const notes: FileSnapshot = {
	fileId: 'notes', contentDigest: '0'.repeat(64), historyDigest: 'a'.repeat(64),
	grants: ['admin:edit', 'team:read'],
};
const report: FileSnapshot = {
	fileId: 'report', contentDigest: 'b'.repeat(64), historyDigest: 'c'.repeat(64),
	grants: ['admin:edit'],
};
const review: FinalFileReview = {
	freeze: proof, scan: 'delta', deltaReliable: true, complete: true,
	source: { ...key, revision: 's7', files: [notes, report] },
	target: { ...key, revision: 't3', files: [report, { ...notes, grants: ['team:read', 'admin:edit'] }] },
};
const checkpoint = { ...key, sourceRevision: 's7', targetRevision: 't3' };
const fenced = { ...checkpoint, bothReadOnly: true };
const sourceWrite = { ...key, fileId: 'notes', side: 'source' } as const;
const targetWrite = { ...sourceWrite, side: 'target' } as const;

function freeze(): FileBatchState {
	return freezeFileBatch(plan, proof);
}

function cutover() {
	const result = cutoverFileBatch(freeze(), review);
	if (result.phase !== 'cut-over') throw new Error('Expected a clean cutover');
	return result;
}

describe('H08 synthetic file batch freeze', () => {
	it('requires file-specific approval, synthetic input and an isolated target', () => {
		for (const change of [
			{ fileCutoverApproved: false }, { syntheticSource: false }, { isolatedTarget: false },
		]) {
			const blocked = freezeFileBatch({ ...plan, ...change }, proof);
			expect(blocked).toMatchObject({ phase: 'blocked', authority: 'source', writer: 'source' });
			expect(fileBatchWriteVerdict(blocked, sourceWrite)).toBe('reject');
			expect(fileBatchWriteVerdict(blocked, targetWrite)).toBe('reject');
			expect(cutoverFileBatch(blocked, review)).toBe(blocked);
			expect(cancelFileBatch(blocked)).toBe(blocked);
			expect(rollbackFileBatch(blocked, fenced)).toBe(blocked);
		}
	});

	it('rejects empty, duplicate or overlapping selections and unplaced retained files', () => {
		for (const change of [
			{ batchId: ' ' }, { freezeId: '' }, { approvedFileIds: [] },
			{ approvedFileIds: ['notes', 'notes'] }, { approvedFileIds: ['archive'] },
			{ retained: [{ ...retained, approvedReadOnlyLocation: '' }] },
		]) {
			expect(freezeFileBatch({ ...plan, ...change }, proof))
				.toMatchObject({ phase: 'blocked', reason: 'invalid-scope' });
		}
	});

	it('rejects a scalar file selection instead of approving its individual characters', () => {
		const input = { ...plan };
		Reflect.set(input, 'approvedFileIds', 'ab');
		expect(freezeFileBatch(input, proof)).toMatchObject({ phase: 'blocked', reason: 'invalid-scope' });
	});

	it('rejects a null write side throughout the read-only window', () => {
		const request = { ...sourceWrite };
		Reflect.set(request, 'side', null);
		for (const state of [freeze(), cutoverFileBatch(freeze(), { ...review, complete: false }),
			freezeFileBatch(plan, { ...proof, browserWrite: true })]) {
			expect(state.writer).toBeNull();
			expect(fileBatchWriteVerdict(state, request)).toBe('reject');
		}
	});

	it('checks both read-only fences and the exact freeze attempt again at handoff', () => {
		for (const evidence of [
			null, { ...proof, batchId: 'other' }, { ...proof, freezeId: 'window-1' },
			{ ...proof, sourceReadOnly: false }, { ...proof, targetReadOnly: false },
		]) {
			expect(freezeFileBatch(plan, evidence)).toMatchObject({ phase: 'blocked', reason: 'freeze-unconfirmed' });
			expect(cutoverFileBatch(freeze(), { ...review, freeze: evidence }))
				.toMatchObject({ phase: 'paused', reason: 'freeze-unconfirmed', writer: null });
		}
	});

	it('snapshots scope without freezing the input and holds both writers', () => {
		const ids = [...plan.approvedFileIds];
		const row = { ...retained };
		const state = freezeFileBatch({ ...plan, approvedFileIds: ids, retained: [row] }, proof);
		if (state.phase !== 'frozen') throw new Error('Expected a frozen window');
		ids.pop();
		row.approvedReadOnlyLocation = 'changed';
		expect(state.scope).toEqual({ ...key, approvedFileIds: plan.approvedFileIds, retained: [retained] });
		for (const value of [state, state.scope, state.scope.approvedFileIds, state.scope.retained, state.scope.retained[0]]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(state.authority).toBe('source');
		expect(fileBatchWriteVerdict(state, sourceWrite)).toBe('reject');
		expect(fileBatchWriteVerdict(state, targetWrite)).toBe('reject');
		expect(rollbackFileBatch(state, fenced)).toBe(state);
		expect(cancelFileBatch(state)).toEqual({
			phase: 'cancelled', scope: state.scope, authority: 'source', writer: 'source',
		});
	});

	it('pauses for old clients, offline replay and browser writes even with matching files', () => {
		for (const [field, reason] of [
			['oldClientWrite', 'old-client-write'], ['offlineReplay', 'offline-replay'], ['browserWrite', 'browser-write'],
		] as const) {
			const evidence = { ...proof, [field]: true };
			for (const state of [freezeFileBatch(plan, evidence), cutoverFileBatch(freeze(), { ...review, freeze: evidence })]) {
				expect(state).toMatchObject({ phase: 'paused', reason, authority: 'source', writer: null });
				expect(cutoverFileBatch(state, review)).toBe(state);
				expect(cancelFileBatch(state).phase).toBe('cancelled');
			}
		}
	});
});

describe('H08 final inventory and sole writer', () => {
	it('requires a complete full scan once a delta is unreliable or incomplete', () => {
		for (const change of [{ deltaReliable: false }, { complete: false }]) {
			const waiting = cutoverFileBatch(freeze(), { ...review, ...change });
			expect(waiting).toMatchObject({ phase: 'full-scan-required', writer: null });
			expect(cutoverFileBatch(waiting, review).phase).toBe('full-scan-required');
			const full = { ...review, scan: 'full', deltaReliable: false } as const;
			expect(cutoverFileBatch(waiting, { ...full, complete: false }).phase).toBe('full-scan-required');
			expect(cutoverFileBatch(waiting, full).phase).toBe('cut-over');
		}
	});

	it('blocks stale, partial, duplicate, extra and malformed evidence on either side', () => {
		for (const side of ['source', 'target'] as const) {
			for (const change of [
				{ batchId: 'prior' }, { freezeId: 'prior' }, { revision: '' },
				{ files: [notes] }, { files: [notes, notes] }, { files: [notes, report, notes] },
				{ files: [notes, { ...report, fileId: 'archive' }] },
				{ files: [notes, { ...report, contentDigest: '' }] },
				{ files: [notes, { ...report, grants: ['admin:edit', 'admin:edit'] }] },
			]) {
				const result = cutoverFileBatch(freeze(), { ...review, [side]: { ...review[side], ...change } });
				expect(result).toMatchObject({ phase: 'paused', reason: 'invalid-manifest', writer: null });
			}
		}
	});

	it('pauses on missing grants or manifest evidence without publishing a checkpoint', () => {
		for (const side of ['source', 'target'] as const) {
			const malformed = { ...report };
			Reflect.set(malformed, 'grants', null);
			for (const evidence of [null, { ...review[side], files: null },
				{ ...review[side], files: [notes, malformed] }]) {
				const result = cutoverFileBatch(freeze(), { ...review, [side]: evidence });
				expect(result).toMatchObject({ phase: 'paused', reason: 'invalid-manifest', writer: null });
				expect(result).not.toHaveProperty('checkpoint');
			}
		}
	});

	it('holds the entire batch when only the last file differs, even on a full scan', () => {
		for (const [change, reason] of [
			[{ contentDigest: notes.contentDigest }, 'content'],
			[{ historyDigest: notes.historyDigest }, 'versions'],
			[{ grants: [] }, 'permissions'],
			[{ grants: ['team:edit'] }, 'expanded-permissions'],
		] as const) {
			const target = { ...review.target, files: [notes, { ...report, ...change }] };
			const state = cutoverFileBatch(freeze(), { ...review, scan: 'full', target });
			expect(state).toMatchObject({ phase: 'paused', reason, fileId: 'report', writer: null });
			expect(fileBatchWriteVerdict(state, targetWrite)).toBe('reject');
			expect(state).not.toHaveProperty('checkpoint');
		}
	});

	it('returns authority to the source on cancellation and ignores delayed results', () => {
		for (const state of [freeze(), cutoverFileBatch(freeze(), { ...review, deltaReliable: false })]) {
			const cancelled = cancelFileBatch(state);
			expect(cancelled).toMatchObject({ phase: 'cancelled', authority: 'source', writer: 'source' });
			expect(fileBatchWriteVerdict(cancelled, sourceWrite)).toBe('allow');
			expect(fileBatchWriteVerdict(cancelled, targetWrite)).toBe('reject');
			expect(cutoverFileBatch(cancelled, review)).toBe(cancelled);
		}
	});

	it('accepts reordered files and grants, then rejects source, stale and out-of-scope writes', () => {
		const state = cutover();
		expect(state).toMatchObject({ authority: 'target', writer: 'target', checkpoint });
		expect(Object.isFrozen(state)).toBe(true);
		expect(Object.isFrozen(state.checkpoint)).toBe(true);
		expect(fileBatchWriteVerdict(state, targetWrite)).toBe('allow');
		for (const request of [
			sourceWrite, { ...targetWrite, batchId: 'previous' }, { ...targetWrite, freezeId: 'window-1' },
			{ ...targetWrite, fileId: 'archive' }, { ...targetWrite, fileId: 'unknown' },
		]) expect(fileBatchWriteVerdict(state, request)).toBe('reject');
		expect(cancelFileBatch(state)).toBe(state);
		expect(cutoverFileBatch(state, review)).toBe(state);
	});
});

describe('H08 rollback checkpoint', () => {
	it('requires fenced unchanged revisions and preserves the checkpoint after handback', () => {
		const state = rollbackFileBatch(cutover(), fenced);
		expect(state).toMatchObject({ phase: 'rolled-back', authority: 'source', writer: 'source', checkpoint });
		expect(fileBatchWriteVerdict(state, sourceWrite)).toBe('allow');
		expect(fileBatchWriteVerdict(state, targetWrite)).toBe('reject');
		expect(cutoverFileBatch(state, review)).toBe(state);
	});

	it('keeps target authority and requires reconciliation instead of losing later writes', () => {
		for (const current of [
			null, { ...fenced, bothReadOnly: false }, { ...fenced, batchId: 'other' },
			{ ...fenced, freezeId: 'old' }, { ...fenced, sourceRevision: 's8' }, { ...fenced, targetRevision: 't4' },
		]) {
			const state = rollbackFileBatch(cutover(), current);
			expect(state).toMatchObject({
				phase: 'cut-over', authority: 'target', writer: 'target', reason: 'reconciliation-required', checkpoint,
			});
			expect(rollbackFileBatch(state, fenced)).toBe(state);
			expect(fileBatchWriteVerdict(state, sourceWrite)).toBe('reject');
		}
	});
});
