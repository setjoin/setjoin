// @vitest-environment node
import { describe, expect, it } from 'vitest';
import {
	FILE_POST_CUTOVER_DELTA_POSTURE,
	planFileRecovery,
	replayFileDelta,
	startFilePostCutover,
	type FileChange,
	type FileDelta,
	type FilePostCutover,
} from './filePostCutoverDelta';

const scope = { runId: 'synthetic-1', fileId: 'file-1' };
const initial = { version: 1, name: 'plan.txt', contentId: 'draft', readers: ['a', 'b'] };
const add = { kind: 'add', version: 1, name: 'plan.txt', contentId: 'draft' } as const;
const edit = { kind: 'modify', baseVersion: 1, version: 2, contentId: 'revised' } as const;
const revoke = { kind: 'revoke', readerId: 'b' } as const;
const share = { kind: 'share', readerId: 'b' } as const;

function append(state: FilePostCutover, side: FileDelta['side'], change: FileChange) {
	return replayFileDelta(state, { ...scope, side, cursor: state[side].cursor + 1, change });
}

describe('H10 synthetic post-cutover replay', () => {
	it('keeps Stage 0 disabled by default with live verification pending', () => {
		expect(FILE_POST_CUTOVER_DELTA_POSTURE).toEqual({
			enabledByDefault: false,
			liveVerification: 'pending',
		});
		expect(Object.isFrozen(FILE_POST_CUTOVER_DELTA_POSTURE)).toBe(true);
	});

	it('rejects a scalar reader instead of granting access to each character', () => {
		const file = { ...initial };
		Reflect.set(file, 'readers', 'ab');
		expect(() => startFilePostCutover(scope, file)).toThrow('Invalid readers');
	});

	it('requires a pause and approval of the current pair before proposing a reverse add', () => {
		const empty = startFilePostCutover(scope, null);
		const added = append(empty, 'target', add);
		expect(planFileRecovery(added, false, added)).toEqual({ action: 'pause-target' });
		expect(planFileRecovery(added, true)).toEqual({ action: 'keep-branches' });
		expect(planFileRecovery(added, true, empty)).toEqual({ action: 'keep-branches' });
		const plan = planFileRecovery(added, true, added);
		if (plan.action !== 'reverse') throw new Error('Expected reverse add');
		expect(plan.expectedSourceVersion).toBeNull();
		expect(plan.file).toEqual({ ...initial, readers: [] });
		expect(added.source.head).toBeNull();
		expect(Object.isFrozen(plan)).toBe(true);
		expect(Object.isFrozen(plan.file)).toBe(true);
	});

	it('retains the edit and rename chain and invalidates approval on an ACL-only delta', () => {
		const edited = append(startFilePostCutover(scope, initial), 'target', edit);
		const renamed = append(edited, 'target', {
			kind: 'rename', baseVersion: 2, version: 3, name: 'final.txt',
		});
		expect(renamed.target.receipts[0].before).toEqual(initial);
		expect(renamed.target.receipts[1].before).toEqual({ ...initial, version: 2, contentId: 'revised' });
		expect(renamed.target.receipts[1].after).toBe(renamed.target.head);
		expect(planFileRecovery(renamed, true, renamed)).toEqual({
			action: 'reverse', expectedSourceVersion: 1,
			file: { ...initial, version: 3, contentId: 'revised', name: 'final.txt' },
		});
		const changed = append(renamed, 'source', { kind: 'revoke', readerId: 'unknown' });
		expect(planFileRecovery(changed, true, renamed)).toEqual({ action: 'keep-branches' });
		expect(changed.source.head).toEqual(initial);
	});

	it('keeps both edits even at identical version numbers and never overwrites the source', () => {
		const left = append(startFilePostCutover(scope, initial), 'source', edit);
		expect(planFileRecovery(left, true, left)).toEqual({ action: 'keep-branches' });
		const both = append(left, 'target', { ...edit, contentId: 'other' });
		expect(planFileRecovery(both, true, both)).toEqual({
			action: 'forward-repair', fix: 'merge-as-new-version',
		});
		expect(both.source.head).toEqual({ ...initial, version: 2, contentId: 'revised' });
		expect(both.target.head).toEqual({ ...initial, version: 2, contentId: 'other' });
		expect(planFileRecovery(append(left, 'target', edit), true)).toEqual({ action: 'aligned' });
	});

	it('preserves rejected inputs and still processes subsequent revocations', () => {
		let state = append(startFilePostCutover(scope, initial), 'target', edit);
		const rejected: readonly FileChange[] = [
			add, { ...edit, baseVersion: 2 }, { ...edit, version: 3 },
			{ kind: 'delete', baseVersion: 1, version: 4 },
		];
		for (const change of rejected) state = append(state, 'target', change);
		expect(state.target.receipts.slice(1).map(row => row.change)).toEqual(rejected);
		expect(state.target.receipts.slice(1).every(row =>
			row.outcome === 'conflict' && row.before === row.after)).toBe(true);
		expect(state.target.head).toEqual({ ...initial, version: 2, contentId: 'revised' });
		expect(planFileRecovery(state, true, state)).toEqual({
			action: 'forward-repair', fix: 'merge-as-new-version',
		});
		const revoked = append(state, 'target', revoke);
		expect(revoked.effectiveReaders).toEqual(['a']);
		expect(planFileRecovery(revoked, true, revoked)).toEqual({
			action: 'forward-repair', fix: 'remove-unconfirmed-readers',
		});
	});

	it('applies revocation before a late add or share on either side without hiding observed ACLs', () => {
		const empty = startFilePostCutover(scope, null);
		const denied = append(empty, 'source', revoke);
		const target = append(append(denied, 'target', add), 'target', share);
		const both = append(append(target, 'source', add), 'source', share);
		expect(both.source.head).toEqual({ ...initial, readers: ['b'] });
		expect(both.target.head).toEqual(both.source.head);
		expect(both.revoked).toEqual(['b']);
		expect(both.effectiveReaders).toEqual([]);
		expect(planFileRecovery(both, true, both)).toEqual({
			action: 'forward-repair', fix: 'remove-unconfirmed-readers',
		});
		const late = replayFileDelta(both, { ...scope, side: 'target', cursor: 1, change: add });
		expect(late).toBe(both);
	});

	it('requires matching grants and converges regardless of cross-stream delivery order', () => {
		const base = startFilePostCutover(scope, { ...initial, readers: ['a'] });
		const one = append(base, 'target', share);
		expect(one.effectiveReaders).toEqual(['a']);
		const shared = append(one, 'source', share);
		expect(shared.effectiveReaders).toEqual(['a', 'b']);
		const first = append(append(shared, 'target', revoke), 'source', share);
		const last = append(append(shared, 'source', share), 'target', revoke);
		expect(first).toEqual(last);
		expect(first.effectiveReaders).toEqual(['a']);
		expect(append(first, 'target', share).effectiveReaders).toEqual(['a']);
	});

	it('distinguishes a missing file from a tombstone and blocks resurrection', () => {
		const empty = startFilePostCutover(scope, null);
		const deleted = append(empty, 'source', { kind: 'delete', baseVersion: null, version: 2 });
		const late = append(append(deleted, 'source', add), 'source', share);
		expect(late.source.head).toEqual({ deleted: true, version: 2 });
		expect(late.target.head).toBeNull();
		expect(late.source.receipts.map(row => row.outcome)).toEqual(['recorded', 'tombstoned', 'tombstoned']);
		expect(planFileRecovery(late, true, late)).toEqual({
			action: 'forward-repair', fix: 'review-deletion',
		});
		expect(append(late, 'source', revoke).revoked).toEqual(['b']);
	});

	it('preserves evidence on both sides of a delete versus edit conflict', () => {
		const edited = append(startFilePostCutover(scope, initial), 'source', edit);
		const deleted = append(edited, 'target', { kind: 'delete', baseVersion: 1, version: 2 });
		expect(deleted.target.receipts[0].before).toEqual(initial);
		expect(deleted.target.head).toEqual({ deleted: true, version: 2 });
		expect(deleted.source.head).toEqual(edited.source.head);
		expect(deleted.effectiveReaders).toEqual([]);
		expect(planFileRecovery(deleted, true, deleted)).toEqual({
			action: 'forward-repair', fix: 'review-deletion',
		});
	});

	it('rejects cursor gaps, collisions, and scope drift without moving either checkpoint', () => {
		const base = startFilePostCutover(scope, initial);
		const delta: FileDelta = { ...scope, side: 'source', cursor: 1, change: edit };
		const state = append(replayFileDelta(base, delta), 'source', revoke);
		expect(replayFileDelta(state, delta)).toBe(state);
		for (const cursor of [-1, 0, 1.5, 4, NaN, Number.MAX_SAFE_INTEGER + 1]) {
			expect(() => replayFileDelta(state, { ...delta, cursor })).toThrow(RangeError);
		}
		expect(() => replayFileDelta(state, { ...delta, change: share })).toThrow('Cursor reused');
		expect(() => replayFileDelta(state, { ...delta, runId: 'other' })).toThrow('Wrong stream');
		expect(() => replayFileDelta(state, { ...delta, fileId: 'other' })).toThrow('Wrong stream');
		expect(state.source.cursor).toBe(2);
		expect(state.target.cursor).toBe(0);
		expect(state.effectiveReaders).toEqual(['a']);
	});

	it('rejects invalid identifiers, names and revision numbers', () => {
		const state = startFilePostCutover(scope, null);
		expect(() => append(state, 'source', { ...share, readerId: ' ' })).toThrow(TypeError);
		expect(() => append(state, 'target', { ...add, name: '../file' })).toThrow(TypeError);
		expect(() => append(state, 'target', { ...edit, version: Infinity })).toThrow(RangeError);
		expect(() => append(state, 'source', { ...edit, baseVersion: -1 })).toThrow(RangeError);
	});

	it('detaches and freezes nested evidence without freezing caller data', () => {
		const readers = ['b', 'a', 'b'];
		const change = { ...revoke, readerId: 'b' };
		const state = append(startFilePostCutover(scope, { ...initial, readers }), 'target', change);
		readers.length = 0;
		change.readerId = 'a';
		const receipt = state.target.receipts[0];
		expect(receipt.change).toEqual(revoke);
		expect(receipt.before).toEqual(initial);
		expect(state.effectiveReaders).toEqual(['a']);
		for (const value of [state, state.source, state.target, state.target.receipts, receipt,
			receipt.change, receipt.before, receipt.after, state.baseline?.readers, state.revoked,
			state.effectiveReaders]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});
