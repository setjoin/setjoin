import { describe, expect, it } from 'vitest';
import { compareConflict, conflictIntent, type ConflictSnapshot } from './comparison';

const file = { id: 17, name: 'Proposal', headVersionId: 30 };
const branch = {
	id: 8, name: 'Revision', status: 'open', headVersionId: 21,
	forkedFromVersionId: 10, ffEligible: false
} as const;
const main = { id: 30, branchId: null, size: 150, createdAt: '2026-01-02T11:00:00Z' };
const edit = { id: 21, branchId: 8, size: 200, createdAt: '2026-01-02T12:00:00Z' };
const snapshot = { file, branch, versions: [edit, main] } satisfies ConflictSnapshot;
const refs = { nodeId: 17, branchId: 8, baseVersionId: 10, mainVersionId: 30, branchVersionId: 21 };

describe('conflict comparison', () => {
	it('keeps both heads independent of save order, list order and version numbering', () => {
		for (const versions of [
			[edit, main],
			[main, { ...edit, createdAt: '2026-01-01T10:00:00Z' }],
			[main, { ...edit, createdAt: main.createdAt }]
		]) {
			const result = compareConflict({ ...snapshot, versions });
			expect(result).toMatchObject({ kind: 'ready', refs, canFastForward: false });
			expect(conflictIntent(result, 'ff')).toBeNull();
			expect(conflictIntent(result, 'keep_both')).toEqual({ ...refs, kind: 'resolve', verb: 'keep_both' });
			expect(conflictIntent(result, 'explicit_resolution')).toEqual({ ...refs, kind: 'review' });
		}
	});

	it('only offers fast-forward with the matching fork and server eligibility', () => {
		const result = compareConflict({
			...snapshot,
			branch: { ...branch, status: 'review', forkedFromVersionId: 30, ffEligible: true }
		});
		expect(conflictIntent(result, 'ff')).toEqual({
			...refs, baseVersionId: 30, kind: 'resolve', verb: 'ff'
		});
		expect(conflictIntent(result, undefined)).toBeNull();
	});

	it('rejects implicit, destructive and unknown choices without a fallback', () => {
		const result = compareConflict(snapshot);
		for (const choice of [undefined, null, '', 'last_writer_wins', 'latest', 'adopt', 'discard', { verb: 'ff' }]) {
			expect(conflictIntent(result, choice)).toBeNull();
		}
	});

	it('blocks closed branches even when a stale eligibility flag is present', () => {
		for (const status of ['merged', 'discarded'] as const) {
			const result = compareConflict({ ...snapshot, branch: { ...branch, status, ffEligible: true } });
			expect(result.kind).toBe('closed');
			expect(conflictIntent(result, 'keep_both')).toBeNull();
		}
	});

	it('fails closed on ambiguous, stale, missing or unrelated heads', () => {
		const invalid: ConflictSnapshot[] = [
			{ ...snapshot, branch: { ...branch, ffEligible: true } },
			{ ...snapshot, branch: { ...branch, forkedFromVersionId: 30 } },
			{ ...snapshot, branch: { ...branch, forkedFromVersionId: 0 } },
			{ ...snapshot, file: { ...file, id: Number.MAX_SAFE_INTEGER + 1 } },
			{ ...snapshot, file: { ...file, headVersionId: edit.id } },
			{ ...snapshot, file: { id: 17, name: file.name } },
			{ ...snapshot, versions: [main] },
			{ ...snapshot, versions: [edit] },
			{ ...snapshot, versions: [main, edit, edit] },
			{ ...snapshot, versions: [main, { ...edit, branchId: 9 }] }
		];
		for (const input of invalid) {
			const result = compareConflict(input);
			expect(result.kind).toBe('unavailable');
			for (const choice of ['ff', 'keep_both', 'explicit_resolution']) {
				expect(conflictIntent(result, choice)).toBeNull();
			}
		}
	});
});
