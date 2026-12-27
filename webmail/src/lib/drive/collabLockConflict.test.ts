import { describe, expect, it } from 'vitest';
import {
	planCollabOpen,
	planCollabSave,
	type CollabLock,
	type CollabOpenRequest,
	type CollabSnapshot,
} from './collabLockConflict';

const scope = { spaceId: 7, nodeId: 12, branchId: null, userId: 4, sessionId: 'desk-a' };
const open: CollabOpenRequest = { ...scope, baseVersionId: 40, app: 'word', editor: 'desktop' };
const lock: CollabLock = {
	holderId: 4, sessionId: 'desk-a', mode: 'hard', expiresAtMs: 200, fenceGeneration: 5, revoked: false,
};
const current: CollabSnapshot = {
	...scope, name: 'Plan.DOCX', fileFamily: 'word', headVersionId: 40,
	access: 'edit', allowedEditors: ['desktop', 'cloud'], canCompare: true, canSaveAs: true,
	nowMs: 100, lock,
};
const session = { ...open, fenceGeneration: 5 };
const save = { kind: 'save', draftId: 'draft-a' } as const;
const copy = { kind: 'save-as', draftId: save.draftId, name: 'Plan B.docx', siblingNames: [] } as const;

describe('collaborative edit preflight', () => {
	it('binds the selected editor, actor, ref and confirmed version to the lease', () => {
		const result = planCollabOpen(open, current);
		expect(result).toEqual({ kind: 'ready', session });
		if (result.kind !== 'ready') throw new Error('Expected a confirmed checkout');
		expect(Object.isFrozen(result.session)).toBe(true);
		const renewed = { ...current, nowMs: 201, lock: { ...lock, expiresAtMs: 300 } };
		expect(planCollabSave(result.session, renewed, save)).toMatchObject({
			kind: 'append-version',
			draft: { draftId: save.draftId, history: { source: session, headVersionId: 40, conflict: null } },
		});
	});

	it('checks the observed file family and format for cloud opens too', () => {
		for (const [app, name] of [['sheet', 'Budget.xlsx'], ['presentation', 'Pitch.pptx']] as const) {
			const request = { ...open, editor: 'cloud' as const, app };
			const file = { ...current, fileFamily: app, name };
			expect(planCollabOpen(request, file)).toMatchObject({ kind: 'ready', session: request });
			expect(planCollabOpen(open, file)).toMatchObject({ reason: 'app-mismatch' });
			expect(planCollabOpen(request, { ...file, name: 'Pitch.docx' })).toMatchObject({ reason: 'app-mismatch' });
		}
	});

	it('does not open an obsolete version or silently rebase it', () => {
		expect(planCollabOpen(open, { ...current, headVersionId: 41, lock: null })).toEqual({
			kind: 'blocked', reason: 'version-changed', actions: ['open-latest'],
		});
	});

	it('requires a confirmed acquisition or reclamation, including at exact expiry', () => {
		expect(planCollabOpen(open, { ...current, lock: null })).toEqual({
			kind: 'pending', lock: { kind: 'free' }, actions: ['acquire'],
		});
		const foreign = { ...lock, sessionId: 'cloud-b' };
		expect(planCollabOpen(open, { ...current, lock: foreign, nowMs: 199 })).toEqual({
			kind: 'pending', actions: ['wait'],
			lock: { kind: 'occupied', holder: 'other-session', mode: 'hard', expiresAtMs: 200 },
		});
		expect(planCollabOpen(open, { ...current, lock: foreign, nowMs: 200 })).toEqual({
			kind: 'pending', actions: ['reclaim'], lock: { kind: 'expired' },
		});
		expect(planCollabOpen(open, { ...current, lock: { ...foreign, revoked: true } })).toEqual({
			kind: 'pending', actions: ['reclaim'], lock: { kind: 'released' },
		});
	});
});

describe('fresh authority on every operation', () => {
	const refusals: [Partial<CollabSnapshot>, string][] = [
		[{ access: 'revoked', headVersionId: 41 }, 'revoked'],
		[{ access: 'view' }, 'read-only'],
		[{ allowedEditors: ['cloud'] }, 'editor-denied'],
		[{ name: 'Plan.xlsx' }, 'app-mismatch'],
		[{ lock: { ...lock, revoked: true } }, 'lock-revoked'],
		[{ spaceId: 8 }, 'scope-changed'],
		[{ nodeId: 13 }, 'scope-changed'],
		[{ branchId: 11 }, 'scope-changed'],
		[{ userId: 5 }, 'scope-changed'],
		[{ sessionId: 'desk-b' }, 'scope-changed'],
		[{ headVersionId: Number.MAX_SAFE_INTEGER + 1 }, 'invalid'],
		[{ nowMs: Number.NaN }, 'invalid'],
		[{ lock: { ...lock, expiresAtMs: Infinity } }, 'invalid'],
		[{ lock: { ...lock, fenceGeneration: 0 } }, 'invalid'],
		[{ lock: { ...lock, sessionId: 'bad\nid' } }, 'invalid'],
	];
	it.each(refusals)('blocks open, append and copy for %o (%s)', (change, reason) => {
		const state = { ...current, ...change };
		for (const result of [
			planCollabOpen(open, state), planCollabSave(session, state, save), planCollabSave(session, state, copy),
		]) {
			expect(result).toMatchObject({ kind: 'blocked', reason });
			expect(result).not.toHaveProperty('draft');
			expect(result).not.toHaveProperty('session');
			expect(result).not.toHaveProperty('lock');
		}
	});

	it('rejects malformed draft references and base versions', () => {
		expect(planCollabSave(session, current, { ...save, draftId: 'bad\u007fid' })).toMatchObject({ kind: 'blocked' });
		expect(planCollabOpen({ ...open, baseVersionId: 0 }, current)).toMatchObject({ kind: 'blocked' });
	});
});

describe('preserving edits across concurrent saves', () => {
	it('keeps both version references and the desktop draft when the cloud head advances', () => {
		const cloud = { ...lock, sessionId: 'cloud-b', mode: 'soft' as const, fenceGeneration: 6 };
		const changed = { ...current, headVersionId: 41, lock: cloud };
		const result = planCollabSave(session, changed, save);
		expect(result).toMatchObject({
			kind: 'preserve', reason: 'version-changed', actions: ['compare', 'save-as', 'open-latest'],
			draft: { draftId: 'draft-a', history: {
				source: session, headVersionId: 41, observedAtMs: 100, conflict: 'version-changed',
				lock: { kind: 'occupied', holder: 'other-session', mode: 'soft' },
			} },
		});
		if (result.kind !== 'preserve') throw new Error('Expected a preserved draft');
		const savedAs = planCollabSave(session, changed, copy);
		expect(savedAs).toMatchObject({ kind: 'create-only', name: copy.name, draft: result.draft });
		for (const value of [result, result.actions, result.draft, result.draft.history,
			result.draft.history.source, result.draft.history.lock, savedAs]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		expect(Object.isFrozen(cloud)).toBe(false);
		expect(changed.headVersionId).toBe(41);
	});

	it('preserves a stale base even with a current lock and never infers permission to copy or compare', () => {
		const restricted = { ...current, headVersionId: 41, canSaveAs: false, canCompare: false };
		expect(planCollabSave(session, restricted, save)).toMatchObject({
			kind: 'preserve', reason: 'version-changed', actions: ['open-latest'],
		});
		expect(planCollabSave(session, restricted, copy)).toMatchObject({
			kind: 'preserve', reason: 'copy-denied', actions: ['request-access'],
		});
	});

	it('does not transfer a checkout between sessions or users, even at the same head', () => {
		for (const foreign of [{ ...lock, sessionId: 'desk-b' }, { ...lock, holderId: 9 }]) {
			expect(planCollabSave(session, { ...current, lock: foreign }, save)).toMatchObject({
				kind: 'preserve', reason: 'occupied', actions: ['compare', 'save-as', 'wait'],
			});
		}
	});

	it('requires a new open after loss, expiry or reacquisition by the same session', () => {
		expect(planCollabSave(session, { ...current, lock: null }, save)).toMatchObject({
			kind: 'preserve', reason: 'free', actions: ['compare', 'save-as', 'reopen'],
		});
		expect(planCollabSave(session, { ...current, nowMs: 200 }, save)).toMatchObject({
			kind: 'preserve', reason: 'expired', actions: ['compare', 'save-as', 'reclaim'],
		});
		const reacquired = { ...current, lock: { ...lock, fenceGeneration: 6 } };
		expect(planCollabSave(session, reacquired, save)).toMatchObject({ kind: 'preserve', reason: 'lock-replaced' });
		expect(planCollabOpen(open, reacquired)).toMatchObject({ kind: 'ready', session: { fenceGeneration: 6 } });
	});

	it('never turns an explicit Save As into an append, even for a clean base', () => {
		expect(planCollabSave(session, current, copy)).toMatchObject({ kind: 'create-only', name: copy.name });
		for (const name of ['plan.docx', 'PLAN B.DOCX', 'Café.docx']) {
			const attempt = { ...copy, name, siblingNames: ['Plan B.docx', 'Cafe\u0301.docx'] };
			expect(planCollabSave(session, current, attempt)).toMatchObject({
				kind: 'preserve', reason: 'name-taken', actions: ['compare', 'choose-name'],
			});
		}
	});

	it.each(['../Plan.docx', 'A\\B.docx', 'CON.docx', 'a\u0000b.docx', '~$Plan.docx', 'Plan.xlsx'])(
		'refuses unsafe or incompatible copy name %s', (name) => {
			expect(planCollabSave(session, current, { ...copy, name })).toMatchObject({
				kind: 'preserve', reason: 'invalid-name', draft: { draftId: 'draft-a' },
			});
		},
	);
});
