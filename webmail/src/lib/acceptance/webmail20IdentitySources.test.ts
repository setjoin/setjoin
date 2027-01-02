import { describe, expect, it } from 'vitest';
import {
	assessDisposition, auditScope, bulkReview, decisionFailed, editOpinion, identityList,
	identityStage0, receiveIdentity, retirementConfirmed, retirementReview, retryIdentityRead,
	selectIdentity, sourceEditor, sourcePlanReview, transitionInput, transitionReview,
	type Conflict, type Preview
} from './webmail20IdentitySources';

const alex = {
	section: 'people', userId: 'p1', displayName: 'Alex', sourceKey: 'east',
	upn: 'alex@east.test', email: 'alex@example.test',
	subjectFingerprint: 'a'.repeat(128), purposes: ['authentication', 'lifecycle']
} as const;
const bo = {
	...alex, userId: 'p2', displayName: 'Bo', sourceKey: 'west',
	upn: 'bo@west.test', email: 'bo@example.test', subjectFingerprint: 'b'.repeat(128)
} as const;
const directory = { complete: true, people: [alex, bo] } as const;
const textFalse = 'false' as unknown as boolean;
const first: Conflict = {
	section: 'conflicts', id: 'c1', sourceKey: 'east', candidateId: alex.userId,
	upn: alex.upn, email: alex.email, explanation: 'Review Alex', evidenceDigest: 'a'.repeat(64),
	state: 'pending', generation: '9007199254740993', allowedDecisions: ['link', 'create', 'reject', 'defer']
};
const second: Conflict = {
	...first, id: 'c2', candidateId: bo.userId, sourceKey: 'west', upn: bo.upn, email: bo.email,
	explanation: 'Review Bo', evidenceDigest: 'b'.repeat(64)
};

function investigate(conflict: Conflict) {
	const request = selectIdentity('conflicts', conflict.id);
	return editOpinion(receiveIdentity(request, request, conflict), 'Checked directory evidence');
}

describe('W20 T43 selection, evidence and disposition', () => {
	it('leaves all rollout switches off even when the synthetic review succeeds', () => {
		expect(assessDisposition(investigate(first), 'reject', true, directory)).toBe('reviewed');
		expect(identityStage0).toEqual({
			masterEnabled: false, normalizedReadsEnabled: false, transitionsEnabled: false
		});
		expect(Object.isFrozen(identityStage0)).toBe(true);
	});

	it('fences person details across switches, back navigation and late errors', () => {
		const a = selectIdentity('people', alex.userId);
		const b = selectIdentity('people', bo.userId);
		expect(receiveIdentity(b, a, alex)).toBe(b);
		const current = receiveIdentity(b, b, bo);
		expect(current).toMatchObject({ id: 'p2', detail: bo, status: 'ready' });
		expect(receiveIdentity(current, a, 'missing')).toBe(current);
		const back = selectIdentity('people', alex.userId);
		expect(receiveIdentity(back, a, alex)).toBe(back);
		const { detail } = receiveIdentity(back, back, alex);
		if (detail?.section !== 'people') throw new Error('Expected Alex detail');
		expect(detail.subjectFingerprint).toBe(alex.subjectFingerprint);
		expect(detail.purposes).toEqual(alex.purposes);
		expect(detail.purposes).not.toBe(alex.purposes);
		expect(Object.isFrozen(detail.purposes)).toBe(true);
	});

	it('does not carry evidence, failure or opinion to another conflict or a new visit', () => {
		const a = selectIdentity('conflicts', first.id);
		const submitted = editOpinion(receiveIdentity(a, a, first), 'Alex only');
		const b = selectIdentity('conflicts', second.id);
		expect(assessDisposition(b, 'defer', true, directory)).toBe('unconfirmed');
		expect(editOpinion(b, 'too early')).toBe(b);
		const current = receiveIdentity(b, b, second);
		expect(current).toMatchObject({ id: 'c2', detail: second, opinion: '' });
		expect(receiveIdentity(current, a, first)).toBe(current);
		expect(decisionFailed(current, submitted, 'late')).toBe(current);
		const back = selectIdentity('conflicts', first.id);
		expect(receiveIdentity(back, a, first)).toBe(back);
		expect(receiveIdentity(back, back, first)).toMatchObject({ detail: first, opinion: '' });
	});

	it('retains a list destination for missing details and retries only the current read', () => {
		const a = selectIdentity('people', alex.userId);
		expect(receiveIdentity(a, a, 'missing')).toMatchObject({ status: 'missing', section: 'people' });
		const b = selectIdentity('conflicts', second.id);
		expect(receiveIdentity(b, b, first)).toMatchObject({ status: 'unavailable', detail: null });
		expect(receiveIdentity(b, b, bo).detail).toBeNull();
		const retry = retryIdentityRead(receiveIdentity(b, b, 'unavailable'));
		expect(receiveIdentity(retry, b, 'missing')).toBe(retry);
		expect(receiveIdentity(retry, retry, second).status).toBe('ready');
	});

	it('rejects incomplete purposes and decisions before accepting identity details', () => {
		const request = selectIdentity('people', alex.userId);
		expect(receiveIdentity(request, request, { ...alex, purposes: new Array<string>(1) }).status)
			.toBe('unavailable');
		const allowedDecisions = [...first.allowedDecisions];
		allowedDecisions.length += 1;
		const review = investigate({ ...first, allowedDecisions });
		expect(assessDisposition(review, 'reject', true, directory)).toBe('unconfirmed');
	});

	it('preserves the failed decision through an unavailable recheck and checks allowed actions anew', () => {
		const review = investigate(first);
		const failed = decisionFailed(review, review, 'generation changed');
		const retry = retryIdentityRead(failed);
		const unavailable = receiveIdentity(retry, retry, 'unavailable');
		for (const state of [failed, retry, unavailable]) {
			expect(state).toMatchObject({
				detail: first, opinion: review.opinion, failure: 'generation changed'
			});
			expect(assessDisposition(state, 'reject', true, directory)).toBe('unconfirmed');
		}
		const read = retryIdentityRead(unavailable);
		const refreshed = receiveIdentity(read, read, { ...first, allowedDecisions: ['defer'] });
		expect(assessDisposition(refreshed, 'reject', true, directory)).toBe('unconfirmed');
		expect(assessDisposition(refreshed, 'defer', true, directory)).toBe('reviewed');
		const closed = receiveIdentity(read, read, { ...first, state: 'decided' });
		expect(assessDisposition(closed, 'reject', true, directory)).toBe('unconfirmed');
		expect(receiveIdentity(read, read, { ...first, evidenceDigest: 'new' }).opinion).toBe('');
	});

	it('requires explicit approval of this exact review and candidate even with matching identifiers', () => {
		const review = investigate(first);
		const approval = { review, personId: alex.userId, approved: true };
		expect(assessDisposition(review, 'link', true, directory, approval)).toBe('reviewed');
		expect(assessDisposition(review, 'link', textFalse, directory, approval)).toBe('read-only');
		expect(assessDisposition(review, 'link', true, { ...directory, complete: textFalse }, approval))
			.toBe('incomplete-directory');
		const people = [alex];
		people.length = 2;
		expect(assessDisposition(review, 'link', true, { complete: true, people }, approval))
			.toBe('incomplete-directory');
		expect(transitionInput(people, alex.userId, 'Move Alex')).toBeNull();
		for (const invalid of [
			undefined, { ...approval, approved: false }, { ...approval, personId: bo.userId },
			{ ...approval, review: investigate(second) }, { ...approval, review: investigate(first) }
		]) {
			expect(assessDisposition(review, 'link', true, directory, invalid)).toBe('merge-approval-required');
		}
		expect(assessDisposition(review, 'link', false, directory, approval)).toBe('read-only');
		expect(assessDisposition(editOpinion(review, '  '), 'link', true, directory, approval))
			.toBe('reason-required');
		const changed = editOpinion(review, 'new evidence');
		expect(assessDisposition(changed, 'link', true, directory, approval)).toBe('merge-approval-required');
		expect(Object.isFrozen(review)).toBe(true);
		expect(Object.isFrozen(review.detail)).toBe(true);
		if (review.detail?.section !== 'conflicts') throw new Error('Expected a conflict');
		expect(Object.isFrozen(review.detail.allowedDecisions)).toBe(true);
	});

	it('blocks ambiguous UPNs, emails and cross-field collisions even with approval', () => {
		const review = investigate(first);
		const approval = { review, personId: alex.userId, approved: true };
		for (const [other, finding] of [
			[{ ...bo, upn: ' ALEX@EAST.TEST ' }, 'duplicate-upn'],
			[{ ...bo, email: ' Alex@Example.Test ' }, 'duplicate-email'],
			[{ ...bo, upn: alex.email }, 'duplicate-email'],
			[{ ...bo, email: alex.upn }, 'duplicate-upn']
		] as const) {
			const records = { complete: true, people: [other, alex] };
			expect(assessDisposition(review, 'link', true, records, approval)).toBe(finding);
		}
		expect(assessDisposition(review, 'link', true, { ...directory, complete: false }, approval))
			.toBe('incomplete-directory');
		for (const people of [[bo], [alex, alex]]) {
			expect(assessDisposition(review, 'link', true, { complete: true, people }, approval))
				.toBe('unknown-target');
		}
		const renamed = investigate({ ...first, upn: 'new@east.test', email: 'new@example.test' });
		const existingCollision = { complete: true, people: [alex, { ...bo, email: alex.email }] };
		expect(assessDisposition(renamed, 'link', true, existingCollision, { ...approval, review: renamed }))
			.toBe('duplicate-email');
	});

	it('cannot use create to bypass collisions and allows distinct principals', () => {
		const fresh = { ...first, candidateId: null, upn: 'c@east.test', email: 'c@example.test' };
		expect(assessDisposition(investigate(fresh), 'create', true, directory)).toBe('reviewed');
		expect(assessDisposition(investigate({ ...fresh, upn: bo.upn }), 'create', true, directory))
			.toBe('duplicate-upn');
		expect(assessDisposition(investigate({ ...fresh, email: alex.email }), 'create', true, directory))
			.toBe('duplicate-email');
	});

	it('previews the chosen bulk direction, exact affected set and unavailable differences', () => {
		const changes = [
			{ id: first.id, local: 'A', directory: 'Alex' },
			{ id: second.id, local: 'B', directory: null }
		];
		const result = bulkReview('directory', changes);
		expect(result.affected).toBe(2);
		expect(result.rows.map(row => row.proposed)).toEqual(['Alex', null]);
		expect(bulkReview('local', changes).rows.map(row => row.proposed)).toEqual(['A', 'B']);
		expect(Object.isFrozen(result.rows)).toBe(true);
		expect(result.rows.every(row => Object.isFrozen(row))).toBe(true);
		changes.length += 1;
		expect(bulkReview('directory', changes)).toMatchObject({ affected: null, rows: [] });
	});

	it('requires valid instants for the whole audit read before filtering or exporting', () => {
		const valid = { id: 'e1', action: 'link', userId: alex.userId, occurredAt: '2024-02-29T08:00:00.123456+02:00' };
		expect(auditScope([valid], '', '', '', '').exportIds).toEqual(['e1']);
		for (const occurredAt of ['2024-02-30T08:00:00Z', '2024-02-29T08:00:00']) {
			const events = [valid, { ...valid, id: 'e2', userId: bo.userId, occurredAt }];
			expect(auditScope(events, '', '', '', alex.userId)).toMatchObject({
				needsQuery: true, loaded: null, rows: [], exportIds: []
			});
		}
	});

	it('exports only local matches within the applied query and never infers a result from an action', () => {
		const occurredAt = '2024-06-15T08:00:00Z';
		const events = [
			{ id: 'e1', action: 'link', userId: alex.userId, occurredAt },
			{ id: 'e2', action: 'defer', userId: bo.userId, occurredAt, result: 'recorded' }
		];
		const filtered = auditScope(events, 'east', 'west', 'LINK', alex.userId);
		expect(filtered).toMatchObject({ applied: 'east', needsQuery: true, loaded: 2, exportIds: ['e1'] });
		expect(filtered.rows).toEqual([events[0]]);
		expect(filtered.rows[0]).not.toHaveProperty('result');
		const clear = auditScope(events, 'east', 'east', '', '');
		expect(clear.needsQuery).toBe(false);
		expect(clear.exportIds).toEqual(['e1', 'e2']);
		expect(clear.rows[1]).toMatchObject({ action: 'defer', result: 'recorded' });
		expect(Object.isFrozen(clear.exportIds)).toBe(true);
		expect(clear.rows.every(row => Object.isFrozen(row))).toBe(true);
		events.length += 1;
		expect(auditScope(events, 'east', 'east', '', '')).toMatchObject({
			needsQuery: true, loaded: null, rows: [], exportIds: []
		});
	});
});

describe('W20 T43/T44 lists and source review', () => {
	it('reserves empty and setup for a complete unfiltered result and respects read-only access', () => {
		for (const section of ['people', 'conflicts', 'sources'] as const) {
			expect(identityList(section, ' west ', 0, true, true)).toMatchObject({
				applied: 'west', status: 'no-match', canClear: true, showSetup: false
			});
			expect(identityList(section, '', 0, false, true)).toMatchObject({
				status: 'incomplete', showSetup: false
			});
			expect(identityList(section, '', 0, true, true)).toMatchObject({
				status: 'empty', canClear: false, showSetup: section === 'sources'
			});
			expect(identityList(section, '', 2, true, true).status).toBe('rows');
		}
		expect(identityList('sources', '', 0, true, false)).toMatchObject({ canAdd: false, showSetup: false });
		expect(identityList('sources', '', 0, true, textFalse)).toMatchObject({ canAdd: false, showSetup: false });
		expect(identityList('sources', '', 0, textFalse, true).status).toBe('incomplete');
	});

	it('treats invalid loaded counts as incomplete and accepts the largest safe count', () => {
		for (const loaded of [-1, 0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expect(identityList('sources', '', loaded, true, true)).toMatchObject({
				status: 'incomplete', showSetup: false
			});
		}
		expect(identityList('sources', '', Number.MAX_SAFE_INTEGER, false, true).status).toBe('rows');
	});

	const document = {
		apiVersion: 'setjoin.io/v1', kind: 'IdentitySource',
		metadata: { sourceKey: 'east', displayName: 'Eastern directory' }, spec: { type: 'ldap' }
	};
	const text = JSON.stringify(document);
	const editor = sourceEditor(text);
	const plan = { request: editor, sourceKey: 'east', create: false, currentGeneration: '4' };

	it('binds save to this attempt, including edits back to identical text and out-of-order plans', () => {
		const edited = sourceEditor(text.replace('Eastern', 'New'));
		const restored = sourceEditor(text);
		const reason = 'Review changes';
		expect(sourcePlanReview(editor, plan, reason, true)).toEqual({
			current: true, canSave: true, generation: '4'
		});
		for (const snapshot of [edited, restored]) {
			expect(sourcePlanReview(snapshot, plan, reason, true)).toEqual({
				current: false, canSave: false, generation: null
			});
		}
		expect(sourcePlanReview(restored, { ...plan, request: restored }, reason, true).canSave).toBe(true);
		expect(sourcePlanReview(editor, plan, reason, false).canSave).toBe(false);
		expect(sourcePlanReview(editor, plan, reason, textFalse).canSave).toBe(false);
		expect(sourcePlanReview(editor, plan, ' ', true).canSave).toBe(false);
		for (const wrong of [null, { ...plan, sourceKey: 'west' }]) {
			expect(sourcePlanReview(editor, wrong, reason, true).canSave).toBe(false);
		}
		expect(Object.isFrozen(editor)).toBe(true);
	});

	it('rejects an ambiguous plan mode even with a current generation', () => {
		for (const currentGeneration of ['', plan.currentGeneration]) {
			expect(sourcePlanReview(editor, { ...plan, create: textFalse, currentGeneration }, 'Update', true))
				.toEqual({ current: false, canSave: false, generation: null });
		}
	});

	it('normalizes blank generations to null and only allows creation without a generation', () => {
		for (const currentGeneration of ['', '  ']) {
			const update = { ...plan, currentGeneration };
			expect(sourcePlanReview(editor, update, 'Update', true)).toEqual({
				current: false, canSave: false, generation: null
			});
			expect(sourcePlanReview(editor, { ...update, create: true }, 'Create', true)).toEqual({
				current: true, canSave: true, generation: null
			});
		}
	});

	it('retains invalid document text and identifies the correction without restoring an old plan', () => {
		for (const [raw, issue] of [
			['{"kind":', 'invalid-json'],
			['[]', 'apiVersion/kind'],
			[JSON.stringify({ ...document, metadata: {} }), 'metadata.sourceKey'],
			[JSON.stringify({ ...document, spec: {} }), 'spec.type']
		] as const) {
			const broken = sourceEditor(raw);
			expect(broken).toEqual({ text: raw, issue, sourceKey: null });
			expect(sourcePlanReview(broken, plan, 'fix', true).canSave).toBe(false);
		}
	});

	it('requires separate retirement confirmation for a reviewed name, impact, recovery and generation', () => {
		const source = { ...document.metadata, generation: '4', state: 'paused' };
		const review = retirementReview(source, 'Two links', 'Requires a new source');
		expect(retirementConfirmed(source, review, 'retire', 'obsolete', true)).toBe(true);
		for (const action of ['pause', 'resume', 'cancel'] as const) {
			expect(retirementConfirmed(source, review, action, 'obsolete', true)).toBe(false);
		}
		for (const change of [
			{ sourceKey: 'west' }, { generation: '5' }, { displayName: 'Other' }, { state: 'active' }
		]) {
			expect(retirementConfirmed({ ...source, ...change }, review, 'retire', 'obsolete', true)).toBe(false);
		}
		expect(retirementConfirmed(source, null, 'retire', 'obsolete', true)).toBe(false);
		expect(retirementConfirmed(source, { ...review, recovery: '' }, 'retire', 'obsolete', true)).toBe(false);
		expect(retirementConfirmed(source, review, 'retire', 'obsolete', false)).toBe(false);
		expect(retirementConfirmed(source, review, 'retire', 'obsolete', textFalse)).toBe(false);
		expect(source.state).toBe('paused');
	});
});

function transitionFixture() {
	const request = transitionInput(directory.people, alex.userId, 'Move Alex');
	if (!request) throw new Error('Expected a visible person');
	const target = {
		transitionId: 't1', transitionGeneration: '9007199254740993', previewDigest: 'd'.repeat(64),
		state: 'previewed'
	} as const;
	const preview: Preview = {
		...target, request, targetLinkId: null, impact: 'Replace lifecycle authority',
		previewExpiresAt: '2024-06-15T11:00:00Z'
	};
	const live = { ...target, personId: alex.userId };
	const handoff = {
		preview, live, completed: true, invalidated: false, consumed: false, replayed: false,
		expiresAt: '2024-06-15T10:05:00Z'
	};
	return { request, preview, live, handoff };
}

describe('W20 T44 transition preview and browser handoff', () => {
	const now = Date.parse('2024-06-15T10:00:00Z');
	const { request, preview, live, handoff } = transitionFixture();

	it('selects one visible person and exposes only the two endpoints', () => {
		expect(request).toMatchObject({ displayName: 'Alex', from: 'east', to: 'local', reason: 'Move Alex' });
		expect(Object.isFrozen(request)).toBe(true);
		expect(transitionInput([bo], alex.userId, 'Move Alex')).toBeNull();
		expect(transitionInput([alex, alex], alex.userId, 'Move Alex')).toBeNull();
		expect(transitionInput([alex], alex.userId, '  ')).toBeNull();
		const local = { ...alex, sourceKey: 'local' };
		expect(transitionInput([local], local.userId, 'Move Alex')).toBeNull();
		expect(transitionInput([alex], alex.userId, 'Move Alex', { sourceKey: 'east', linkId: 'l1' })).toBeNull();
		const move = transitionInput([alex], alex.userId, 'Move Alex', { sourceKey: 'west', linkId: 'l2' });
		expect(move).toMatchObject({ from: 'east', to: 'west', targetLinkId: 'l2' });
		if (!move) throw new Error('Expected a source target');
		const next = { ...preview, request: move };
		expect(transitionReview(move, next, 'pending', true, now)).toBe('preview-required');
		expect(transitionReview(move, { ...next, targetLinkId: 'l2' }, 'pending', true, now))
			.toBe('verification-required');
	});

	it('invalidates both preview and handoff for person, source, reason, target or attempt changes', () => {
		for (const changed of [
			transitionInput([bo], bo.userId, request.reason),
			transitionInput([{ ...alex, sourceKey: 'north' }], alex.userId, request.reason),
			transitionInput([alex], alex.userId, 'Changed'),
			transitionInput([alex], alex.userId, request.reason, { sourceKey: 'west', linkId: 'l2' }),
			transitionInput([alex], alex.userId, request.reason)
		]) {
			expect(transitionReview(changed, preview, handoff, true, now)).toBe('preview-required');
		}
		expect(transitionReview(request, null, handoff, true, now)).toBe('preview-required');
		expect(transitionReview(request, { ...preview }, handoff, true, now)).toBe('verification-required');
		expect(transitionReview(request, preview, handoff, true, Date.parse(preview.previewExpiresAt)))
			.toBe('preview-required');
	});

	it('requires a valid UTC timestamp for both preview and handoff expiry', () => {
		const expiresAt = '2024-06-15T10:00:00.000000001Z';
		const current = { ...preview, previewExpiresAt: expiresAt };
		expect(transitionReview(request, current, { ...handoff, preview: current, expiresAt }, true, now))
			.toBe('reviewed');
		for (const clock of [now + 0.5, Number.MIN_SAFE_INTEGER - 1]) {
			expect(transitionReview(request, preview, handoff, true, clock)).toBe('preview-required');
		}
		for (const expiresAt of [
			'2024-06-16', '2024-06-16T11:00:00', '2024-06-16T11:00:00+00:00',
			'2024-06-16 11:00:00Z', '2024-06-16T11:00Z', '2024-06-16T24:00:00Z',
			'2025-02-29T11:00:00Z', '2024-06-16T11:60:00Z'
		]) {
			const invalid = { ...preview, previewExpiresAt: expiresAt };
			expect(transitionReview(request, invalid, 'pending', true, now)).toBe('preview-required');
			expect(transitionReview(request, preview, { ...handoff, expiresAt }, true, now))
				.toBe('verification-required');
		}
		const fresh = { ...preview, previewExpiresAt: '2028-02-29T11:00:00.123456Z' };
		const verified = { ...handoff, preview: fresh, expiresAt: '2024-06-15T10:00:00.001Z' };
		expect(transitionReview(request, fresh, verified, true, now)).toBe('reviewed');
	});

	it('requires completed, fresh verification and a matching live recheck after return', () => {
		expect(transitionReview(request, preview, handoff, true, now)).toBe('reviewed');
		expect(transitionReview(request, preview, handoff, false, now)).toBe('read-only');
		expect(transitionReview(request, preview, handoff, textFalse, now)).toBe('read-only');
		expect(transitionReview(request, preview, 'blocked', true, now)).toBe('open-verification-manually');
		expect(transitionReview(request, preview, 'pending', true, now)).toBe('verification-required');
		for (const change of [
			{ completed: false }, { consumed: true }, { replayed: true }, { invalidated: true },
			{ expiresAt: '2024-06-15T10:00:00Z' }, { expiresAt: 'invalid' }
		]) {
			expect(transitionReview(request, preview, { ...handoff, ...change }, true, now))
				.toBe('verification-required');
		}
		for (const change of [
			{ personId: bo.userId }, { transitionId: 't2' }, { transitionGeneration: '9007199254740992' },
			{ previewDigest: 'other' }, { state: 'cancelled' }
		]) {
			const returned = { ...handoff, live: { ...live, ...change } };
			expect(transitionReview(request, preview, returned, true, now)).toBe('recheck-failed');
		}
	});
});
