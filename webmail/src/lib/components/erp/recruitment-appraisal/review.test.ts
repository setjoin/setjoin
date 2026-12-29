import { describe, expect, it } from 'vitest';
import {
	feedbackLimit, projectReviews, validateReview,
	type PreviewInput, type ReviewDraft, type ReviewRecord
} from './review';
import { appraisal, candidate, scope } from './review.fixtures';

function preview(record: ReviewRecord): PreviewInput {
	return { enabled: true, scope, records: [record] };
}

function draft(input: PreviewInput, changes: Partial<ReviewDraft> = {}): ReviewDraft {
	return {
		key: projectReviews(input).rows[0].key,
		nextStage: '',
		audience: 'private',
		text: 'Proposed note',
		...changes
	};
}

describe('viewer-specific review projection', () => {
	it('requires explicit admission and matching tenant, company, identity and role', () => {
		const input = preview(candidate);
		for (const blocked of [
			{ ...input, enabled: undefined },
			{ ...input, scope: null },
			{ ...input, scope: { ...scope, tenantId: 'tenant-b' } },
			{ ...input, scope: { ...scope, companyId: 'company-b' } },
			{ ...input, scope: { ...scope, viewerId: 'viewer-b' } },
			{ ...input, scope: { ...scope, capabilities: [] } }
		]) {
			expect(projectReviews(blocked).rows).toEqual([]);
			expect(validateReview(blocked, draft(input))).toEqual({ ok: false, error: 'unavailable' });
		}
	});

	it('collapses revoked records and discards extra metadata even if supplied', () => {
		const revoked = { ...candidate, access: 'revoked' as const };
		expect(projectReviews({ enabled: true, scope, records: [revoked, revoked] }))
			.toEqual({ rows: [], revoked: true });
		const note = { access: 'revoked' as const, text: 'Removed feedback' };
		const view = projectReviews(preview({ ...candidate, feedback: [note] }));
		expect(view.rows[0].feedback).toEqual([]);
		expect(view.rows[0].feedbackRevoked).toBe(true);
		expect(JSON.stringify(view)).not.toContain(note.text);
	});

	it('rejects invalid calendar dates, invalid revisions and ambiguous targets', () => {
		for (const dueDate of ['0000-01-01', '2027-02-29', '2028-13-01', '2028-01-01T00:00:00Z']) {
			expect(projectReviews(preview({ ...candidate, dueDate })).rows).toEqual([]);
		}
		expect(projectReviews(preview({ ...candidate, revision: -1 })).rows).toEqual([]);
		expect(projectReviews({
			enabled: true, scope, records: [candidate, { ...candidate, revision: 5 }]
		}).rows).toEqual([]);
	});

	it('rejects conflicting assignments before filtering by role, only within the current binding', () => {
		const input: PreviewInput = {
			...preview(candidate), scope: { ...scope, capabilities: ['recruiter', 'changeStage'] }
		};
		const pending = draft(input, { nextStage: 'interview', text: '' });
		const reassigned = { ...candidate, revision: 5, role: 'interviewer' } satisfies ReviewRecord;
		for (const records of [[candidate, reassigned], [reassigned, candidate]]) {
			const conflict = { ...input, records };
			expect(projectReviews(conflict)).toStrictEqual({ rows: [], revoked: true });
			expect(validateReview(conflict, pending)).toStrictEqual({ ok: false, error: 'unavailable' });
		}
		for (const field of ['tenantId', 'companyId', 'viewerId'] as const) {
			const records = [candidate, { ...reassigned, [field]: 'other' }];
			expect(projectReviews({ ...input, records })).toStrictEqual(projectReviews(input));
		}
	});

	it('rejects malformed grants, stages and dates before string coercion', () => {
		const malformed = { ...scope, capabilities: ['recruiter', null] };
		expect(projectReviews({ ...preview(candidate), scope: malformed } as unknown as PreviewInput))
			.toStrictEqual({ rows: [], revoked: true });
		for (const fields of [{ stage: [candidate.stage] }, { dueDate: { toString: null } }]) {
			const record = { ...candidate, ...fields } as unknown as ReviewRecord;
			expect(projectReviews(preview(record)).rows).toStrictEqual([]);
		}
	});

	it('handles missing record and feedback entries as opaque revocations', () => {
		const records = [null, { ...candidate, feedback: [null] }] as unknown as ReviewRecord[];
		const view = projectReviews({ enabled: true, scope, records });
		expect(view.revoked).toBe(true);
		expect(view.rows).toHaveLength(1);
		expect(view.rows[0].feedbackRevoked).toBe(true);
		expect(view.rows[0].feedback).toStrictEqual([]);
		expect(projectReviews({ enabled: true, scope, records: null } as unknown as PreviewInput))
			.toStrictEqual({ rows: [], revoked: true });
	});

	it('restricts interviewer notes even if the viewer has additional company roles', () => {
		const record: ReviewRecord = {
			...candidate, role: 'interviewer', feedback: [...candidate.feedback, ...appraisal.feedback]
		};
		const row = projectReviews(preview(record)).rows[0];
		expect(row.feedback).toEqual([
			{ audience: 'hiringTeam', text: 'Discuss the portfolio.' },
			{ audience: 'private', text: 'My interview outline.' }
		]);
		expect(row.nextStages).toEqual([]);
		expect(row.audiences).toEqual(['private', 'hiringTeam']);
	});

	it('allows an employee to see only their own appraisal and its shared or personal feedback', () => {
		const employee = { ...appraisal, role: 'employee' as const };
		expect(projectReviews(preview(employee)).rows).toEqual([]);
		expect(projectReviews(preview({ ...appraisal, employeeId: scope.viewerId })).rows).toEqual([]);
		const row = projectReviews(preview({ ...employee, employeeId: scope.viewerId })).rows[0];
		expect(row.feedback).toEqual([{ audience: 'shared', text: 'Delivered the accessibility plan.' }]);
		expect(row.audiences).toEqual(['private', 'shared']);
		expect(row.nextStages).toEqual([]);
	});
});

describe('review proposal validation', () => {
	it('keeps projected choices separate from the rules used to recheck proposals', () => {
		const input = preview(candidate);
		const [row] = projectReviews(input).rows;
		const pending = draft(input);
		try {
			Object.assign(row.nextStages, { 0: 'hired' });
			Object.assign(row.audiences, { 0: 'managers' });
			expect(validateReview(input, { ...pending, nextStage: 'hired', text: '' }))
				.toStrictEqual({ ok: false, error: 'invalidStage' });
			expect(validateReview(input, { ...pending, audience: 'managers' }))
				.toStrictEqual({ ok: false, error: 'invalidAudience' });
		} finally {
			Object.assign(row.nextStages, { 0: 'interview' });
			Object.assign(row.audiences, { 0: 'private' });
		}
	});

	it('rejects a manager draft when the employee changes under the same ID and revision', () => {
		const pending = draft(preview(appraisal), { nextStage: 'completed', audience: 'shared' });
		const reassigned = preview({ ...appraisal, employeeId: 'employee-c' });
		expect(validateReview(reassigned, pending)).toStrictEqual({ ok: false, error: 'unavailable' });
	});

	it('returns only a versioned target and requested changes', () => {
		const input = preview(candidate);
		const proposal = draft(input, { nextStage: 'interview', text: '  Follow up.  ' });
		expect(validateReview(input, proposal)).toEqual({
			ok: true,
			intent: {
				kind: 'candidate', id: candidate.id, revision: 4, nextStage: 'interview',
				feedback: { audience: 'private', text: 'Follow up.' }
			}
		});
		expect(proposal.text).toBe('  Follow up.  ');
		expect(candidate.stage).toBe('screening');
	});

	it('permits only the assigned reviewer to advance the current appraisal stage', () => {
		const employee = preview({
			...appraisal, role: 'employee', employeeId: scope.viewerId, stage: 'selfReview'
		});
		const manager = preview(appraisal);
		expect(validateReview(employee, draft(employee, { nextStage: 'managerReview', text: '' })))
			.toEqual({ ok: true, intent: {
				kind: 'appraisal', id: appraisal.id, revision: 7, nextStage: 'managerReview'
			} });
		expect(validateReview(employee, draft(employee, { nextStage: 'completed' })).ok).toBe(false);
		expect(validateReview(manager, draft(manager, { nextStage: 'completed' })).ok).toBe(true);
		expect(projectReviews(preview({ ...appraisal, stage: 'selfReview' })).rows[0].nextStages).toEqual([]);
	});

	it('rejects skipped stages, unrelated audiences, empty and oversized changes', () => {
		const input = preview(candidate);
		expect(validateReview(input, draft(input, { nextStage: 'hired' })))
			.toEqual({ ok: false, error: 'invalidStage' });
		expect(validateReview(input, draft(input, { audience: 'shared' })))
			.toEqual({ ok: false, error: 'invalidAudience' });
		expect(validateReview(input, draft(input, { text: '   ' })))
			.toEqual({ ok: false, error: 'noChange' });
		expect(validateReview(input, draft(input, { text: 'a'.repeat(feedbackLimit + 1) })))
			.toEqual({ ok: false, error: 'tooLong' });
	});

	it('keeps terminal and read-only records immutable', () => {
		const readOnly: PreviewInput = {
			...preview(candidate), scope: { ...scope, capabilities: ['recruiter'] }
		};
		for (const input of [
			readOnly, preview({ ...candidate, stage: 'declined' }), preview({ ...candidate, stage: 'hired' }),
			preview({ ...appraisal, stage: 'completed' })
		]) {
			expect(validateReview(input, draft(input)).ok).toBe(false);
			expect(validateReview(input, draft(input, { nextStage: 'interview', text: '' })).ok).toBe(false);
		}
	});

	it('rechecks the binding, role and revision before accepting a draft', () => {
		const pending = draft(preview(candidate));
		const companyId = 'company-b';
		const moved = { ...preview({ ...candidate, companyId }), scope: { ...scope, companyId } };
		for (const input of [
			moved, preview({ ...candidate, role: 'interviewer' }), preview({ ...candidate, revision: 5 })
		]) {
			expect(validateReview(input, pending)).toEqual({ ok: false, error: 'unavailable' });
		}
	});
});
