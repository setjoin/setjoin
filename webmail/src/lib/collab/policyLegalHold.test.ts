import { describe, expect, it } from 'vitest';
import {
	canMigrate,
	canReadMemberHistory,
	policyReport,
	previewPolicyAction,
	retentionDisposition,
	type MemberMessage,
	type Membership,
	type PolicyActor,
	type PolicyRequest,
	type PolicyReview,
	type PolicySnapshot,
} from './policyLegalHold';

const channel = { tenantId: 1, channelId: 7 } as const;
const target = { ...channel, recordId: 12, revision: 3 } as const;
const asOf = '2024-06-15';
const hold = { caseId: 31, state: 'active', subjectIds: [8] } as const;
const held: PolicySnapshot = {
	...target, asOf, retainUntil: '2024-06-01', expireOn: asOf,
	affectedUserIds: [8, 9, 8], preservation: 'verified', holds: [hold],
};
const released: PolicySnapshot = { ...held, holds: [{ ...hold, state: 'released' }] };
const member: PolicyActor = {
	...channel, userId: 8, permissions: [], caseIds: [],
	reportFields: ['channelId', 'affectedUserIds', 'retainUntil', 'caseId', 'holdState'],
};
const admin: PolicyActor = { ...member, userId: 2, permissions: ['retain'] };
const officer: PolicyActor = {
	...member, userId: 3, permissions: ['investigate', 'export', 'release-hold'], caseIds: [31],
};
const reviewer: PolicyActor = { ...officer, userId: 4, permissions: ['review'] };
const investigate = { action: 'investigate', caseId: 31 } as const;
const exportRequest = { action: 'export', caseId: 31 } as const;
const remove = { action: 'delete', caseId: null } as const;
const retain = { action: 'retain', caseId: null } as const;

function approval(actor: PolicyActor, request: PolicyRequest): PolicyReview {
	return { ...target, requesterId: actor.userId, request, reviewer, decision: 'approved' };
}

describe('preservation and migration', () => {
	const deleter: PolicyActor = { ...admin, permissions: ['delete'] };
	const approved = approval(deleter, remove);

	it('blocks reviewed deletion and due expiry until the last covering hold is released', () => {
		const overlap = { ...released, holds: [...released.holds, { ...hold, caseId: 32 }] };
		for (const snapshot of [held, overlap]) {
			expect(retentionDisposition(snapshot)).toBe('hold');
			expect(previewPolicyAction(snapshot, deleter, remove, approved)).toBe('denied');
		}
		expect(retentionDisposition(released)).toBe('auto-expire');
		expect(previewPolicyAction(released, deleter, remove)).toBe('needs-review');
		expect(previewPolicyAction(released, deleter, remove, approved)).toBe('allowed');
	});

	it('blocks expiry, migration and reviewed deletion on incomplete coverage', () => {
		const holds = [...released.holds];
		holds.length = 2;
		const ids = [8];
		ids.length = 2;
		for (const snapshot of [
			{ ...released, holds },
			{ ...released, affectedUserIds: ids },
			{ ...released, holds: [{ ...released.holds[0], subjectIds: ids }] },
		]) {
			expect(retentionDisposition(snapshot)).toBe('stop');
			expect(canMigrate([held, snapshot])).toBe(false);
			expect(previewPolicyAction(snapshot, deleter, remove, approved)).toBe('denied');
			expect(policyReport(snapshot, admin, null)).toBeNull();
		}
	});

	it('honors the retention floor independently of the expiry schedule', () => {
		const protectedRecord = { ...released, retainUntil: '2024-06-16' };
		expect(retentionDisposition(protectedRecord)).toBe('retain');
		expect(previewPolicyAction(protectedRecord, deleter, remove, approved)).toBe('denied');
		expect(retentionDisposition({ ...released, retainUntil: asOf })).toBe('auto-expire');
		expect(retentionDisposition({ ...released, expireOn: null })).toBe('keep');
		expect(retentionDisposition({ ...released, expireOn: '2024-06-16' })).toBe('keep');
	});

	it('stops the whole migration on missing, uncertain or failed preservation', () => {
		const other = { ...held, recordId: 13 };
		expect(canMigrate([released, other])).toBe(true);
		expect(canMigrate([])).toBe(false);
		expect(canMigrate([released, null])).toBe(false);
		for (const preservation of ['pending', 'failed'] as const) {
			expect(canMigrate([released, { ...other, preservation }])).toBe(false);
			const failed = { ...released, preservation };
			expect(retentionDisposition(failed)).toBe('stop');
			expect(previewPolicyAction(failed, deleter, remove, approved)).toBe('denied');
		}
		expect(canMigrate([{ ...released, retainUntil: '2024-02-30' }])).toBe(false);
		expect(retentionDisposition({ ...released, expireOn: '' })).toBe('stop');
	});
});

describe('ordinary history and case confidentiality', () => {
	const past: Membership = {
		...channel, userId: 8, joinedOn: '2024-03-01', leftOn: '2024-04-01',
	};
	const current: Membership = { ...past, joinedOn: '2024-05-01', leftOn: null };
	const message: MemberMessage = { ...channel, sentOn: past.joinedOn, visibility: 'visible' };

	it('requires current membership and excludes leave dates, gaps and unrelated intervals', () => {
		const history = [past, current];
		expect(canReadMemberHistory(message, 8, [past], asOf)).toBe(false);
		expect(canReadMemberHistory(message, 8, history, asOf)).toBe(true);
		for (const sentOn of ['2024-02-29', '2024-04-01', '2024-04-30', '2024-06-16', '2024-02-31']) {
			expect(canReadMemberHistory({ ...message, sentOn }, 8, history, asOf)).toBe(false);
		}
		for (const change of [{ userId: 9 }, { tenantId: 2 }, { channelId: 2 }, { leftOn: asOf }]) {
			expect(canReadMemberHistory(message, 8, [past, { ...current, ...change }], asOf)).toBe(false);
		}
	});

	it('never restores a deleted or expired message and reveals no case to the member', () => {
		for (const visibility of ['deleted', 'expired'] as const) {
			expect(canReadMemberHistory({ ...message, visibility }, 8, [past, current], asOf)).toBe(false);
		}
		for (const snapshot of [held, released, { ...held, holds: [] }]) {
			expect(policyReport(snapshot, member, null)).toBeNull();
			expect(policyReport(snapshot, member, 31)).toBeNull();
			expect(previewPolicyAction(snapshot, member, investigate)).toBe('denied');
			expect(previewPolicyAction(snapshot, member, exportRequest)).toBe('denied');
			expect(previewPolicyAction(snapshot, member, remove)).toBe('denied');
		}
	});

	it('keeps investigation eligibility separate from membership and excludes case subjects', () => {
		expect(canReadMemberHistory(message, officer.userId, [past, current], asOf)).toBe(false);
		expect(previewPolicyAction(held, officer, investigate)).toBe('allowed');
		for (const change of [{ caseIds: [32] }, { userId: 8 }, { tenantId: 4 }, { channelId: 9 }]) {
			const outside = { ...officer, ...change };
			expect(policyReport(held, outside, 31)).toBeNull();
			expect(previewPolicyAction(held, outside, investigate)).toBe('denied');
			expect(previewPolicyAction(held, outside, exportRequest, approval(outside, exportRequest)))
				.toBe('denied');
		}
		expect(previewPolicyAction(released, officer, investigate)).toBe('denied');
	});
});

describe('policy scope and independent review', () => {
	it('projects only approved fields into detached, frozen policy and case reports', () => {
		const extra = { ...held, body: 'private', reason: 'confidential' };
		const report = policyReport(extra, admin, null);
		expect(report).toStrictEqual({ channelId: 7, affectedUserIds: [8, 9], retainUntil: '2024-06-01' });
		expect(Object.isFrozen(report)).toBe(true);
		if (!report || !('affectedUserIds' in report)) throw new Error('Missing policy scope');
		expect(Object.isFrozen(report.affectedUserIds)).toBe(true);
		expect(held.affectedUserIds).toEqual([8, 9, 8]);
		expect(policyReport(released, admin, null)).toStrictEqual(report);
		expect(policyReport(held, admin, 31)).toBeNull();
		expect(policyReport(held, reviewer, null)).toBeNull();
		const summary = policyReport(extra, reviewer, 31);
		expect(summary).toStrictEqual({ channelId: 7, caseId: 31, holdState: 'active' });
		expect(Object.isFrozen(summary)).toBe(true);
		expect(policyReport(held, { ...reviewer, reportFields: ['caseId'] }, 31))
			.toStrictEqual({ caseId: 31 });
	});

	it('never matches permissions, case IDs or report fields by substring', () => {
		const wrongCase = { ...officer, caseIds: '131' } as unknown as PolicyActor;
		const wrongPermission = { ...officer, permissions: 'cannot-investigate' } as unknown as PolicyActor;
		for (const actor of [wrongCase, wrongPermission]) {
			expect(previewPolicyAction(held, actor, investigate)).toBe('denied');
			expect(policyReport(held, actor, 31)).toBeNull();
		}
		const wrongFields = { ...officer, reportFields: 'caseIds' } as unknown as PolicyActor;
		expect(policyReport(held, wrongFields, 31)).toBeNull();
		const review = { ...approval(officer, exportRequest), reviewer: { ...reviewer, caseIds: wrongCase.caseIds } };
		expect(previewPolicyAction(held, officer, exportRequest, review)).toBe('denied');
	});

	it('does not imply delete, investigation or export from another grant', () => {
		expect(previewPolicyAction(held, admin, retain)).toBe('needs-review');
		expect(previewPolicyAction(held, admin, retain, approval(admin, retain))).toBe('allowed');
		expect(previewPolicyAction(released, admin, remove, approval(admin, remove))).toBe('denied');
		for (const actor of [admin, reviewer]) {
			expect(previewPolicyAction(held, actor, investigate)).toBe('denied');
			expect(previewPolicyAction(held, actor, exportRequest)).toBe('denied');
		}
		const investigator: PolicyActor = { ...officer, permissions: ['investigate'] };
		expect(previewPolicyAction(held, investigator, exportRequest, approval(investigator, exportRequest)))
			.toBe('denied');
		expect(previewPolicyAction(held, { ...officer, permissions: ['export'] }, investigate)).toBe('denied');
	});

	it('binds export approval to two distinct authorized people and the exact request', () => {
		const approved = approval(officer, exportRequest);
		const preview = (review?: PolicyReview) => previewPolicyAction(held, officer, exportRequest, review);
		expect(preview()).toBe('needs-review');
		expect(preview({ ...approved, decision: 'pending' })).toBe('needs-review');
		expect(preview(approved)).toBe('allowed');
		const invalid: readonly Partial<PolicyReview>[] = [
			{ decision: 'rejected' }, { requesterId: 9 }, { recordId: 13 }, { revision: 2 },
			{ tenantId: 2 }, { channelId: 9 }, { request: { ...exportRequest, caseId: 32 } },
			{ request: investigate }, { reviewer: { ...reviewer, userId: officer.userId } },
			{ reviewer: { ...reviewer, userId: 8 } }, { reviewer: { ...reviewer, permissions: [] } },
			{ reviewer: { ...reviewer, caseIds: [] } }, { reviewer: { ...reviewer, channelId: 8 } },
		];
		for (const change of invalid) expect(preview({ ...approved, ...change })).toBe('denied');
	});

	it('requires separate review for release and leaves the observed hold unchanged', () => {
		const release = { action: 'release-hold', caseId: 31 } as const;
		expect(previewPolicyAction(held, officer, release)).toBe('needs-review');
		expect(previewPolicyAction(held, officer, release, approval(officer, exportRequest))).toBe('denied');
		expect(previewPolicyAction(held, officer, release, approval(officer, release))).toBe('allowed');
		expect(retentionDisposition(held)).toBe('hold');
	});
});
