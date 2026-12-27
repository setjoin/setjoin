import { describe, expect, it } from 'vitest';
import {
	isExportReceiptCurrent, reviewExport, reviewRetention,
	type ExportApproval, type ExportEvidence, type ExportReview, type ExportScope, type RetentionReview
} from './governanceReview';

const asOf = '2024-06-15';
const policy = { organizationId: 1, mailboxId: 12, retainThrough: '2024-06-14' };
const retention: RetentionReview = {
	asOf, organizationId: 1, mailboxId: 12, state: 'recoverable', coverage: 'complete', hold: 'none', policy
};

describe('mail retention review', () => {
	it('keeps user-visible state separate from hold and expiry', () => {
		for (const state of ['visible', 'archived', 'trash', 'recoverable'] as const) {
			const held = reviewRetention({ ...retention, state, hold: 'active' });
			expect(held).toMatchObject({ state, reason: 'held', eligibleForDeletion: false, preserveOriginal: true });
			expect(Object.isFrozen(held)).toBe(true);
		}
		expect(reviewRetention({ ...retention, hold: 'active', coverage: 'partial' }))
			.toMatchObject({ reason: 'held', uncertain: true, preserveOriginal: true });
	});

	it('retains through the last covered day and rechecks the policy after hold release', () => {
		expect(reviewRetention({ ...retention, asOf: policy.retainThrough, hold: 'released' }))
			.toMatchObject({ reason: 'retained', eligibleForDeletion: false });
		expect(reviewRetention({ ...retention, hold: 'released' }))
			.toMatchObject({ state: 'recoverable', reason: 'expired', eligibleForDeletion: true });
		expect(reviewRetention({ ...retention, policy: { ...policy, mailboxId: null, retainThrough: null } }))
			.toMatchObject({ reason: 'permanent', preserveOriginal: true });
	});

	it('cannot use another mailbox or organization policy to justify deletion', () => {
		for (const change of [{ organizationId: 2 }, { mailboxId: 13 }]) {
			expect(reviewRetention({ ...retention, ...change }))
				.toMatchObject({ reason: 'outside-scope', eligibleForDeletion: false, preserveOriginal: true });
		}
	});

	it('preserves originals on missing, partial or impossible evidence', () => {
		const gaps: Partial<RetentionReview>[] = [
			{ coverage: 'partial' }, { coverage: 'unknown' }, { state: 'unknown' }, { hold: 'unknown' },
			{ policy: null }, { policy: { ...policy, retainThrough: '2023-02-29' } }, { asOf: '2024-06-31' }
		];
		for (const gap of gaps) {
			expect(reviewRetention({ ...retention, ...gap }))
				.toMatchObject({ uncertain: true, eligibleForDeletion: false, preserveOriginal: true });
		}
	});
});

const scope: ExportScope = {
	organizationId: 1, caseId: 7, caseRevision: 2, searchId: 21, custodianIds: [12, 13],
	from: '2024-02-29', through: '2024-06-14'
};
const original = {
	messageId: 31, revision: 1, custodianId: 12, receivedOn: scope.from, action: 'original', reason: null,
	canExport: true, originalAvailable: true, auditId: 41, redactionVerified: false
} as const;
const redacted = {
	...original, messageId: 32, custodianId: 13, receivedOn: scope.through, auditId: 42,
	action: 'redacted', reason: 'privacy', redactionVerified: true
} as const;
const exempt = {
	...original, messageId: 33, receivedOn: '2024-05-01', auditId: 43, action: 'exempt', reason: 'privilege'
} as const;
const items = [original, redacted, exempt];
const approval: ExportApproval = {
	approvalId: 51, requesterId: 61, approverId: 62, canApprove: true, status: 'approved',
	validThrough: '2024-06-16', scope, entries: items.map(item => ({ ...item }))
};
const review: ExportReview = {
	asOf, requesterId: 61, canExportOrganization: true, caseStatus: 'active', scope, coverage: 'complete',
	items, approval
};

function expectBlocked(change: Partial<ExportReview>, reason: string, status = 'refused') {
	expect(reviewExport({ ...review, ...change })).toEqual({
		status, preserveOriginal: true, receipt: null, log: { status, reason }
	});
}

describe('case-bound export review', () => {
	it('records each treatment in a restricted receipt and logs only counts', () => {
		const custodianIds = [12, 13];
		const noisyScope = { ...scope, custodianIds, query: 'secret-query' };
		const row = { ...original, subject: 'secret-subject', body: 'secret-body', sender: 'secret-sender' };
		const result = reviewExport({ ...review, scope: noisyScope, items: [row, redacted, exempt] });
		expect(result.log).toEqual({ status: 'reviewed', included: 2, redacted: 1, exempt: 1 });
		expect(result.preserveOriginal).toBe(true);
		expect(JSON.stringify(result)).not.toContain('secret');
		const { receipt } = result;
		if (!receipt) throw new Error('Expected a complete review');
		expect(receipt).toMatchObject({ reviewedOn: asOf, approvalId: 51, requesterId: 61, approverId: 62, scope });
		expect(receipt.entries).toMatchObject([
			{ messageId: 31, action: 'original', reason: null, auditId: 41 },
			{ messageId: 32, action: 'redacted', reason: 'privacy', auditId: 42 },
			{ messageId: 33, action: 'exempt', reason: 'privilege', auditId: 43 }
		]);
		for (const value of [result, result.log, receipt, receipt.scope, receipt.scope.custodianIds,
			receipt.entries, ...receipt.entries]) expect(Object.isFrozen(value)).toBe(true);
		custodianIds.pop();
		expect(receipt.scope.custodianIds).toEqual([12, 13]);
		expect(Object.isFrozen(row)).toBe(false);
	});

	it('requires the current requester and a distinct authorized approver', () => {
		expectBlocked({ approval: null }, 'approval-required');
		expectBlocked({ requesterId: 63 }, 'approval-required');
		expectBlocked({ canExportOrganization: false }, 'unauthorized');
		expectBlocked({ approval: { ...approval, status: 'pending' } }, 'approval-required');
		expectBlocked({ approval: { ...approval, approverId: 61 } }, 'approval-required');
		expectBlocked({ approval: { ...approval, canApprove: false } }, 'approval-required');
		expectBlocked({ asOf: '2024-06-17' }, 'expired');
	});

	it('binds approval to the exact scope, ordered manifest, revisions and treatment', () => {
		const changes: Partial<ExportScope>[] = [
			{ organizationId: 2 }, { caseId: 8 }, { caseRevision: 3 }, { searchId: 22 },
			{ from: '2024-02-28' }, { through: asOf }, { custodianIds: [12, 13, 14] }
		];
		for (const change of changes) expectBlocked({ scope: { ...scope, ...change } }, 'scope-changed');
		expectBlocked({ items: [redacted, original, exempt] }, 'scope-changed');
		expectBlocked({ items: [{ ...original, revision: 2 }, redacted, exempt] }, 'scope-changed');
		expectBlocked({ items: [original, { ...redacted, action: 'original', reason: null }, exempt] }, 'scope-changed');
	});

	it('rejects invalid identifiers, custodians and dates even with matching approval', () => {
		const changes: Partial<ExportScope>[] = [
			{ caseId: 0 }, { searchId: Number.MAX_SAFE_INTEGER + 1 }, { custodianIds: [] },
			{ custodianIds: [12, 12] }, { custodianIds: [12, -1] }, { custodianIds: [12] },
			{ from: '2024-02-30' }, { from: '2024-2-29' }, { from: asOf }, { through: '2024-06-16' },
			{ from: '2024-03-01' }, { through: '2024-06-13' }
		];
		for (const change of changes) {
			const changed = { ...scope, ...change };
			expectBlocked({ scope: changed, approval: { ...approval, scope: changed } }, 'invalid-scope');
		}
		expectBlocked({ items: [original, redacted, { ...exempt, receivedOn: '2024-04-31' }] }, 'invalid-scope');
	});

	it('withholds the whole receipt on partial coverage, missing originals or duplicate rows', () => {
		const gaps: Partial<ExportReview>[] = [
			{ coverage: 'partial' }, { coverage: 'unknown' }, { items: [] }, { items: [original, redacted] },
			{ items: [original, redacted, original] }, { items: [original, redacted, { ...exempt, originalAvailable: false }] },
			{ approval: { ...approval, entries: [original, redacted] } }
		];
		for (const gap of gaps) expectBlocked(gap, 'incomplete', 'uncertain');
	});

	it('checks permissions and unique audit evidence even for withheld items', () => {
		for (const denied of items) {
			expectBlocked({ items: items.map(item => item === denied ? { ...item, canExport: false } : item) }, 'unauthorized');
		}
		expectBlocked({ items: [original, { ...redacted, redactionVerified: false }, exempt] }, 'audit-unverified', 'uncertain');
		for (const auditId of [0, original.auditId]) {
			expectBlocked({ items: [original, redacted, { ...exempt, auditId }] }, 'audit-unverified', 'uncertain');
		}
		expectBlocked({ items: [exempt], approval: { ...approval, entries: [exempt] } }, 'all-exempt');
	});

	it('invalidates an earlier receipt on closure, revocation or fresh evidence changes', () => {
		const { receipt } = reviewExport(review);
		if (!receipt) throw new Error('Expected a complete review');
		expect(isExportReceiptCurrent(receipt, { ...review, asOf: approval.validThrough })).toBe(true);
		expectBlocked({ caseStatus: 'closed' }, 'case-inactive');
		expectBlocked({ approval: { ...approval, status: 'revoked' } }, 'revoked');
		const changedItems: ExportEvidence[] = [original, redacted, { ...exempt, auditId: 44 }];
		const changes: Partial<ExportReview>[] = [
			{ caseStatus: 'closed' }, { approval: { ...approval, status: 'revoked' } },
			{ approval: { ...approval, approvalId: 52 } }, { canExportOrganization: false },
			{ coverage: 'partial' }, { asOf: '2024-06-14' }, { asOf: '2024-06-17' }, { items: changedItems },
			{ items: [original, { ...redacted, canExport: false }, exempt] }
		];
		for (const change of changes) expect(isExportReceiptCurrent(receipt, { ...review, ...change })).toBe(false);
	});
});
