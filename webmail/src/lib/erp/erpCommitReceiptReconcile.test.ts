import { describe, expect, it } from 'vitest';
import {
	erpCommitReceiptReconcile as apply,
	erpCommitReceiptReconcilePosture,
	type ErpCommitHost,
	type ErpCommitRequest,
	type ErpCommitSnapshot,
} from './erpCommitReceiptReconcile';

function fixture() {
	const host = {
		organizationId: 'org-1', currentCompanyId: 'company-1', subjectId: 'operator-1',
		role: 'operator', today: '2024-06-15', authorizationGeneration: 3,
		operationKey: 'operation-1', requestDigest: 'a'.repeat(64), receiptPolicy: 'durable',
		grant: {
			grantId: 'grant-1', organizationId: 'org-1', companyId: 'company-1',
			subjectId: 'operator-1', documentId: 'document-1', action: 'submit',
			scopeId: 'scope-1', contractVersion: 'v2', effectKey: 'effect-1',
			obligationBasisId: 'basis-1', authorizationGeneration: 3,
			revoked: false, expiresOn: '2024-07-01',
		},
	} satisfies ErpCommitHost;
	const draft = {
		document: {
			organizationId: 'org-1', companyId: 'company-1', documentId: 'document-1',
			revision: 7, status: 'draft', operationKey: null,
			rows: [{ rowKey: 'b', revision: 6 }, { rowKey: 'a', revision: 2 }],
		},
		audits: [], tasks: [], notifications: [], receipts: [],
	} satisfies ErpCommitSnapshot;
	const request = {
		requestKey: 'request-1', documentId: 'document-1', contractVersion: 'v2',
		effectKey: 'effect-1', revision: 7,
		rows: [{ rowKey: 'a', revision: 2 }, { rowKey: 'b', revision: 6 }],
	} satisfies ErpCommitRequest;
	return { host, draft, request };
}

function submit(host: ErpCommitHost, draft: ErpCommitSnapshot, request: ErpCommitRequest) {
	const result = apply(host, draft, request, 'submit');
	if (result.status !== 'committed') throw new Error('Expected a committed fixture');
	return result.snapshot;
}

function expectFrozen(value: unknown): void {
	if (value === null || typeof value !== 'object') return;
	expect(Object.isFrozen(value)).toBe(true);
	for (const item of Object.values(value)) expectFrozen(item);
}

describe('T08.a synthetic ERP commit and receipt reconciliation', () => {
	it('stays off and stages the document, audit, authorized task and intent together', () => {
		expect(erpCommitReceiptReconcilePosture).toEqual({
			enabled: false, g0Status: 'no-go', liveVerification: 'pending',
		});
		expectFrozen(erpCommitReceiptReconcilePosture);
		const { host, draft, request } = fixture();
		const result = apply(host, draft, request, 'submit');
		expectFrozen(result);
		expect(result).toMatchObject({
			status: 'committed', commitStatus: 'committed', acceptanceStatus: 'unconfirmed',
		});
		if (result.status !== 'committed') throw new Error('Missing transaction');
		const { document, audits, tasks, notifications, receipts } = result.snapshot;
		expect(document).toEqual({
			...draft.document, operationKey: host.operationKey, status: 'submitted', revision: 8,
			rows: [{ rowKey: 'a', revision: 3 }, { rowKey: 'b', revision: 7 }],
		});
		expect(audits).toMatchObject([{
			writer: 'owning-reducer', revision: 8, operationKey: host.operationKey, subjectId: host.subjectId,
		}]);
		expect(tasks).toMatchObject([{
			organizationId: 'org-1', companyId: 'company-1', subjectId: 'operator-1',
			documentId: 'document-1', action: 'submit', scopeId: 'scope-1', contractVersion: 'v2',
			effectKey: 'effect-1', grantId: 'grant-1', obligationBasisId: 'basis-1',
			requestDigest: host.requestDigest, operationKey: host.operationKey,
			authorizationGeneration: 3, leaseGeneration: 0, commitStatus: 'committed',
			acceptanceStatus: 'unconfirmed',
		}]);
		expect(notifications).toEqual([{
			operationKey: host.operationKey, taskRef: tasks[0].taskRef, effectKey: 'effect-1', status: 'intent',
		}]);
		expect(receipts).toStrictEqual([{
			operationKey: host.operationKey, requestKey: request.requestKey, commitStatus: 'committed',
		}]);
		expect({ host, draft, request }).toEqual(fixture());
		host.grant.scopeId = 'changed';
		draft.document.rows[0].revision = 25;
		request.rows.reverse();
		request.requestKey = 'changed';
		expect(tasks[0].scopeId).toBe('scope-1');
		expect(document.rows[1].revision).toBe(7);
		expect(receipts[0].requestKey).toBe('request-1');
	});

	it('publishes nothing on last-row failure and cannot reconcile an uncommitted draft', () => {
		const { host, draft, request } = fixture();
		const result = apply(host, draft, request, 'fail-last-row');
		expect(result).toStrictEqual({ status: 'rolled-back', commitStatus: 'not-committed' });
		expectFrozen(result);
		expect(draft).toEqual(fixture().draft);
		expect(apply(host, draft, request, 'reconcile')).toMatchObject({
			status: 'rejected', reason: 'missing-receipt', commitStatus: 'unknown',
		});
	});

	it('recovers the original fact after a lost reply without emitting another transaction', () => {
		const { host, draft, request } = fixture();
		const saved = submit(host, draft, request);
		const restored = structuredClone(saved);
		request.rows.reverse();
		for (const attempt of ['reconcile', 'submit'] as const) {
			const result = apply(host, restored, request, attempt);
			expectFrozen(result);
			expect(result).toStrictEqual({
				status: 'reconciled', operationKey: 'operation-1', documentId: 'document-1',
				revision: 8, taskRef: saved.tasks[0].taskRef, effectKey: 'effect-1',
				commitStatus: 'committed', acceptanceStatus: 'unconfirmed',
			});
		}
		expect(restored).toEqual(saved);
		expect(Object.isFrozen(restored.tasks[0])).toBe(false);
	});

	it('retains no ordinary receipt and judges a second command against submitted state', () => {
		const { host, draft, request } = fixture();
		const ordinary = { ...host, receiptPolicy: 'ordinary' } as const;
		const saved = submit(ordinary, draft, request);
		expect(saved.receipts).toEqual([]);
		expect(apply(ordinary, saved, request, 'submit')).toMatchObject({
			status: 'rejected', reason: 'already-submitted',
		});
		expect(apply(ordinary, saved, request, 'reconcile')).toMatchObject({
			status: 'rejected', reason: 'missing-receipt',
		});
	});

	it('checks current authority before both commit and lookup', () => {
		const { host, draft, request } = fixture();
		const saved = submit(host, draft, request);
		const denied: readonly ErpCommitHost[] = [
			{ ...host, role: 'viewer' }, { ...host, role: 'unknown' as ErpCommitHost['role'] },
			{ ...host, organizationId: 'other' }, { ...host, currentCompanyId: 'other' },
			{ ...host, subjectId: 'other' }, { ...host, authorizationGeneration: 4 },
			{ ...host, today: '2024-02-30' }, { ...host, today: '2024-07-01' },
			{ ...host, grant: { ...host.grant, revoked: true } },
			{ ...host, grant: { ...host.grant, expiresOn: '2024-06-10' } },
			{ ...host, grant: { ...host.grant, companyId: 'other' } },
			{ ...host, grant: { ...host.grant, action: 'other' as 'submit' } },
		];
		for (const context of denied) {
			for (const attempt of ['submit', 'reconcile'] as const) {
				const result = apply(context, attempt === 'submit' ? draft : saved, request, attempt);
				expect(result).toStrictEqual({
					status: 'rejected', reason: 'unauthorized', commitStatus: 'unknown',
				});
				expectFrozen(result);
			}
		}
	});

	it('rejects same-key input changes and attempts to substitute the granted effect or task', () => {
		const { host, draft, request } = fixture();
		const saved = submit(host, draft, request);
		const changed = [
			{ ...request, documentId: 'other' }, { ...request, contractVersion: 'v3' },
			{ ...request, effectKey: 'other' }, { ...request, taskRef: 'replacement' },
			{ ...request, requestKey: request.effectKey }, { ...request, revision: 6 },
			{ ...request, rows: [request.rows[0], { rowKey: 'b', revision: 5 }] },
			{ ...request, rows: [request.rows[0], { rowKey: 'c', revision: 6 }] },
			{ ...request, rows: [request.rows[0], request.rows[0]] },
			{ ...request, rows: [request.rows[0]] }, { ...request, rows: [] },
		];
		for (const input of changed) {
			expect(apply(host, draft, input, 'submit').status).toBe('rejected');
			expect(apply(host, saved, input, 'reconcile').status).toBe('rejected');
		}
		for (const context of [
			{ ...host, requestDigest: 'b'.repeat(64) }, { ...host, operationKey: 'other' },
			{ ...host, grant: { ...host.grant, scopeId: 'other' } },
		]) {
			expect(apply(context, saved, request, 'submit').status).toBe('rejected');
		}
	});

	it('requires exactly one matching record of each kind before returning a saved result', () => {
		const { host, draft, request } = fixture();
		const saved = submit(host, draft, request);
		const { document, audits, tasks, notifications, receipts } = saved;
		const conflicts: readonly Partial<ErpCommitSnapshot>[] = [
			{ receipts: [] }, { receipts: [...receipts, ...receipts] },
			{ receipts: [{ ...receipts[0], requestKey: 'other' }] },
			{ audits: [] }, { audits: [...audits, ...audits] }, { tasks: [] },
			{ tasks: [...tasks, ...tasks] }, { notifications: [] },
			{ notifications: [...notifications, ...notifications] },
			{ notifications: [{ ...notifications[0], taskRef: 'replacement' }] },
			{ audits: [{ ...audits[0], revision: 9 }] },
			{ tasks: [{ ...tasks[0], companyId: 'other' }] },
			{ tasks: [{ ...tasks[0], taskRef: 'replacement' }] },
			{ tasks: [{ ...tasks[0], acceptanceStatus: 'received' as 'unconfirmed' }] },
			{ document: { ...document, operationKey: 'other' } },
			{ document: { ...document, rows: [document.rows[0], document.rows[0]] } },
			{ document: { ...document, status: 'unknown' as 'draft' } },
		];
		for (const patch of conflicts) {
			for (const attempt of ['submit', 'reconcile'] as const) {
				expect(apply(host, { ...saved, ...patch }, request, attempt).status).toBe('rejected');
			}
		}
		expect(apply(host, { ...draft, tasks }, request, 'submit').status).toBe('rejected');
	});

	it.each([NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER])(
		'rejects invalid or overflowing revision %s even when both sides agree', revision => {
			const { host, draft, request } = fixture();
			draft.document.rows[0].revision = revision;
			request.rows[1].revision = revision;
			expect(apply(host, draft, request, 'submit').status).toBe('rejected');
		},
	);

	it('rejects malformed IDs, digest and unknown runtime modes', () => {
		const { host, draft, request } = fixture();
		for (const id of ['', ' ', 'id\n', 'id:part', 'x'.repeat(97)]) {
			expect(apply(host, draft, { ...request, requestKey: id }, 'submit').status).toBe('rejected');
			const grant = { ...host.grant, obligationBasisId: id };
			expect(apply({ ...host, grant }, draft, request, 'submit').status).toBe('rejected');
		}
		expect(apply({ ...host, requestDigest: 'bad' }, draft, request, 'submit').status).toBe('rejected');
		expect(apply(host, draft, request, 'unknown' as 'submit').status).toBe('rejected');
		const policy = { ...host, receiptPolicy: 'unknown' as 'durable' };
		expect(apply(policy, draft, request, 'submit').status).toBe('rejected');
	});
});
