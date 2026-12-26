import { describe, expect, it } from 'vitest';
import {
	erpCompanyTableCatalog, erpCompanyTransactionPosture, modelErpCompanyTransactionBoundary,
	type ErpCompanyAttempt, type ErpCompanyTransactionScenario
} from './erpCompanyTransactionBoundary';

const owner = {
	organizationId: 'org-1', companyId: 'company-a', userId: 'user-1', mailboxId: 'mailbox-1'
} as const;
const grant = {
	organizationId: owner.organizationId, userId: owner.userId, companyId: owner.companyId,
	grantId: 'grant-a', membershipRevision: 3, role: 'editor', status: 'active', expiresOn: '2024-07-01'
} as const;
const otherGrant = { ...grant, companyId: 'company-b', grantId: 'grant-b' } as const;
const current = {
	...owner, deviceId: 'device-1', selectionGeneration: 4, grants: [grant, otherGrant]
} as const;
const documentA = { ...owner, documentId: 'sample-1', revision: 2, title: 'Alpha' } as const;
const documentB = { ...documentA, companyId: otherGrant.companyId, title: 'Beta' } as const;
const target = {
	...owner, deviceId: current.deviceId, operationId: 'read-a', documentId: documentA.documentId,
	expectedRevision: 2, action: 'read', fields: ['title']
} as const;
const receipt = {
	...target, source: 'public-http/PolicyGate', verified: true, selectionGeneration: 4,
	grantId: grant.grantId, membershipRevision: 3, role: 'editor'
} as const;
const read = {
	current, on: '2024-06-15', receipt, request: { ...target, title: null }, finish: 'commit'
} as const satisfies ErpCompanyAttempt;
const update = {
	...read,
	receipt: { ...receipt, operationId: 'edit-a', action: 'update' },
	request: { ...read.request, operationId: 'edit-a', action: 'update', title: 'Revised' }
} as const satisfies ErpCompanyAttempt;
const changed = { operationId: 'read-b', companyId: otherGrant.companyId } as const;
const readB = {
	...read,
	current: { ...current, companyId: changed.companyId, selectionGeneration: 5 },
	receipt: { ...receipt, ...changed, selectionGeneration: 5, grantId: otherGrant.grantId },
	request: { ...read.request, ...changed }
} as const satisfies ErpCompanyAttempt;
const install = {
	phase: 'install', role: 'setjoin_app', ownsTables: false, superuser: false, bypassRls: false,
	tables: erpCompanyTableCatalog
} as const;
const scenario = {
	install, reconfigure: { ...install, phase: 'reconfigure' }, connectionId: 'pool-1',
	documents: [documentA, documentB], attempts: [read]
} as const satisfies ErpCompanyTransactionScenario;

function replay(...attempts: readonly ErpCompanyAttempt[]) {
	const result = modelErpCompanyTransactionBoundary({ ...scenario, attempts });
	if (result.status !== 'replayed') throw new Error(result.reason);
	expect(result).toMatchObject(erpCompanyTransactionPosture);
	for (const step of result.results) {
		expect(step.connection).toEqual({ connectionId: 'pool-1', state: 'returned', companyId: null });
	}
	return result.results;
}

function expectDenied(attempt: unknown, reason: string) {
	const [result] = replay(attempt as ErpCompanyAttempt);
	expect(result).toEqual({
		status: 'denied', reason, row: null, transaction: null,
		connection: { connectionId: 'pool-1', state: 'returned', companyId: null }
	});
}

function expectBlocked(input: unknown, reason: string) {
	expect(modelErpCompanyTransactionBoundary(input as ErpCompanyTransactionScenario)).toEqual({
		...erpCompanyTransactionPosture, status: 'blocked', reason
	});
}

describe('T04 synthetic CompanyTx', () => {
	it('stays off and binds the receipt to the complete key, writer and revisions', () => {
		expect(erpCompanyTransactionPosture).toEqual({
			stage: 0, enabled: false, g0Status: 'no-go', liveVerification: 'pending'
		});
		const [before, written, after] = replay(read, update, {
			...read,
			request: { ...read.request, operationId: 'after', expectedRevision: 3 },
			receipt: { ...receipt, operationId: 'after', expectedRevision: 3 }
		});
		expect(before).toMatchObject({ status: 'committed', row: documentA, transaction: { writer: null } });
		expect(written.transaction).toEqual({
			source: 'public-http/PolicyGate', deviceId: 'device-1', selectionGeneration: 4,
			grantId: 'grant-a', membershipRevision: 3, role: 'editor',
			key: { ...owner, documentId: 'sample-1' }, operationId: 'edit-a', action: 'update',
			fields: ['title'], expectedRevision: 2, lockOrder: ['membership', 'sample_document'], writer: 'user-1'
		});
		expect(written.row).toEqual({ ...documentA, revision: 3, title: 'Revised' });
		expect(after.row).toEqual(written.row);
	});

	it('uses authenticated ownership for creation and fences deletes and key reuse', () => {
		const key = { documentId: 'sample-2', operationId: 'new', expectedRevision: 0, action: 'create' } as const;
		const create = {
			...read, request: { ...read.request, ...key, title: 'New' }, receipt: { ...receipt, ...key }
		};
		const remove = {
			documentId: key.documentId, operationId: 'remove', expectedRevision: 1, action: 'delete', fields: []
		} as const;
		const lookup = { documentId: key.documentId, operationId: 'lookup', expectedRevision: 1 };
		const [created, deleted, missing, recreated] = replay(
			create,
			{ ...read, request: { ...read.request, ...remove }, receipt: { ...receipt, ...remove } },
			{ ...read, request: { ...read.request, ...lookup }, receipt: { ...receipt, ...lookup } },
			{ ...create, request: { ...create.request, operationId: 'again' }, receipt: { ...create.receipt, operationId: 'again' } }
		);
		expect(created.row).toEqual({ ...owner, documentId: 'sample-2', title: 'New', revision: 1 });
		expect(deleted).toMatchObject({ status: 'committed', row: null, transaction: { action: 'delete' } });
		expect(missing).toMatchObject({ status: 'denied', reason: 'row', row: null });
		expect(recreated).toMatchObject({ status: 'denied', reason: 'row', row: null });
		expectDenied({ ...create, request: { ...create.request, userId: 'user-2' } }, 'scope');
		expectDenied({ ...create, request: { ...create.request, ownerId: 'user-2' } }, 'request');
	});

	it('returns the connection after rollback, denial and commit without carrying scope forward', () => {
		const noScope = {
			...read, current: null, request: { ...read.request, operationId: 'unbound' },
			receipt: { ...receipt, operationId: 'unbound' }
		};
		const [rolledBack, denied, unchanged, switched, stale] = replay(
			{ ...update, finish: 'rollback' }, noScope, read, readB,
			{ ...update, current: readB.current, request: { ...update.request, operationId: 'stale' },
				receipt: { ...update.receipt, operationId: 'stale' } }
		);
		expect(rolledBack).toMatchObject({ status: 'rolled-back', row: null });
		expect(denied).toMatchObject({ status: 'denied', reason: 'scope', row: null });
		expect(unchanged.row).toEqual(documentA);
		expect(switched.row).toEqual(documentB);
		expect(stale).toMatchObject({ status: 'denied', reason: 'scope', row: null });
		expect(replay(update, readB)[1].row).toEqual(documentB);
	});

	it.each(['organizationId', 'userId', 'mailboxId', 'deviceId', 'companyId'] as const)(
		'rejects a substituted %s even with matching request and receipt', field => {
			const patch = { [field]: field === 'companyId' ? otherGrant.companyId : 'other' };
			for (const attempt of [read, update]) {
				expectDenied({
					...attempt, receipt: { ...attempt.receipt, ...patch }, request: { ...attempt.request, ...patch }
				}, 'scope');
			}
		}
	);

	it('keeps user and mailbox ownership in the row lookup even for another valid selection', () => {
		for (const selection of [
			{ userId: 'user-2', mailboxId: owner.mailboxId },
			{ userId: owner.userId, mailboxId: 'mailbox-2' }
		]) {
			const grants = [{ ...grant, userId: selection.userId }];
			for (const attempt of [read, update]) {
				expectDenied({
					...attempt, current: { ...current, ...selection, grants },
					receipt: { ...attempt.receipt, ...selection }, request: { ...attempt.request, ...selection }
				}, 'row');
			}
		}
	});

	it('rechecks membership and row revisions on the same connection after a write', () => {
		const revoked = {
			...read, current: { ...current, grants: [{ ...grant, status: 'revoked' }] },
			request: { ...read.request, operationId: 'revoked', expectedRevision: 3 },
			receipt: { ...receipt, operationId: 'revoked', expectedRevision: 3 }
		} as const;
		const [, stale, denied] = replay(update, read, revoked);
		expect(stale).toMatchObject({ status: 'denied', reason: 'row', row: null });
		expect(denied).toMatchObject({ status: 'denied', reason: 'grant', row: null });
	});

	it('requires an exact verified public entry receipt for each operation', () => {
		expectDenied({ ...read, receipt: null }, 'receipt');
		expectDenied({ ...read, current: { ...current, selectionGeneration: 5 } }, 'receipt');
		for (const patch of [
			{ verified: false }, { source: 'direct' }, { deviceId: 'other' }, { operationId: 'other' },
			{ documentId: 'other' }, { action: 'update' }, { expectedRevision: 1 }, { selectionGeneration: 3 },
			{ fields: [] }, { fields: ['title', 'title'] }, { fields: ['companyId'] }
		]) expectDenied({ ...read, receipt: { ...receipt, ...patch } }, 'receipt');
	});

	it('checks current grants, their exclusive expiry date and reader restrictions', () => {
		const reader = { ...current, grants: [{ ...grant, role: 'reader' }] } as const;
		expect(replay({ ...read, current: reader, receipt: { ...receipt, role: 'reader' } })[0].row).toEqual(documentA);
		expectDenied({ ...update, current: reader, receipt: { ...update.receipt, role: 'reader' } }, 'grant');
		for (const grants of [
			[], [otherGrant], [grant, grant], [grant, { ...otherGrant, grantId: grant.grantId }],
			[grant, { ...grant, grantId: 'another', status: 'revoked' }],
			[{ ...grant, organizationId: 'other' }], [{ ...grant, userId: 'other' }],
			[{ ...grant, status: 'revoked' }], [{ ...grant, membershipRevision: 4 }],
			[{ ...grant, expiresOn: read.on }], [{ ...grant, expiresOn: '2024-06-14' }],
			[{ ...grant, expiresOn: '2024-02-30' }], [{ ...grant, grantId: '' }],
			[{ ...grant, role: 'owner' }], [{ ...grant, status: 'unknown' }]
		]) expectDenied({ ...read, current: { ...current, grants } }, 'grant');
		expectDenied({ ...read, receipt: { ...receipt, grantId: otherGrant.grantId } }, 'grant');
	});

	it('checks row revisions, existence and safe increments for each action', () => {
		for (const patch of [
			{ action: 'read', expectedRevision: 1, title: null, fields: ['title'] },
			{ action: 'create', expectedRevision: 0, title: 'Duplicate', fields: ['title'] },
			{ action: 'update', expectedRevision: 3, title: 'Stale', fields: ['title'] },
			{ action: 'delete', expectedRevision: 1, title: null, fields: [] }
		]) {
			const { action, expectedRevision, fields } = patch;
			expectDenied({ ...read, request: { ...read.request, ...patch },
				receipt: { ...receipt, action, expectedRevision, fields } }, 'row');
		}
		const expectedRevision = Number.MAX_SAFE_INTEGER;
		const overflow = modelErpCompanyTransactionBoundary({
			...scenario, documents: [{ ...documentA, revision: expectedRevision }],
			attempts: [{ ...update, request: { ...update.request, expectedRevision },
				receipt: { ...update.receipt, expectedRevision } }]
		});
		expect(overflow).toMatchObject({ results: [{ status: 'denied', reason: 'row', row: null }] });
	});

	it('rejects invalid identifiers, dates, numbers, fields and unknown runtime values', () => {
		for (const documentId of ['', ' bad', 'a/b', 'a\n', 'x'.repeat(65)]) {
			expectDenied({ ...read, request: { ...read.request, documentId } }, 'request');
		}
		for (const n of [NaN, Infinity, -Infinity, 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
			expectDenied({ ...read, request: { ...read.request, expectedRevision: n } }, 'request');
			expectDenied({ ...read, current: { ...current, selectionGeneration: n } }, 'scope');
			expectDenied({ ...read, current: { ...current, grants: [{ ...grant, membershipRevision: n }] } }, 'grant');
			expectBlocked({ ...scenario, documents: [{ ...documentA, revision: n }] }, 'documents');
		}
		for (const patch of [
			{ fields: ['title', 'title'] }, { fields: ['userId'] }, { action: 'merge' }, { title: ' ' }
		]) expectDenied({ ...update, request: { ...update.request, ...patch } }, 'request');
		expectDenied({ ...read, on: '2024-06-31' }, 'request');
		expectDenied({ ...read, finish: 'unknown' }, 'request');
	});

	it('blocks duplicate or contradictory snapshots and operation numbers before replay', () => {
		expectBlocked({ ...scenario, attempts: [] }, 'attempts');
		expectBlocked({ ...scenario, attempts: [read, read] }, 'attempts');
		expectBlocked({ ...scenario, connectionId: '' }, 'attempts');
		expectBlocked({ ...scenario, documents: [documentA, { ...documentA, revision: 3 }] }, 'documents');
	});

	it.each(['install', 'reconfigure'] as const)('requires least privilege and exact table rules at %s', phase => {
		const db = scenario[phase];
		const [sample, user, mailbox] = db.tables;
		expectBlocked({ ...scenario, [phase]: null }, 'database');
		for (const patch of [
			{ role: 'owner' }, { superuser: true }, { ownsTables: true }, { bypassRls: true },
			{ phase: 'unknown' }, { tables: [sample, user] }, { tables: [sample, user, user] },
			{ tables: [sample, { ...user, update: 'owned-key' }, mailbox] },
			{ tables: [sample, user, { ...mailbox, select: 'authenticated-user' }] }
		]) expectBlocked({ ...scenario, [phase]: { ...db, ...patch } }, 'database');
		for (const property of ['securityClass', 'rls', 'forceRls', 'select', 'insert', 'update', 'delete']) {
			const tables = [{ ...sample, [property]: false }, user, mailbox];
			expectBlocked({ ...scenario, [phase]: { ...db, tables } }, 'database');
		}
	});

	it('deeply freezes detached output and leaves every caller fixture mutable', () => {
		const input = structuredClone(scenario);
		const output = modelErpCompanyTransactionBoundary(input);
		function checkTree(value: unknown, frozen: boolean) {
			if (value === null || typeof value !== 'object') return;
			expect(Object.isFrozen(value)).toBe(frozen);
			for (const item of Object.values(value)) checkTree(item, frozen);
		}
		checkTree(input, false);
		checkTree(output, true);
		checkTree(erpCompanyTableCatalog, true);
		expect(input).toEqual(scenario);
		Object.assign(input.documents[0], { title: 'Later edit' });
		expect(output).toMatchObject({ results: [{ row: documentA }] });
	});
});
