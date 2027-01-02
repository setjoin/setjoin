import { assert, beforeEach, describe, expect, it, vi } from 'vitest';
import {
	createV034Phase2Client,
	V034RequestError,
	type V034Request,
	type V034Routes
} from '$lib/api/erp/v034Phase2';
import { httpRequest, problemFromResponse } from '$lib/http';
import { validateCompanyTx, type CompanyMembership } from '../company-context/companyTx';
import {
	validateConsolidationPreview,
	type ConsolidationScope,
	type ConsolidationSnapshot,
	type IntercompanyBalance
} from '../group-consolidation/preview';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const routes = {
	erp_migration_batch_create: '/api/fixture/batches',
	erp_migration_mapping_add: '/api/fixture/mappings',
	erp_migration_batch_transition: '/api/fixture/batches/state',
	erp_consolidation_group_create: '/api/fixture/groups',
	erp_intercompany_elimination_post: '/api/fixture/eliminations',
	erp_group_consolidation_totals: '/api/fixture/totals',
	erp_fixed_asset_register: '/api/fixture/assets',
	erp_fixed_asset_depreciate: '/api/fixture/depreciation',
	erp_payroll_run_prepare: '/api/fixture/payroll',
	erp_payroll_run_approve: '/api/fixture/payroll/approve',
	erp_helpdesk_ticket_create: '/api/fixture/tickets',
	erp_helpdesk_ticket_transition: '/api/fixture/tickets/state',
	erp_custom_field_define: '/api/fixture/fields'
} satisfies V034Routes;

const client = createV034Phase2Client(routes);
const send = vi.mocked(httpRequest);
const company = { tenantId: '41', companyId: '9007199254740993' };
const counterpartyCompanyId = '9007199254740992';
const group = { ...company, groupId: '71' };
const entry = {
	...group, counterpartyCompanyId, referenceKey: 'IC-101', debitMinor: 125001, creditMinor: 125001
} satisfies V034Request<'erp_intercompany_elimination_post'>;

const north: CompanyMembership = {
	userId: '17', companyId: company.companyId, companyName: 'North',
	status: 'active', roles: ['cfo', 'group_consolidation']
};
const south: CompanyMembership = { ...north, companyId: counterpartyCompanyId, companyName: 'South' };
const read = {
	enabled: true, userId: north.userId, memberships: [north, south],
	activeCompanyId: north.companyId, targetCompanyId: south.companyId, operation: 'read'
} as const;
const balance: IntercompanyBalance = {
	tenantId: company.tenantId, creditorId: company.companyId, debtorId: counterpartyCompanyId,
	reference: entry.referenceKey, currency: 'CNY',
	receivableMinor: entry.debitMinor, payableMinor: entry.creditMinor
};
const snapshot: ConsolidationSnapshot = {
	scopeKey: 'group-71-v1', tenantId: company.tenantId, activeCompanyId: company.companyId,
	asOf: '2026-12-31', currency: balance.currency,
	balances: [
		balance,
		{ ...balance, reference: 'IC-102', receivableMinor: 101, payableMinor: 100 },
		{ ...balance, reference: 'IC-103', receivableMinor: 100, payableMinor: 101 }
	]
};

beforeEach(() => {
	send.mockReset();
});

describe('Intercompany eliminations (#1965)', () => {
	it('posts against the newly created local group while keeping the counterparty out of the header', async () => {
		send.mockResolvedValueOnce(Response.json('71')).mockResolvedValueOnce(Response.json('81'));
		const groupId = await client.consolidationGroupCreate({
			...company, groupCode: 'G', currencyCode: 'CNY'
		}, { enabled: true, idempotencyKey: 'group-G' });
		expect(groupId).toBe('71');
		await expect(client.intercompanyEliminationPost({ ...entry, groupId }, {
			enabled: true, idempotencyKey: 'post-IC-101'
		})).resolves.toBe('81');

		expect(send).toHaveBeenNthCalledWith(1, routes.erp_consolidation_group_create, expect.objectContaining({
			body: JSON.stringify({ ...company, groupCode: 'G', currencyCode: 'CNY' })
		}));
		expect(send).toHaveBeenNthCalledWith(2, routes.erp_intercompany_elimination_post, expect.objectContaining({
			method: 'POST', cache: 'no-store', body: JSON.stringify(entry),
			headers: {
				'X-Tenant-Id': company.tenantId, 'X-Company-Id': company.companyId,
				'content-type': 'application/json', 'Idempotency-Key': 'post-IC-101'
			}
		}));
		expect(send).toHaveBeenCalledTimes(2);
	});

	it('rejects caller-supplied authority on both writes and reads before dispatch', async () => {
		const post = { ...entry, role: 'accountant' };
		const totals = { ...group, readOnly: true };
		await expect(client.intercompanyEliminationPost(post, { enabled: true }))
			.rejects.toThrow('Unexpected ERP request field');
		await expect(client.groupConsolidationTotals(totals, { enabled: true }))
			.rejects.toThrow('Unexpected ERP request field');
		expect(send).not.toHaveBeenCalled();
	});

	it('surfaces a server refusal to post without replaying or exposing report details', async () => {
		const refusal = await problemFromResponse(Response.json({
			code: 'forbidden', detail: entry.referenceKey, groupId: group.groupId, retryable: false
		}, { status: 403 }));
		send.mockRejectedValueOnce(refusal);
		const error = await client.intercompanyEliminationPost(entry, { enabled: true })
			.catch((reason: unknown) => reason);
		assert(error instanceof V034RequestError);
		expect(error.problem).toStrictEqual({ status: 403, code: 'forbidden', retryable: false });
		expect(JSON.stringify(error)).not.toContain(entry.referenceKey);
		expect(send).toHaveBeenCalledExactlyOnceWith(routes.erp_intercompany_elimination_post,
			expect.objectContaining({ body: JSON.stringify(entry), onError: problemFromResponse }));
	});
});

describe('Read-only group consolidation (#1965)', () => {
	it('limits a dual-role reader to consolidation and never nets discrepancies across references', () => {
		const { tx } = validateCompanyTx(read);
		assert(tx);
		expect(tx.roles).toEqual(['group_consolidation']);
		expect(tx.readOnly).toBe(true);
		expect(validateCompanyTx({ ...read, operation: 'write' })).toStrictEqual({ tx: null, denial: 'readOnly' });
		const scope: ConsolidationScope = {
			scopeKey: snapshot.scopeKey, tenantId: company.tenantId, activeCompanyId: tx.activeCompanyId,
			companyIds: [tx.activeCompanyId, tx.targetCompanyId], role: tx.roles[0], readOnly: tx.readOnly
		};
		expect(validateConsolidationPreview(true, scope, snapshot)).toMatchObject({
			status: 'review', reviewCount: 2, totalMinor: 125001n,
			rows: [
				{ reference: 'IC-101', eliminationMinor: 125001 },
				{ reference: 'IC-102', eliminationMinor: null },
				{ reference: 'IC-103', eliminationMinor: null }
			]
		});
		for (const change of [{ role: 'cfo' }, { readOnly: false }, { scopeKey: 'group-71-v2' }]) {
			expect(validateConsolidationPreview(true, { ...scope, ...change }, snapshot))
				.toStrictEqual({ status: 'unavailable' });
		}
	});

	it('cannot borrow the target company grant or use consolidation alone for a local write', () => {
		expect(validateCompanyTx({ ...read, memberships: [{ ...north, roles: ['cfo'] }, south] }))
			.toStrictEqual({ tx: null, denial: 'groupRequired' });
		expect(validateCompanyTx({
			...read, memberships: [{ ...north, roles: ['group_consolidation'] }, south],
			targetCompanyId: north.companyId, operation: 'write'
		})).toStrictEqual({ tx: null, denial: 'readOnly' });
	});

	it('reads exact aggregate amounts without a command key and discards a revoked refresh', async () => {
		const totals = [{ currencyCode: 'CNY', debitMinor: '9223372036854775809', creditMinor: '9223372036854775809' }];
		let target = south;
		const stillCurrent = () => validateCompanyTx({ ...read, memberships: [north, target] }).tx !== null;
		const options = { enabled: true, stillCurrent, idempotencyKey: 'post-IC-101' };
		send.mockResolvedValueOnce(Response.json(totals));
		await expect(client.groupConsolidationTotals(group, options)).resolves.toStrictEqual(totals);
		expect(send).toHaveBeenCalledExactlyOnceWith(routes.erp_group_consolidation_totals, expect.objectContaining({
			method: 'POST', cache: 'no-store', body: JSON.stringify(group), stillCurrent
		}));
		expect(send.mock.calls[0][1]?.headers).toStrictEqual({
			'X-Tenant-Id': company.tenantId, 'X-Company-Id': company.companyId, 'content-type': 'application/json'
		});

		const response = Response.json(totals);
		send.mockResolvedValueOnce(response);
		const pending = client.groupConsolidationTotals(group, options);
		expect(send).toHaveBeenCalledTimes(2);
		target = { ...south, status: 'revoked' };
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});
});
