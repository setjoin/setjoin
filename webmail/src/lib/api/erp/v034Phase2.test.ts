import { assert, beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import { expectGatewayPathGap } from './gatewayPaths.test-support';
import {
	createV034Phase2Client,
	V034RequestError,
	type V034Options,
	type V034Reducer,
	type V034Request,
	type V034Routes
} from './v034Phase2';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

// Fixture paths are deliberately independent of the SQL function names.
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
const maxId = '9223372036854775807';
const scope = { tenantId: '9007199254740993', companyId: '9223372036854775806' };
const options = { enabled: true, idempotencyKey: 'Phase2:Case-1' };
const batch = { ...scope, sourceRef: 'import-01' };
const mapping = { ...scope, batchId: '3', entityKind: 'party', legacyId: '0004', targetId: maxId };
const group = { ...scope, groupId: maxId };
const asset = { ...scope, assetId: '8', month: 1 };
const total = { currencyCode: 'CNY', debitMinor: '9223372036854775808', creditMinor: '9223372036854775808' };

beforeEach(() => {
	send.mockReset();
});

function contract<R extends V034Reducer, Result>(
	reducer: R,
	call: (request: V034Request<R>, options?: V034Options) => Promise<Result>,
	request: V034Request<R>,
	result: NoInfer<Result>
) {
	it(reducer, async () => {
		const signal = new AbortController().signal;
		const stillCurrent = () => true;
		send.mockResolvedValueOnce(Response.json(result));
		const body = JSON.stringify(request);
		await expect(call(request, { ...options, signal, stillCurrent })).resolves.toStrictEqual(result);
		expect(send).toHaveBeenCalledExactlyOnceWith(routes[reducer], {
			method: 'POST',
			cache: 'no-store',
			headers: {
				'X-Tenant-Id': scope.tenantId,
				'X-Company-Id': scope.companyId,
				'content-type': 'application/json',
				...(reducer === 'erp_group_consolidation_totals' ? {} : { 'Idempotency-Key': options.idempotencyKey })
			},
			body,
			signal,
			stillCurrent,
			onError: problemFromResponse
		});
		expect(JSON.stringify(request)).toBe(body);
	});

	it(reducer + ' is off by default', async () => {
		await expect(call(request)).rejects.toThrow('ERP is disabled');
		expect(send).not.toHaveBeenCalled();
	});
}

describe('V034 CompanyTx wire contracts', () => {
	it('maps the gateway path gap for V034', async () => {
		await expectGatewayPathGap(34, routes, 'erp_migration_batch_create',
			bindings => createV034Phase2Client(bindings).migrationBatchCreate(batch, options), send);
	});

	contract('erp_migration_batch_create', client.migrationBatchCreate, batch, maxId);
	contract('erp_migration_mapping_add', client.migrationMappingAdd, mapping, '7');
	contract('erp_migration_batch_transition', client.migrationBatchTransition,
		{ ...scope, batchId: '3', state: 'frozen' }, null);
	contract('erp_consolidation_group_create', client.consolidationGroupCreate,
		{ ...scope, groupCode: 'G', currencyCode: 'CNY' }, '4');
	contract('erp_intercompany_elimination_post', client.intercompanyEliminationPost, {
		...group, counterpartyCompanyId: maxId, referenceKey: 'elim-01', debitMinor: 30, creditMinor: 30
	}, '5');
	contract('erp_group_consolidation_totals', client.groupConsolidationTotals, group, [total]);
	contract('erp_fixed_asset_register', client.fixedAssetRegister, {
		...scope, assetCode: 'A', acquisitionCostMinor: 1001, salvageValueMinor: 100,
		usefulLifeMonths: 3, depreciationMethod: 'straight_line'
	}, '8');
	contract('erp_fixed_asset_depreciate', client.fixedAssetDepreciate, asset, 0);
	contract('erp_payroll_run_prepare', client.payrollRunPrepare, {
		...scope, periodStart: '2026-01-01', periodEnd: '2026-01-31',
		grossMinor: 100, socialMinor: 10, taxMinor: 5, netMinor: 85
	}, '9');
	contract('erp_payroll_run_approve', client.payrollRunApprove, { ...scope, runId: '9' }, null);
	contract('erp_helpdesk_ticket_create', client.helpdeskTicketCreate, {
		...scope, subject: 'Review', priority: 'high', dueAt: '2026-03-01T12:30:00+08:00', assigneeUserId: maxId
	}, '10');
	contract('erp_helpdesk_ticket_transition', client.helpdeskTicketTransition,
		{ ...scope, ticketId: '10', state: 'in_progress' }, null);
	contract('erp_custom_field_define', client.customFieldDefine,
		{ ...scope, entityKind: 'party', fieldKey: 'region', fieldType: 'text' }, '11');
});

describe('V034 migration batch receipts', () => {
	const enabled = { enabled: true };

	it('keeps the staging batch ID through mapping, freeze and cutover with a fresh client', async () => {
		send.mockResolvedValueOnce(Response.json(maxId))
			.mockResolvedValueOnce(Response.json('7'))
			.mockResolvedValueOnce(Response.json(null))
			.mockResolvedValueOnce(Response.json(null))
			.mockResolvedValueOnce(Response.json(null));

		const batchId = await client.migrationBatchCreate(batch, enabled);
		expect(batchId).toBe(maxId);
		const row = Object.freeze({
			...scope, batchId, entityKind: 'party', legacyId: '0007-北', targetId: '9007199254740995'
		});
		await expect(client.migrationMappingAdd(row, enabled)).resolves.toBe('7');
		const frozen = { ...scope, batchId, state: 'frozen' };
		await expect(client.migrationBatchTransition(frozen, enabled)).resolves.toBeNull();

		const resumed = createV034Phase2Client(routes);
		const cutover = { ...scope, batchId, state: 'cutover' };
		const rollback = { ...scope, batchId, state: 'rolled_back' };
		await expect(resumed.migrationBatchTransition(cutover, enabled)).resolves.toBeNull();
		await expect(resumed.migrationBatchTransition(rollback, enabled)).resolves.toBeNull();

		expect(send.mock.calls.map(([path, init]) => [path, init?.body])).toStrictEqual([
			[routes.erp_migration_batch_create, JSON.stringify(batch)],
			[routes.erp_migration_mapping_add, JSON.stringify(row)],
			[routes.erp_migration_batch_transition, JSON.stringify(frozen)],
			[routes.erp_migration_batch_transition, JSON.stringify(cutover)],
			[routes.erp_migration_batch_transition, JSON.stringify(rollback)]
		]);
	});

	it('keeps headers and JSON in sync when switching scopes and back', async () => {
		const requests = [
			batch,
			{ tenantId: '9007199254740992', companyId: '9223372036854775805', sourceRef: 'import-02' },
			{ ...batch, sourceRef: 'import-03' }
		];
		for (const [index, request] of requests.entries()) {
			send.mockResolvedValueOnce(Response.json(String(index + 1)));
			await client.migrationBatchCreate(request, enabled);
		}
		expect(send.mock.calls.map(([, init]) => [init?.headers, init?.body])).toStrictEqual(
			requests.map(({ tenantId, companyId, sourceRef }) => [
				{ 'X-Tenant-Id': tenantId, 'X-Company-Id': companyId, 'content-type': 'application/json' },
				JSON.stringify({ tenantId, companyId, sourceRef })
			])
		);
	});

	it('never silently converts a dry run or scheduled cutover to an immediate command', async () => {
		const preview = { ...batch, dryRun: true };
		const scheduled = { ...scope, batchId: maxId, state: 'cutover', cutoff: '2026-12-31T00:00:00Z' };
		await expect(client.migrationBatchCreate(preview, enabled)).rejects.toThrow('Unexpected ERP request field');
		await expect(client.migrationBatchTransition(scheduled, enabled)).rejects.toThrow('Unexpected ERP request field');
		expect(send).not.toHaveBeenCalled();
	});

	it.each([202, 206])('does not confirm cutover on HTTP %i even with a null receipt', async status => {
		const change = { ...scope, batchId: maxId, state: 'cutover' };
		const response = Response.json(null, { status });
		send.mockResolvedValueOnce(response);
		await expect(client.migrationBatchTransition(change, options)).rejects.toBeInstanceOf(V034RequestError);
		expect(response.bodyUsed).toBe(false);
		expect(send).toHaveBeenCalledOnce();
	});

	it('requires an explicit null receipt to confirm cutover', async () => {
		const change = { ...scope, batchId: maxId, state: 'cutover' };
		for (const reply of [new Response(null, { status: 204 }), Response.json({ state: 'cutover' })]) {
			send.mockResolvedValueOnce(reply);
			await expect(client.migrationBatchTransition(change, enabled)).rejects.toBeInstanceOf(V034RequestError);
		}
		expect(send).toHaveBeenCalledTimes(2);
	});

	it.each([
		{ detail: 'forbidden', problem: { status: 403 } },
		{ detail: 'commit outcome unknown', problem: { status: 503, retryable: false } }
	])('keeps cutover errors redacted without replay ($detail)', async ({ detail, problem }) => {
		const change = { ...scope, batchId: maxId, state: 'cutover' };
		send.mockRejectedValueOnce(await problemFromResponse(
			Response.json({ ...problem, detail }, { status: problem.status })
		));
		const error = await client.migrationBatchTransition(change, options).catch((reason: unknown) => reason);
		assert(error instanceof V034RequestError);
		expect(error.problem).toStrictEqual(problem);
		expect(JSON.stringify(error)).not.toContain(detail);
		expect(send).toHaveBeenCalledExactlyOnceWith(routes.erp_migration_batch_transition,
			expect.objectContaining({ body: JSON.stringify(change), onError: problemFromResponse }));
	});
});

describe('V034 preflight', () => {
	it('does not dispatch a command after cancellation or revocation', async () => {
		const controller = new AbortController();
		controller.abort();
		for (const guard of [{ signal: controller.signal }, { stillCurrent: () => false }]) {
			await expect(client.migrationBatchCreate(batch, { ...options, ...guard }))
				.rejects.toMatchObject({ name: 'AbortError' });
		}
		expect(send).not.toHaveBeenCalled();
	});

	it('rechecks the session gate on every call and sends no implicit command key', async () => {
		send.mockResolvedValueOnce(Response.json('1'));
		await client.migrationBatchCreate(batch, { enabled: true });
		expect(send.mock.calls[0][1]?.headers).not.toHaveProperty('Idempotency-Key');
		for (const enabled of [false, 'true', 1, null]) {
			await expect(client.migrationBatchCreate(batch, { enabled: enabled as boolean }))
				.rejects.toThrow('ERP is disabled');
		}
		expect(send).toHaveBeenCalledOnce();
	});

	it('rejects out-of-namespace paths and invalid command keys before dispatch', async () => {
		const invalid = createV034Phase2Client({ ...routes, erp_migration_batch_create: '/api/../other' });
		await expect(invalid.migrationBatchCreate(batch, options)).rejects.toThrow(TypeError);
		for (const idempotencyKey of ['', 'a b', 'a\r\nb', 'x'.repeat(129)]) {
			await expect(client.migrationBatchCreate(batch, { enabled: true, idempotencyKey }))
				.rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});

	it.each(['tenantId', 'companyId', 'batchId', 'targetId'])('requires a decimal string for %s', async (field) => {
		const missing = { ...mapping };
		Reflect.deleteProperty(missing, field);
		await expect(client.migrationMappingAdd(missing, options)).rejects.toThrow(TypeError);
		for (const invalid of ['0', '01', '-2', '+1', '1e3', ' 1', '9223372036854775808', 1, null]) {
			await expect(client.migrationMappingAdd({ ...mapping, [field]: invalid }, options))
				.rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});

	it('refuses extra actor fields, missing fields and non-text legacy references', async () => {
		const withActor = { ...mapping, actorId: '3' };
		await expect(client.migrationMappingAdd(withActor, options)).rejects.toThrow(TypeError);
		for (const legacyId of [undefined, 4, null]) {
			const input = { ...mapping, legacyId } as unknown as typeof mapping;
			await expect(client.migrationMappingAdd(input, options)).rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});

	it('refuses fractions, non-finite numbers, imprecise amounts and i32 overflow', async () => {
		for (const month of [1.5, NaN, Infinity, -2147483649, 2147483648]) {
			await expect(client.fixedAssetDepreciate({ ...asset, month }, options)).rejects.toThrow(TypeError);
		}
		for (const amount of [0.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, 1n << 63n, -(1n << 63n) - 1n]) {
			await expect(client.intercompanyEliminationPost({
				...group, counterpartyCompanyId: '2', referenceKey: 'entry', debitMinor: amount, creditMinor: amount
			}, options)).rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});
});

describe('V034 response validation and errors', () => {
	it('leaves the response unread when the company changes in flight', async () => {
		let companyId = scope.companyId;
		const response = Response.json([total]);
		const transport = Promise.withResolvers<Response>();
		send.mockReturnValueOnce(transport.promise);
		const pending = client.groupConsolidationTotals(group, {
			...options, stillCurrent: () => companyId === group.companyId
		});
		expect(send).toHaveBeenCalledOnce();
		companyId = '2';
		transport.resolve(response);
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	it('discards a 503 when the company changes in flight', async () => {
		let companyId = scope.companyId;
		const transport = Promise.withResolvers<Response>();
		send.mockReturnValueOnce(transport.promise);
		const pending = client.migrationBatchCreate(batch, {
			...options, stillCurrent: () => companyId === batch.companyId
		});
		companyId = '2';
		transport.reject(await problemFromResponse(Response.json({ code: 'busy' }, { status: 503 })));
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('discards a failed body read when access is revoked', async () => {
		let enabled = true;
		const response = Response.json([total]);
		vi.spyOn(response, 'json').mockImplementationOnce(() => {
			enabled = false;
			return Promise.reject(new TypeError('Body read failed'));
		});
		send.mockResolvedValueOnce(response);
		await expect(client.groupConsolidationTotals(group, { ...options, stillCurrent: () => enabled }))
			.rejects.toMatchObject({ name: 'AbortError' });
	});

	it('discards depreciation if access is revoked during the body read', async () => {
		let enabled = true;
		const response = new Response('42');
		const read = response.text.bind(response);
		vi.spyOn(response, 'text').mockImplementationOnce(async () => {
			const token = await read();
			enabled = false;
			return token;
		});
		send.mockResolvedValueOnce(response);
		await expect(client.fixedAssetDepreciate(asset, { ...options, stillCurrent: () => enabled }))
			.rejects.toMatchObject({ name: 'AbortError' });
	});

	it('sends full-range amounts as JSON integers while quoting IDs and escaping free text', async () => {
		const referenceKey = 'entry "A"\n' + maxId;
		send.mockResolvedValueOnce(Response.json('5'));
		await expect(client.intercompanyEliminationPost({
			...group, counterpartyCompanyId: '2', referenceKey,
			debitMinor: BigInt(maxId), creditMinor: BigInt(maxId)
		}, options)).resolves.toBe('5');
		expect(send.mock.calls[0][1]?.body).toBe(
			'{"tenantId":"9007199254740993","companyId":"9223372036854775806",' +
			'"groupId":"9223372036854775807","counterpartyCompanyId":"2",' +
			'"referenceKey":' + JSON.stringify(referenceKey) + ',' +
			'"debitMinor":9223372036854775807,"creditMinor":9223372036854775807}'
		);
	});

	it('preserves exact i64 depreciation and rejects signed overflow', async () => {
		for (const token of ['9007199254740993', maxId, '-9223372036854775808']) {
			send.mockResolvedValueOnce(new Response(token));
			await expect(client.fixedAssetDepreciate(asset, options)).resolves.toBe(BigInt(token));
		}
		for (const token of ['9223372036854775808', '-9223372036854775809', '01', '1e2']) {
			send.mockResolvedValueOnce(new Response(token));
			await expect(client.fixedAssetDepreciate(asset, options)).rejects.toBeInstanceOf(V034RequestError);
		}
	});

	it('accepts only JSON whitespace around a depreciation token', async () => {
		send.mockResolvedValueOnce(new Response(' \t42\r\n')).mockResolvedValueOnce(new Response('\u00a042'));
		await expect(client.fixedAssetDepreciate(asset, options)).resolves.toBe(42);
		await expect(client.fixedAssetDepreciate(asset, options)).rejects.toBeInstanceOf(V034RequestError);
	});

	it.each(['', '1.5', '1e3', 'NaN', ' 10'])('rejects nonintegral consolidation text %j', async value => {
		for (const field of ['debitMinor', 'creditMinor']) {
			send.mockResolvedValueOnce(Response.json([total, { ...total, [field]: value }]));
			await expect(client.groupConsolidationTotals(group, options)).rejects.toBeInstanceOf(V034RequestError);
		}
	});

	it('returns an empty array for a missing group anchor', async () => {
		send.mockResolvedValueOnce(Response.json([]));
		await expect(client.groupConsolidationTotals(group, options)).resolves.toStrictEqual([]);
	});

	it('rejects numeric, wrapped, noncanonical and overflowing generated IDs', async () => {
		for (const value of [1, { id: '1' }, null, '01', '0', '9223372036854775808']) {
			send.mockResolvedValueOnce(Response.json(value));
			await expect(client.migrationBatchCreate(batch, options)).rejects.toBeInstanceOf(V034RequestError);
		}
	});

	it('distinguishes an exact depreciation amount from an ID and a null receipt', async () => {
		for (const value of ['1', null, 1.5]) {
			send.mockResolvedValueOnce(Response.json(value));
			await expect(client.fixedAssetDepreciate(asset, options)).rejects.toBeInstanceOf(V034RequestError);
		}
		send.mockResolvedValueOnce(Response.json({}));
		await expect(client.payrollRunApprove({ ...scope, runId: '9' }, options))
			.rejects.toBeInstanceOf(V034RequestError);
	});

	it('rejects malformed rows, numeric sums and extra fields anywhere in the result', async () => {
		for (const value of [
			null, total, [null], [{}], [total, { ...total, debitMinor: 1 }],
			[{ ...total, creditMinor: null }], [{ ...total, companyId: '1' }]
		]) {
			send.mockResolvedValueOnce(Response.json(value));
			await expect(client.groupConsolidationTotals(group, options)).rejects.toBeInstanceOf(V034RequestError);
		}
	});

	it('keeps the transport cause and exposes only redacted problem fields without replay', async () => {
		const cause = await problemFromResponse(Response.json({
			title: 'Internal message', detail: 'Report failed', code: 'busy', retryable: true, trace: 'details'
		}, { status: 503 }));
		send.mockRejectedValueOnce(cause);
		const error = await client.migrationBatchCreate(batch, options).catch((reason: unknown) => reason);
		assert(error instanceof V034RequestError);
		expect(error.message).toBe('ERP request failed');
		expect(error.cause).toBe(cause);
		expect(error.problem).toStrictEqual({ status: 503, code: 'busy', retryable: true });
		expect(JSON.stringify(error)).not.toContain('Report failed');
		expect(send).toHaveBeenCalledOnce();
	});

	it('retains the parsing error on a corrupt response and preserves cancellation identity', async () => {
		const abort = new DOMException('Cancelled', 'AbortError');
		send.mockResolvedValueOnce(new Response('{')).mockRejectedValueOnce(abort);
		await expect(client.migrationBatchCreate(batch, options)).rejects.toMatchObject({
			problem: { status: 500 }, cause: expect.objectContaining({ name: 'SyntaxError' })
		});
		await expect(client.migrationBatchCreate(batch, options)).rejects.toBe(abort);
	});
});
