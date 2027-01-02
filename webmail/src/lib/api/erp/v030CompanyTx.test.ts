import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest } from '$lib/http';
import { expectGatewayPathGap } from './gatewayPaths.test-support';
import {
	v030CompanyTx,
	V030RequestError,
	type CompanyCreateRequest,
	type V030Routes,
	type V030Session
} from './v030CompanyTx';

vi.mock('$lib/http', () => ({ httpRequest: vi.fn() }));

const send = vi.mocked(httpRequest);
const routes = {
	erp_current_company_roles: '/api/fixtures/roles',
	erp_company_tx_enter: '/api/fixtures/enter',
	erp_company_create: '/api/fixtures/create',
	erp_company_grant_membership: '/api/fixtures/grant',
	erp_company_revoke_membership: '/api/fixtures/revoke',
	erp_group_consolidation_assert_readonly: '/api/fixtures/consolidation'
} satisfies V030Routes;

const maxId = '9223372036854775807';
const scope = { tenantId: '9007199254740993', companyId: maxId };
const tenantSession = { enabled: true, tenantId: scope.tenantId, stillCurrent: () => true };
const session = { ...tenantSession, companyId: scope.companyId };
const bootstrap: CompanyCreateRequest = {
	tenantId: scope.tenantId, code: 'A', name: 'Alpha', currencyCode: 'CNY', adminUserId: maxId
};
const membership = { ...scope, userId: '9223372036854775806', roleKey: 'viewer' };
const tenant = { tenantId: scope.tenantId };
const api = v030CompanyTx(routes, session);

beforeEach(() => {
	send.mockReset();
});

function expectPost(reducer: keyof V030Routes, body: object) {
	const [, options] = send.mock.calls[send.mock.calls.length - 1];
	expect(send).toHaveBeenLastCalledWith(routes[reducer], expect.objectContaining({
		method: 'POST', cache: 'no-store', onError: expect.any(Function)
	}));
	expect(options?.headers).toStrictEqual({
		'Content-Type': 'application/json',
		'X-Tenant-Id': scope.tenantId,
		...(reducer === 'erp_company_create' ? {} : { 'X-Company-Id': scope.companyId })
	});
	expect(options?.body).toBe(JSON.stringify(body));
}

describe('V030 CompanyTx contracts', () => {
	it('maps the gateway path gap for V030', async () => {
		await expectGatewayPathGap(30, routes, 'erp_current_company_roles',
			bindings => v030CompanyTx(bindings, session).currentCompanyRoles(), send);
	});

	it('reads nullable live roles with an empty DTO and keeps the session out of the body', async () => {
		const { signal } = new AbortController();
		const client = v030CompanyTx(routes, { ...session, signal });
		send.mockResolvedValueOnce(Response.json(null))
			.mockResolvedValueOnce(Response.json(['accountant', 'viewer']));

		await expect(client.currentCompanyRoles()).resolves.toBeNull();
		expectPost('erp_current_company_roles', {});
		expect(send.mock.calls[0][1]).toMatchObject({ signal, stillCurrent: expect.any(Function) });
		await expect(client.currentCompanyRoles({})).resolves.toStrictEqual(['accountant', 'viewer']);
		expectPost('erp_current_company_roles', {});
		expect(send).toHaveBeenCalledTimes(2);
	});

	it('requests entry using only the two decimal IDs and returns the role array', async () => {
		send.mockResolvedValueOnce(Response.json(['company_admin']));
		await expect(api.companyTxEnter(scope)).resolves.toStrictEqual(['company_admin']);
		expectPost('erp_company_tx_enter', scope);
		expect(send).toHaveBeenCalledOnce();
	});

	it('bootstraps without a company header, leaving the omitted jurisdiction to the CN default', async () => {
		const client = v030CompanyTx(routes, tenantSession);
		send.mockResolvedValueOnce(Response.json(maxId));
		await expect(client.companyCreate(bootstrap)).resolves.toBe(maxId);
		expectPost('erp_company_create', bootstrap);
		expect(send).toHaveBeenCalledOnce();
	});

	it('sends explicit jurisdiction and preserves even small IDs as strings', async () => {
		const request = { ...bootstrap, currencyCode: 'EUR', adminUserId: '2', jurisdictionCode: 'DE' };
		send.mockResolvedValueOnce(Response.json('1', { status: 201 }));
		await expect(api.companyCreate(request)).resolves.toBe('1');
		expectPost('erp_company_create', request);
	});

	it('dispatches grant and revoke separately with the same exact target and role', async () => {
		send.mockResolvedValueOnce(Response.json(null))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(api.companyGrantMembership(membership)).resolves.toBeUndefined();
		expectPost('erp_company_grant_membership', membership);
		await expect(api.companyRevokeMembership(membership)).resolves.toBeUndefined();
		expectPost('erp_company_revoke_membership', membership);
		expect(send).toHaveBeenCalledTimes(2);
	});

	it('keeps company scope in the headers for the tenant-only consolidation assertion', async () => {
		send.mockResolvedValueOnce(Response.json(null));
		await expect(api.groupConsolidationAssertReadonly(tenant)).resolves.toBeUndefined();
		expectPost('erp_group_consolidation_assert_readonly', tenant);
		expect(send).toHaveBeenCalledOnce();
	});
});

describe('V030 admission and DTO validation', () => {
	it('defaults every reducer to off and checks the effective capability on each call', async () => {
		const context: V030Session = { ...scope, stillCurrent: session.stillCurrent };
		const client = v030CompanyTx(routes, context);
		await expect(client.currentCompanyRoles()).rejects.toThrow('ERP is disabled');
		await expect(client.companyTxEnter(scope)).rejects.toThrow('ERP is disabled');
		await expect(client.companyCreate(bootstrap)).rejects.toThrow('ERP is disabled');
		await expect(client.companyGrantMembership(membership)).rejects.toThrow('ERP is disabled');
		await expect(client.companyRevokeMembership(membership)).rejects.toThrow('ERP is disabled');
		await expect(client.groupConsolidationAssertReadonly(tenant)).rejects.toThrow('ERP is disabled');
		expect(send).not.toHaveBeenCalled();

		context.enabled = true;
		send.mockResolvedValueOnce(Response.json(['viewer']));
		await expect(client.companyTxEnter(scope)).resolves.toEqual(['viewer']);
		for (const enabled of [false, 'true', 1, null]) {
			Object.assign(context, { enabled });
			await expect(client.companyTxEnter(scope)).rejects.toThrow('ERP is disabled');
		}
		expect(send).toHaveBeenCalledOnce();
	});

	it('rejects missing company context and mismatches between adjacent large IDs', async () => {
		const unbound = v030CompanyTx(routes, tenantSession);
		await expect(unbound.currentCompanyRoles()).rejects.toThrow(TypeError);
		await expect(unbound.groupConsolidationAssertReadonly(tenant)).rejects.toThrow(TypeError);
		const other = { tenantId: '9007199254740992' };
		await expect(api.companyCreate({ ...bootstrap, ...other })).rejects.toThrow('scope mismatch');
		await expect(api.groupConsolidationAssertReadonly(other)).rejects.toThrow('scope mismatch');
		await expect(api.companyTxEnter({ ...scope, companyId: membership.userId })).rejects.toThrow('scope mismatch');
		await expect(api.companyGrantMembership({ ...membership, ...other })).rejects.toThrow('scope mismatch');
		expect(send).not.toHaveBeenCalled();
	});

	it.each(['', '0', '01', '+1', '-1', ' 1', '1\r\n', '1e2', '1.0', '１', '9223372036854775808'])(
		'rejects invalid signed bigint spelling %j in scope and target IDs',
		async id => {
			const badTenant = v030CompanyTx(routes, { ...session, tenantId: id });
			const badCompany = v030CompanyTx(routes, { ...session, companyId: id });
			await expect(badTenant.companyCreate({ ...bootstrap, tenantId: id })).rejects.toThrow(TypeError);
			await expect(badCompany.companyTxEnter({ ...scope, companyId: id })).rejects.toThrow(TypeError);
			await expect(api.companyCreate({ ...bootstrap, adminUserId: id })).rejects.toThrow('adminUserId');
			await expect(api.companyRevokeMembership({ ...membership, userId: id })).rejects.toThrow('userId');
			expect(send).not.toHaveBeenCalled();
		}
	);

	it('requires strings even for exact small IDs and rejects missing or null fields', async () => {
		const client = v030CompanyTx(routes, { ...session, tenantId: '1', companyId: '2' });
		for (const value of [1, 2, Number.MAX_SAFE_INTEGER + 1, null, undefined, true, ['1']]) {
			const invalid = value as unknown as string;
			await expect(client.companyTxEnter({ tenantId: invalid, companyId: '2' })).rejects.toThrow(TypeError);
			await expect(client.companyTxEnter({ tenantId: '1', companyId: invalid })).rejects.toThrow(TypeError);
			await expect(api.companyGrantMembership({ ...membership, userId: invalid })).rejects.toThrow(TypeError);
			await expect(api.companyCreate({ ...bootstrap, adminUserId: invalid })).rejects.toThrow(TypeError);
		}
		await expect(api.companyCreate({ ...bootstrap, jurisdictionCode: null } as unknown as CompanyCreateRequest))
			.rejects.toThrow('jurisdictionCode');
		await expect(api.companyCreate(tenant as CompanyCreateRequest)).rejects.toThrow('code');
		expect(send).not.toHaveBeenCalled();
	});

	it('refuses caller identity, scope overrides and extra fields before dispatch', async () => {
		const forged = { ...scope, actorId: '1' };
		const extra = { ...membership, defaultEnabled: true };
		const scopedBootstrap = { ...bootstrap, companyId: maxId };
		await expect(api.companyTxEnter(forged)).rejects.toThrow(TypeError);
		await expect(api.companyGrantMembership(extra)).rejects.toThrow(TypeError);
		await expect(api.companyCreate(scopedBootstrap)).rejects.toThrow(TypeError);
		await expect(api.groupConsolidationAssertReadonly(scope)).rejects.toThrow(TypeError);
		await expect(api.currentCompanyRoles({ actorId: '1' } as never)).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it('refuses paths outside the API namespace', async () => {
		const client = v030CompanyTx({ ...routes, erp_company_create: '/api/../other' }, session);
		await expect(client.companyCreate(bootstrap)).rejects.toThrow('Invalid ERP route');
		expect(send).not.toHaveBeenCalled();
	});
});

describe('V030 request lifetime', () => {
	it('refuses dispatch without a live session guard', async () => {
		const context = { ...session };
		Object.assign(context, { stillCurrent: undefined });
		await expect(v030CompanyTx(routes, context).currentCompanyRoles()).rejects.toMatchObject({ name: 'AbortError' });
		expect(send).not.toHaveBeenCalled();
	});

	it('discards a successful reply without reading it after mid-flight revocation', async () => {
		let granted = true;
		const client = v030CompanyTx(routes, { ...session, stillCurrent: () => granted });
		const response = Response.json(['viewer']);
		const reply = Promise.withResolvers<Response>();
		send.mockReturnValueOnce(reply.promise);

		const pending = client.currentCompanyRoles();
		expect(send).toHaveBeenCalledOnce();
		granted = false;
		reply.resolve(response);
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	it('leaves a stale membership problem unread after a company switch', async () => {
		const context = { ...session };
		const response = Response.json({ code: 'membership_conflict' }, { status: 409 });
		send.mockImplementationOnce(async (_, options) => {
			context.companyId = '2';
			throw await options?.onError?.(response);
		});
		await expect(v030CompanyTx(routes, context).companyGrantMembership(membership))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
		expect(send).toHaveBeenCalledOnce();
	});

	it('discards a failed body read when the grant is revoked', async () => {
		const context = { ...session };
		const response = Response.json(['viewer']);
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			context.enabled = false;
			throw new TypeError('Body read failed');
		});
		send.mockResolvedValueOnce(response);
		await expect(v030CompanyTx(routes, context).currentCompanyRoles())
			.rejects.toMatchObject({ name: 'AbortError' });
	});

	it('rejects a 204 after switching companies even when the guard still returns true', async () => {
		const context = { ...session };
		const reply = Promise.withResolvers<Response>();
		send.mockReturnValueOnce(reply.promise);

		const pending = v030CompanyTx(routes, context).companyGrantMembership(membership);
		expectPost('erp_company_grant_membership', membership);
		context.companyId = membership.userId;
		expect(send.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		reply.resolve(new Response(null, { status: 204 }));
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
	});

	it('rejects a replacement session while the success body is being read', async () => {
		const context = { ...session };
		const response = Response.json(['viewer']);
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			context.stillCurrent = () => true;
			return ['viewer'];
		});
		send.mockResolvedValueOnce(response);
		await expect(v030CompanyTx(routes, context).companyTxEnter(scope)).rejects.toMatchObject({ name: 'AbortError' });
	});
});

describe('V030 response validation', () => {
	it('only accepts a bare canonical decimal string as the created ID', async () => {
		for (const value of [null, 1, 0, '0', '01', '9223372036854775808', { id: maxId }, [maxId]]) {
			send.mockResolvedValueOnce(Response.json(value));
			await expect(api.companyCreate(bootstrap)).rejects.toThrow(TypeError);
		}
	});

	it('distinguishes nullable roles from required roles and rejects malformed arrays', async () => {
		send.mockResolvedValueOnce(Response.json(null));
		await expect(api.companyTxEnter(scope)).rejects.toThrow('Invalid ERP roles');
		for (const value of ['viewer', ['viewer', 1], { roles: ['viewer'] }]) {
			send.mockResolvedValueOnce(Response.json(value)).mockResolvedValueOnce(Response.json(value));
			await expect(api.companyTxEnter(scope)).rejects.toThrow('Invalid ERP roles');
			await expect(api.currentCompanyRoles()).rejects.toThrow('Invalid ERP roles');
		}
		send.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(api.currentCompanyRoles()).rejects.toThrow('Invalid ERP roles');
	});

	it('does not silently accept a result payload for a unit reducer', async () => {
		send.mockResolvedValueOnce(Response.json({ ok: true }))
			.mockResolvedValueOnce(Response.json(false))
			.mockResolvedValueOnce(Response.json([]));
		await expect(api.companyGrantMembership(membership)).rejects.toThrow('Invalid ERP unit result');
		await expect(api.companyRevokeMembership(membership)).rejects.toThrow('Invalid ERP unit result');
		await expect(api.groupConsolidationAssertReadonly(tenant)).rejects.toThrow('Invalid ERP unit result');
	});

	it('rejects pending or partial replies even when the JSON matches the result type', async () => {
		send.mockResolvedValueOnce(Response.json(maxId, { status: 202 }))
			.mockResolvedValueOnce(Response.json(null, { status: 202 }))
			.mockResolvedValueOnce(Response.json(['viewer'], { status: 206 }));
		await expect(api.companyCreate(bootstrap)).rejects.toThrow('Unconfirmed ERP result');
		await expect(api.companyGrantMembership(membership)).rejects.toThrow('Unconfirmed ERP result');
		await expect(api.currentCompanyRoles()).rejects.toThrow('Unconfirmed ERP result');
		expect(send).toHaveBeenCalledTimes(3);
	});

	it('preserves the parse failure without echoing the reply in the error message', async () => {
		send.mockResolvedValueOnce(new Response('invalid response body'));
		await expect(api.companyCreate(bootstrap)).rejects.toMatchObject({
			message: 'Invalid ERP response', cause: { name: 'SyntaxError' }
		});
		expect(send).toHaveBeenCalledOnce();
	});

	it('preserves a cancellation while reading the response body', async () => {
		const abort = new DOMException('Cancelled', 'AbortError');
		const response = Response.json(null);
		vi.spyOn(response, 'json').mockRejectedValueOnce(abort);
		send.mockResolvedValueOnce(response);
		await expect(api.currentCompanyRoles()).rejects.toBe(abort);
	});
});

describe('V030 request errors', () => {
	it('redacts the HTTP error callback, prefers the wire status and preserves the transport cause', async () => {
		const response = Response.json({
			status: 500, code: 'membership_conflict', retryable: false,
			title: 'internal title', detail: 'internal detail', instance: 'internal instance',
			extensions: { trace: 'internal trace', companyId: maxId }
		}, { status: 409 });
		const cause = new Error('ERP request failed');
		send.mockImplementationOnce(async (_, options) => {
			const message = await options?.onError?.(response);
			expect(message).toBe(cause.message);
			throw cause;
		});

		const error: unknown = await api.companyGrantMembership(membership).catch(err => err);
		expect(error).toBeInstanceOf(V030RequestError);
		if (!(error instanceof V030RequestError)) throw error;
		expect(error.message).toBe('ERP request failed');
		expect(error.problem).toStrictEqual({ status: 409, code: 'membership_conflict', retryable: false });
		expect(error.cause).toBe(cause);
		expect(JSON.stringify(error)).not.toContain('internal');
		expect(send).toHaveBeenCalledOnce();
	});

	it('handles malformed problem bodies and drops invalid machine fields', async () => {
		send.mockResolvedValueOnce(new Response('invalid problem', { status: 503 }))
			.mockResolvedValueOnce(Response.json({
				status: 409, code: 'internal detail', retryable: 'yes', detail: 'internal detail'
			}, { status: 403 }));
		for (const status of [503, 403]) {
			const error: unknown = await api.currentCompanyRoles().catch(err => err);
			if (!(error instanceof V030RequestError)) throw error;
			expect(error.problem).toStrictEqual({ status });
			expect(error.message).toBe('ERP request failed');
		}
	});

	it('retains only validated metadata on a rejection before the HTTP error callback', async () => {
		const cause = Object.assign(new Error('internal detail'), {
			status: 401, code: 'session_expired', requestId: 'internal id'
		});
		send.mockRejectedValueOnce(cause);
		const error: unknown = await api.companyCreate(bootstrap).catch(err => err);
		if (!(error instanceof V030RequestError)) throw error;
		expect(error.problem).toStrictEqual({ status: 401, code: 'session_expired' });
		expect(error.cause).toBe(cause);
		expect(JSON.stringify(error)).not.toContain('internal');
		expect(send).toHaveBeenCalledOnce();
	});

	it('keeps cancellation identity and never retries failed writes', async () => {
		const abort = new DOMException('Cancelled', 'AbortError');
		const failure = new TypeError('connection lost');
		send.mockRejectedValueOnce(abort).mockRejectedValueOnce(failure);
		await expect(api.companyRevokeMembership(membership)).rejects.toBe(abort);
		await expect(api.companyCreate(bootstrap)).rejects.toMatchObject({
			message: 'ERP request failed', problem: { status: 500 }, cause: failure
		});
		expect(send).toHaveBeenCalledTimes(2);
	});
});
