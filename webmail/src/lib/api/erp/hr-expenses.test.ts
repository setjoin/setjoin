import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import {
	approveExpenseClaim, createExpenseClaim, deleteExpenseClaim, ErpDisabledError,
	getExpenseClaim, listExpenseClaims, submitExpenseClaim, updateExpenseClaim,
	type ExpenseClaimInput, type ExpenseScope
} from './hr-expenses';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn(), problemFromResponse: vi.fn(actual.problemFromResponse) };
});

const request = vi.mocked(httpRequest);
const base = '/api/erp/hr-expenses';
const scope = { companyId: 42, erpEnabled: true };
const input: ExpenseClaimInput = {
	purpose: 'Client visit', expenseDate: '2028-02-29', amountMinor: 9007199254740993n, currency: 'EUR',
	receipt: { fileId: 'train', sha256: 'ab'.repeat(32) }, approverId: 'reviewer'
};
const payload = { ...input, amountMinor: '9007199254740993' };
const row = { ...payload, id: 'claim-1', companyId: 42, state: 'draft' };
const claim = { ...row, amountMinor: input.amountMinor };

beforeEach(() => {
	request.mockReset();
	vi.mocked(problemFromResponse).mockClear();
});

describe('expense request admission', () => {
	it('defaults off and rejects every operation before validating or sending anything', async () => {
		const disabled = { companyId: 0 };
		await expect(listExpenseClaims(disabled, { limit: 0 })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(getExpenseClaim(disabled, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(createExpenseClaim(disabled, { ...input, amountMinor: 0n })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(updateExpenseClaim(disabled, '', input)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(deleteExpenseClaim(disabled, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(submitExpenseClaim(disabled, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(approveExpenseClaim(disabled, '')).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([undefined, false, 1, 'true'])('requires explicit boolean enablement (%s)', async erpEnabled => {
		const options = { ...scope, erpEnabled } as ExpenseScope;
		await expect(listExpenseClaims(options)).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.5, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '42'])(
		'rejects company ID %s', async companyId => {
			await expect(getExpenseClaim({ ...scope, companyId: companyId as number }, row.id))
				.rejects.toThrow(RangeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['', '   ', ' id', 'x'.repeat(129), 'a\nb', 'a\u0000b', 'a\u007fb', 'a\u0085b'])(
		'rejects invalid claim, receipt and approver IDs (%j)', async id => {
			await expect(getExpenseClaim(scope, id)).rejects.toThrow(TypeError);
			await expect(createExpenseClaim(scope, { ...input, approverId: id })).rejects.toThrow(TypeError);
			await expect(updateExpenseClaim(scope, row.id, { ...input, receipt: { ...input.receipt, fileId: id } }))
				.rejects.toThrow(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['.', '..'])('blocks relative path segment %s', async id => {
		await expect(deleteExpenseClaim(scope, id)).rejects.toThrow(TypeError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([
		{ offset: -1 }, { offset: 1.5 }, { offset: 2147483648 }, { offset: NaN },
		{ limit: 0 }, { limit: 101 }, { limit: 2.5 }, { limit: Infinity }
	])('rejects out-of-bounds pagination %j', async page => {
		await expect(listExpenseClaims(scope, page)).rejects.toThrow(RangeError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([
		{ amountMinor: 0n }, { amountMinor: 9223372036854775808n }, { purpose: ' ' },
		{ expenseDate: '2027-02-29' }, { receipt: { ...input.receipt, sha256: 'a'.repeat(63) } }
	])('rejects invalid draft fields before dispatch (case %#)', async fields => {
		await expect(createExpenseClaim(scope, { ...input, ...fields })).rejects.toThrow(TypeError);
		expect(request).not.toHaveBeenCalled();
	});
});

describe('expense claim transport', () => {
	it('accepts an empty first page only after a successful list response', async () => {
		request.mockResolvedValueOnce(Response.json([]));
		await expect(listExpenseClaims(scope)).resolves.toEqual([]);
		expect(request).toHaveBeenCalledWith(base + '?offset=0&limit=50', expect.objectContaining({ method: 'GET' }));
	});

	it('lists a bounded page and encodes an opaque ID as one segment for a second company', async () => {
		const signal = new AbortController().signal;
		const id = 'a/b ?#';
		request.mockResolvedValueOnce(Response.json([row]))
			.mockResolvedValueOnce(Response.json({ ...row, id, companyId: 7 }));
		await expect(listExpenseClaims({ ...scope, signal }, { offset: 10, limit: 100 })).resolves.toEqual([claim]);
		await expect(getExpenseClaim({ ...scope, companyId: 7 }, id)).resolves.toEqual({ ...claim, id, companyId: 7 });
		expect(request).toHaveBeenNthCalledWith(1, base + '?offset=10&limit=100', expect.objectContaining({
			method: 'GET', headers: { 'X-Company-Id': '42' }, signal, cache: 'no-store'
		}));
		expect(request).toHaveBeenNthCalledWith(2, base + '/a%2Fb%20%3F%23', expect.objectContaining({
			method: 'GET', headers: { 'X-Company-Id': '7' }, cache: 'no-store'
		}));
	});

	it('creates and replaces a draft with exact minor units and only editable fields', async () => {
		const draft = {
			...input, companyId: 7, requesterId: 'other', state: 'approved',
			receipt: { ...input.receipt, name: 'Ticket', companyId: 7 }
		};
		request.mockResolvedValueOnce(Response.json(row, { status: 201 })).mockResolvedValueOnce(Response.json(row));
		await expect(createExpenseClaim(scope, draft)).resolves.toEqual(claim);
		await expect(updateExpenseClaim(scope, row.id, draft)).resolves.toEqual(claim);
		expect(request.mock.calls.map(([url, options]) => [url, options?.method])).toEqual([
			[base, 'POST'], [base + '/claim-1', 'PUT']
		]);
		for (const [, options] of request.mock.calls) {
			expect(options?.headers).toEqual({ 'X-Company-Id': '42', 'content-type': 'application/json' });
			expect(JSON.parse(String(options?.body))).toEqual(payload);
		}
	});

	it('requires confirmation of submission, approval and deletion', async () => {
		request.mockResolvedValueOnce(Response.json({ ...row, state: 'submitted' }))
			.mockResolvedValueOnce(Response.json({ ...row, state: 'approved' }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(submitExpenseClaim(scope, row.id)).resolves.toEqual({ ...claim, state: 'submitted' });
		await expect(approveExpenseClaim(scope, row.id)).resolves.toEqual({ ...claim, state: 'approved' });
		await expect(deleteExpenseClaim(scope, 'claim-2')).resolves.toBeUndefined();
		expect(request.mock.calls.map(([url, options]) => [url, options?.method])).toEqual([
			[base + '/claim-1/submit', 'POST'], [base + '/claim-1/approve', 'POST'], [base + '/claim-2', 'DELETE']
		]);
		for (const [, options] of request.mock.calls) {
			expect(options?.headers).toEqual({ 'X-Company-Id': '42' });
			expect(options?.body).toBeUndefined();
		}
	});
});

describe('expense refusals and unconfirmed responses', () => {
	it('preserves a session refusal from the shared transport', async () => {
		const expired = Object.assign(new Error('Session expired'), { status: 401 });
		request.mockRejectedValueOnce(expired);
		await expect(listExpenseClaims(scope)).rejects.toBe(expired);
		expect(request).toHaveBeenCalledOnce();
	});

	it.each([403, 404, 409])('preserves problem status %i without disclosing server details', async status => {
		const response = Response.json({ code: 'claim_refused', detail: 'Private purpose', claim: row }, { status });
		request.mockImplementationOnce(async (_, options) => {
			if (!options?.onError) throw new Error('Missing problem handler');
			throw await options.onError(response);
		});
		const operation = status === 404 ? listExpenseClaims(scope) : submitExpenseClaim(scope, row.id);
		await expect(operation).rejects.toMatchObject({
			name: 'ProblemError', status, code: 'claim_refused', extensions: {},
			detail: 'Expense request failed', message: 'Expense request failed'
		});
		expect(problemFromResponse).toHaveBeenCalledWith(response);
		expect(request).toHaveBeenCalledOnce();
		expect(request.mock.calls[0][1]?.allowStatuses).toBeUndefined();
	});

	it('discards the entire page on a company mismatch and rejects mismatched write receipts', async () => {
		const foreign = { ...row, companyId: 7 };
		request.mockResolvedValueOnce(Response.json([row, foreign]))
			.mockResolvedValueOnce(Response.json(foreign))
			.mockResolvedValueOnce(Response.json(foreign, { status: 201 }))
			.mockResolvedValueOnce(Response.json({ ...row, id: 'claim-2' }));
		await expect(listExpenseClaims(scope)).rejects.toThrow('Unexpected expense claim');
		await expect(getExpenseClaim(scope, row.id)).rejects.toThrow('Unexpected expense claim');
		await expect(createExpenseClaim(scope, input)).rejects.toThrow('Unexpected expense claim');
		await expect(updateExpenseClaim(scope, row.id, input)).rejects.toThrow('Unexpected expense claim');
	});

	it('rejects stale results after a company change', async () => {
		let current = true;
		const stillCurrent = () => current;
		request.mockResolvedValueOnce(Response.json([row]));
		const pending = listExpenseClaims({ ...scope, stillCurrent });
		current = false;
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(request.mock.calls[0][1]?.stillCurrent).toBe(stillCurrent);
	});

	it('rejects wrong states, pending operations and malformed data', async () => {
		request.mockResolvedValueOnce(Response.json(row))
			.mockResolvedValueOnce(Response.json({ ...row, state: 'submitted' }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(Response.json({ ...row, amountMinor: 1.25 }))
			.mockResolvedValueOnce(Response.json([row, row]))
			.mockResolvedValueOnce(new Response('broken JSON'));
		await expect(submitExpenseClaim(scope, row.id)).rejects.toThrow('Unexpected expense claim state');
		await expect(approveExpenseClaim(scope, row.id)).rejects.toThrow('Unexpected expense claim state');
		await expect(deleteExpenseClaim(scope, row.id)).rejects.toThrow('Unconfirmed expense request');
		await expect(getExpenseClaim(scope, row.id)).rejects.toThrow('Unexpected expense claim');
		await expect(listExpenseClaims(scope, { limit: 1 })).rejects.toThrow('Unexpected expense list');
		await expect(listExpenseClaims(scope)).rejects.toThrow('Invalid expense response');
	});
});
