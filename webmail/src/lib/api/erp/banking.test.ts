import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import type { LedgerEntry, PreviewMatch } from '$lib/components/erp/bank-reconciliation/reconciliation';
import type { StatementLine } from '$lib/components/erp/bank-reconciliation/statement';
import {
	createBankStatement, deleteBankStatement, ErpDisabledError, getBankStatement,
	listBankLedger, listBankStatements, reconcileBankStatement, updateBankStatement,
	type BankingContext, type BankStatementInput
} from './banking';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

const request = vi.mocked(httpRequest);
const account = { companyId: 17, accountId: 'bank/one' };
const context = { ...account, erpEnabled: true };
const grant = { tenantId: 'tenant', identityId: 'member', capabilityKey: 'grant-1' };
const ledgerContext = { ...context, ...grant };
const line: StatementLine = {
	id: 'ref/1 ?#', date: '2026-02-28', amountMinor: -1250n, currency: 'USD',
	reference: 'R8', description: 'Wire transfer'
};
const input: BankStatementInput = { ...line, format: 'CAMT' };
const match: PreviewMatch = { statementId: line.id, ledgerId: 'L1', confidence: 100 };
const wire = { ...input, amountMinor: '-1250' };
const open = { ...account, ...wire, status: 'open', ledgerId: null };
const ledger = {
	...account, ...grant, id: 'L1', date: line.date, amountMinor: '-1250',
	currency: line.currency, reference: line.reference, status: 'open'
};
const base = '/api/erp/banking/accounts/bank%2Fone';
const statements = base + '/statements';
const item = statements + '/ref%2F1%20%3F%23';

beforeEach(() => {
	request.mockReset();
});

describe('banking admission', () => {
	it('defaults every operation to disabled before validating the request', async () => {
		const off = { companyId: 0, accountId: '' };
		await expect(listBankStatements(off, { limit: 0 })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(listBankLedger({ ...off, ...grant })).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(getBankStatement(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(createBankStatement(off, input)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(updateBankStatement(off, '', line)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(deleteBankStatement(off, '')).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(reconcileBankStatement(off, match)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(listBankStatements(account)).rejects.toBeInstanceOf(ErpDisabledError);
		await expect(listBankStatements({ ...account, erpEnabled: false })).rejects.toBeInstanceOf(ErpDisabledError);
		const invalid = { ...account, erpEnabled: 'true' } as unknown as BankingContext;
		await expect(listBankStatements(invalid)).rejects.toBeInstanceOf(ErpDisabledError);
		expect(request).not.toHaveBeenCalled();
	});

	it.each([0, -1, 1.1, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1, '17'])(
		'rejects company ID %s without dispatch', async companyId => {
			const invalid = { ...context, companyId: companyId as number };
			await expect(getBankStatement(invalid, line.id)).rejects.toThrow(TypeError);
			await expect(createBankStatement(invalid, input)).rejects.toThrow(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each(['', ' ', ' leading', 'x'.repeat(129), 'a\nb', 'a\u0000b', 'a\u007fb', 'a\u202eb', '.', '..'])(
		'rejects invalid account, statement and ledger IDs %j', async id => {
			await expect(listBankStatements({ ...context, accountId: id })).rejects.toThrow(TypeError);
			await expect(getBankStatement(context, id)).rejects.toThrow(TypeError);
			await expect(createBankStatement(context, { ...input, id })).rejects.toThrow(TypeError);
			await expect(reconcileBankStatement(context, { ...match, ledgerId: id })).rejects.toThrow(TypeError);
			await expect(listBankLedger({ ...ledgerContext, identityId: id })).rejects.toThrow(TypeError);
			expect(request).not.toHaveBeenCalled();
		}
	);

	it.each([
		{ limit: 0 }, { limit: -1 }, { limit: 101 }, { limit: 0.5 }, { limit: NaN },
		{ offset: -1 }, { offset: 1.5 }, { offset: 1_000_001 }, { offset: Infinity }
	])('rejects out-of-bounds pagination %j', async page => {
		await expect(listBankStatements(context, page)).rejects.toThrow(RangeError);
		await expect(listBankLedger(ledgerContext, page)).rejects.toThrow(RangeError);
		expect(request).not.toHaveBeenCalled();
	});

	it('keeps imports within preview bounds', async () => {
		for (const change of [
			{ date: '2026-02-29' }, { amountMinor: 0n }, { amountMinor: 10n ** 15n },
			{ reference: 'r'.repeat(257) }, { description: 'd'.repeat(1025) }, { currency: 'usd' }
		]) {
			await expect(createBankStatement(context, { ...input, ...change })).rejects.toThrow(TypeError);
		}
		expect(request).not.toHaveBeenCalled();
	});
});

describe('banking transport', () => {
	it('lists and gets account movements with encoded IDs and exact amounts', async () => {
		const signal = new AbortController().signal;
		const expected = { ...open, amountMinor: -1250n };
		request.mockResolvedValueOnce(Response.json([open])).mockResolvedValueOnce(Response.json(open));
		await expect(listBankStatements({ ...context, signal }, { offset: 1_000_000, limit: 100 }))
			.resolves.toEqual([expected]);
		await expect(getBankStatement({ ...context, signal }, line.id)).resolves.toEqual(expected);
		expect(request.mock.calls.map(([path]) => path)).toEqual([statements + '?offset=1000000&limit=100', item]);
		for (const [, options] of request.mock.calls) {
			expect(options).toMatchObject({
				method: 'GET', signal, cache: 'no-store', headers: { 'X-Company-Id': '17' },
				onError: problemFromResponse
			});
			expect(options?.body).toBeUndefined();
		}
	});

	it('returns ledger rows usable by the preview without sending identity or grant fields', async () => {
		request.mockResolvedValueOnce(Response.json([ledger]));
		const entries: LedgerEntry[] = await listBankLedger(ledgerContext);
		expect(entries).toEqual([{ ...ledger, companyId: '17', amountMinor: -1250n }]);
		expect(request).toHaveBeenCalledWith(base + '/ledger?offset=0&limit=50', expect.objectContaining({
			method: 'GET', headers: { 'X-Company-Id': '17' }, body: undefined
		}));
	});

	it('sends only editable fields and requires confirmed creation, correction and deletion', async () => {
		const annotations = { reference: 'R9', description: 'Corrected' };
		const draft = { ...input, ...grant, companyId: 88, accountId: 'other', status: 'reconciled' };
		request.mockResolvedValueOnce(Response.json(open, { status: 201 }))
			.mockResolvedValueOnce(Response.json({ ...open, ...annotations }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(createBankStatement(context, draft)).resolves.toEqual({ ...open, amountMinor: -1250n });
		await expect(updateBankStatement(context, line.id, { ...draft, ...annotations }))
			.resolves.toMatchObject(annotations);
		await expect(deleteBankStatement(context, line.id)).resolves.toBeUndefined();
		expect(request.mock.calls.map(([url, opts]) => [
			url, opts?.method, opts?.body ? JSON.parse(String(opts.body)) : undefined
		])).toEqual([
			[statements, 'POST', wire], [item, 'PATCH', annotations],
			[item, 'DELETE', undefined]
		]);
		for (const [, options] of request.mock.calls) {
			expect(options?.headers).toMatchObject({ 'X-Company-Id': '17' });
			if (options?.body) expect(options.headers).toMatchObject({ 'content-type': 'application/json' });
		}
	});

	it('submits the selected pair without treating preview confidence as authority', async () => {
		const reconciled = { ...open, status: 'reconciled', ledgerId: 'L1' };
		request.mockResolvedValueOnce(Response.json(reconciled));
		await expect(reconcileBankStatement(context, match)).resolves.toEqual({ ...reconciled, amountMinor: -1250n });
		expect(request).toHaveBeenCalledWith(item + '/reconcile', expect.objectContaining({
			method: 'POST', headers: { 'X-Company-Id': '17', 'content-type': 'application/json' },
			body: JSON.stringify({ ledgerId: 'L1' })
		}));
	});
});

describe('banking refusals and response isolation', () => {
	it('preserves the shared session denial without retrying', async () => {
		const expired = Object.assign(new Error('Session expired'), { status: 401 });
		request.mockRejectedValueOnce(expired);
		await expect(createBankStatement(context, input)).rejects.toBe(expired);
		expect(request).toHaveBeenCalledOnce();
		expect(request.mock.calls[0][1]?.allowStatuses).toBeUndefined();
	});

	it.each([403, 404, 409])('propagates the HTTP problem on %i without fallback or replay', async status => {
		const problem = { code: 'banking_refused', detail: 'Request refused' };
		request.mockImplementation(async (_, options) => {
			const response = Response.json(problem, { status, headers: { 'x-request-id': 'case-1' } });
			if (options?.allowStatuses?.includes(status) || !options?.onError) return response;
			throw await options.onError(response);
		});
		const expected = { ...problem, status, name: 'ProblemError', requestId: 'case-1' };
		await expect(listBankStatements(context)).rejects.toMatchObject(expected);
		await expect(reconcileBankStatement(context, match)).rejects.toMatchObject(expected);
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('rejects a full page for one foreign, duplicate or malformed row', async () => {
		for (const row of [
			{ ...open, id: 'two', companyId: 20 }, { ...open, id: 'two', accountId: 'other' },
			open, null, { ...open, id: 'two', revoked: true }, { ...open, id: 'two', amountMinor: 1250 },
			{ ...open, id: 'two', status: 'reconciled', ledgerId: null }
		]) {
			request.mockResolvedValueOnce(Response.json([open, row]));
			await expect(listBankStatements(context)).rejects.toThrow('Unexpected banking response');
		}
		request.mockResolvedValueOnce(Response.json([open, { ...open, id: 'two' }]));
		await expect(listBankStatements(context, { limit: 1 })).rejects.toThrow('Unexpected banking response');
	});

	it('rejects mismatched or revoked ledger provenance', async () => {
		for (const change of [
			{ tenantId: 'other' }, { companyId: 18 }, { identityId: 'other' },
			{ accountId: 'other' }, { capabilityKey: 'grant-2' }, { revoked: true }
		]) {
			request.mockResolvedValueOnce(Response.json([{ ...ledger, ...change }]));
			await expect(listBankLedger(ledgerContext)).rejects.toThrow('Unexpected banking response');
		}
	});

	it('never substitutes a cached result for a different company using the same IDs', async () => {
		request.mockResolvedValueOnce(Response.json(open)).mockResolvedValueOnce(Response.json(open));
		await expect(getBankStatement(context, line.id)).resolves.toMatchObject(account);
		await expect(getBankStatement({ ...context, companyId: 18 }, line.id))
			.rejects.toThrow('Unexpected banking response');
		expect(request.mock.calls.map(([, opts]) => opts?.headers)).toEqual([
			{ 'X-Company-Id': '17' }, { 'X-Company-Id': '18' }
		]);
	});

	it('discards late results and problems after a grant change', async () => {
		let active = true;
		const scoped = { ...context, stillCurrent: () => active };
		request.mockResolvedValueOnce(Response.json(open)).mockRejectedValueOnce(new Error('Old grant'));
		const read = getBankStatement(scoped, line.id);
		const write = deleteBankStatement(scoped, line.id);
		active = false;
		expect(request.mock.calls[0][1]?.stillCurrent?.()).toBe(false);
		await expect(read).rejects.toMatchObject({ name: 'AbortError' });
		await expect(write).rejects.toMatchObject({ name: 'AbortError' });
		await expect(listBankStatements(scoped)).rejects.toMatchObject({ name: 'AbortError' });
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('rejects a foreign write receipt and preserves a transport failure', async () => {
		const failure = new TypeError('Connection lost');
		request.mockResolvedValueOnce(Response.json({ ...open, companyId: 18 }, { status: 201 }))
			.mockRejectedValueOnce(failure);
		await expect(createBankStatement(context, input)).rejects.toThrow('Unexpected banking response');
		await expect(deleteBankStatement(context, line.id)).rejects.toBe(failure);
		expect(request).toHaveBeenCalledTimes(2);
	});

	it('requires the requested receipt, including completed status and the selected ledger ID', async () => {
		request.mockResolvedValueOnce(Response.json({ ...open, id: 'other' }))
			.mockResolvedValueOnce(Response.json({ ...open, amountMinor: '1250' }, { status: 201 }))
			.mockResolvedValueOnce(Response.json(open))
			.mockResolvedValueOnce(Response.json({ ...open, status: 'reconciled', ledgerId: 'other' }))
			.mockResolvedValueOnce(new Response(null, { status: 202 }))
			.mockResolvedValueOnce(new Response('invalid JSON'));
		await expect(getBankStatement(context, line.id)).rejects.toThrow('Unexpected banking response');
		await expect(createBankStatement(context, input)).rejects.toThrow('Unexpected banking response');
		await expect(updateBankStatement(context, line.id, { ...line, reference: 'changed' }))
			.rejects.toThrow('Unexpected banking response');
		await expect(reconcileBankStatement(context, match)).rejects.toThrow('Unexpected banking response');
		await expect(deleteBankStatement(context, line.id)).rejects.toThrow('Unexpected banking response');
		await expect(listBankStatements(context)).rejects.toThrow('Unexpected banking response');
	});
});
