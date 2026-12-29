import { beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, ProblemError } from '$lib/http';
import { expectGatewayPathGap } from './gatewayPaths.test-support';
import {
	createV033OpsCnClient,
	V033ProblemError,
	type V033Options,
	type V033Routes
} from './v033OpsCn';

vi.mock('$lib/http', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/http')>(),
	httpRequest: vi.fn()
}));

// Distinct test paths expose a mismatched binding without assuming a server route.
const routes = {
	erp_bom_edge_add: '/api/fixtures/bom',
	erp_expense_claim_submit: '/api/fixtures/submit',
	erp_expense_claim_approve: '/api/fixtures/approve',
	erp_timesheet_log: '/api/fixtures/time',
	erp_jurisdiction_pack_activate: '/api/fixtures/pack',
	erp_bank_statement_import: '/api/fixtures/bank',
	erp_subscription_transition: '/api/fixtures/subscription',
	erp_cn_einvoice_issue: '/api/fixtures/invoice',
	erp_cn_seal_record: '/api/fixtures/seal'
} satisfies V033Routes;

const api = createV033OpsCnClient(routes);
const send = vi.mocked(httpRequest);
const enabled = { enabled: true };
const scope = { tenantId: '9007199254740992', companyId: '9007199254740993' };
const maxId = '9223372036854775807';
const digest = 'ab'.repeat(32);
const bom = { ...scope, parentProductId: '3', componentProductId: maxId, qtyMilli: 1250 };
const expense = { ...scope, totalMinor: 125, currencyCode: 'CNY', receiptSha256: digest };
const approval = { ...scope, claimId: maxId };
const time = { ...scope, employeeUserId: '3', workDate: '2026-01-15', minutes: 30 };
const bank = {
	...scope, externalRef: 'bank-A', statementDate: '2026-01-15', amountMinor: -125,
	currencyCode: 'CNY', formatKind: 'csv'
};
const invoice = {
	...scope, invoiceId: maxId, fapiaoCode: '0012', fapiaoNumber: '000014', vatRateBp: 600
};
const seal = { ...scope, sealKind: 'contract', contractDigestSha256: digest, requestedBy: '4' };

function example<T, R>(
	reducer: keyof V033Routes,
	command: (request: T, options?: V033Options) => Promise<R>,
	request: T,
	result: R
) {
	return { reducer, request, result, run: (options?: V033Options) => command(request, options) };
}

const cases = [
	example('erp_bom_edge_add', api.bomEdgeAdd, bom, null),
	example('erp_expense_claim_submit', api.expenseClaimSubmit, expense, maxId),
	example('erp_expense_claim_approve', api.expenseClaimApprove, approval, null),
	example('erp_timesheet_log', api.timesheetLog, { ...time, billable: true, noteRefId: 'note-A' }, '5'),
	example('erp_jurisdiction_pack_activate', api.jurisdictionPackActivate,
		{ ...scope, packCode: 'CN', packVersion: '1' }, null),
	example('erp_bank_statement_import', api.bankStatementImport, { ...bank, reconciledInvoiceId: maxId }, '6'),
	example('erp_subscription_transition', api.subscriptionTransition, { ...scope, subId: '7', state: 'paused' }, null),
	example('erp_cn_einvoice_issue', api.cnEinvoiceIssue, { ...invoice, isRedLetter: true }, '8'),
	example('erp_cn_seal_record', api.cnSealRecord, seal, '9')
];

beforeEach(() => {
	send.mockReset();
});

describe('V033 reducer contracts', () => {
	it('maps the gateway path gap for V033', async () => {
		await expectGatewayPathGap(33, routes, 'erp_bom_edge_add',
			bindings => createV033OpsCnClient(bindings).bomEdgeAdd(bom, enabled), send);
	});

	it.each(cases)('posts only the $reducer DTO and reads its scalar result', async ({ reducer, request, result, run }) => {
		const signal = new AbortController().signal;
		const stillCurrent = () => true;
		const idempotencyKey = 'Op!~42';
		send.mockResolvedValueOnce(Response.json(result));
		await expect(run({ ...enabled, signal, stillCurrent, idempotencyKey })).resolves.toBe(result);
		expect(send).toHaveBeenCalledTimes(1);
		expect(send).toHaveBeenCalledWith(routes[reducer], {
			method: 'POST', cache: 'no-store', signal, stillCurrent, onError: expect.any(Function),
			headers: {
				'Content-Type': 'application/json',
				'X-Tenant-Id': scope.tenantId,
				'X-Company-Id': scope.companyId,
				'Idempotency-Key': idempotencyKey
			},
			body: JSON.stringify(request)
		});
	});

	it.each(cases)('requires the effective capability on every $reducer call', async ({ run }) => {
		await expect(run()).rejects.toThrow('ERP is disabled');
		await expect(run({ enabled: false })).rejects.toThrow('ERP is disabled');
		expect(send).not.toHaveBeenCalled();
	});

	it('emits false defaults and omits absent or null optional references', async () => {
		send.mockResolvedValueOnce(Response.json('1'))
			.mockResolvedValueOnce(Response.json('2'))
			.mockResolvedValueOnce(Response.json('3'))
			.mockResolvedValueOnce(Response.json('4'))
			.mockResolvedValueOnce(Response.json('5'));
		await api.timesheetLog(time, enabled);
		await api.timesheetLog({ ...time, noteRefId: null }, enabled);
		await api.bankStatementImport(bank, enabled);
		await api.bankStatementImport({ ...bank, reconciledInvoiceId: null }, enabled);
		await api.cnEinvoiceIssue(invoice, enabled);
		const expectedTime = JSON.stringify({ ...time, billable: false });
		expect(send.mock.calls.map(([, options]) => options?.body)).toEqual([
			expectedTime, expectedTime, JSON.stringify(bank), JSON.stringify(bank),
			JSON.stringify({ ...invoice, isRedLetter: false })
		]);
		expect(send.mock.calls[0][1]?.headers).not.toHaveProperty('Idempotency-Key');
	});

	it('preserves signed i64 extremes as JSON numbers and escapes text separately', async () => {
		const externalRef = 'a"b\\c\n';
		send.mockResolvedValueOnce(Response.json(maxId)).mockResolvedValueOnce(Response.json(null));
		await api.bankStatementImport({ ...bank, externalRef, amountMinor: -9223372036854775808n }, enabled);
		await api.bomEdgeAdd({ ...bom, qtyMilli: 9223372036854775807n }, enabled);
		expect(send.mock.calls[0][1]?.body).toBe(
			JSON.stringify({ ...bank, externalRef }).replace('-125', '-9223372036854775808')
		);
		expect(send.mock.calls[1][1]?.body).toBe(JSON.stringify(bom).replace('1250', maxId));
	});
});

describe('V033 request validation', () => {
	it('rejects malformed contract digests without normalizing the seal evidence', async () => {
		for (const contractDigestSha256 of [
			'', digest.slice(1), digest + '0', digest.toUpperCase(), 'g'.repeat(64), digest + '\n'
		]) {
			await expect(api.cnSealRecord({ ...seal, contractDigestSha256 }, enabled)).rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});

	it('rejects percentages and unsupported VAT basis points before red-letter issuance', async () => {
		for (const vatRateBp of [-600, 6, 9, 13, 500, 600.5, 1301]) {
			const request = { ...invoice, isRedLetter: true, vatRateBp };
			await expect(api.cnEinvoiceIssue(request, enabled)).rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});

	it.each(['', '0', '03', '-1', '1.0', '9223372036854775808', '1\n'])(
		'rejects noncanonical scope, required and optional IDs %j before dispatch', async value => {
			await expect(api.expenseClaimApprove({ ...approval, tenantId: value }, enabled)).rejects.toThrow(TypeError);
			await expect(api.expenseClaimApprove({ ...approval, companyId: value }, enabled)).rejects.toThrow(TypeError);
			await expect(api.cnSealRecord({ ...seal, requestedBy: value }, enabled)).rejects.toThrow(TypeError);
			await expect(api.bankStatementImport({ ...bank, reconciledInvoiceId: value }, enabled)).rejects.toThrow(TypeError);
			expect(send).not.toHaveBeenCalled();
		}
	);

	it('rejects caller identity, extra fields, numeric IDs and non-boolean flags', async () => {
		const forged = { ...expense, actorId: '7' };
		const extra = { ...approval, defaultEnabled: true };
		await expect(api.expenseClaimSubmit(forged, enabled)).rejects.toThrow(TypeError);
		await expect(api.expenseClaimApprove(extra, enabled)).rejects.toThrow(TypeError);
		// @ts-expect-error Exercise a JSON number arriving from an untyped caller.
		await expect(api.expenseClaimApprove({ ...approval, claimId: 1 }, enabled)).rejects.toThrow(TypeError);
		// @ts-expect-error Only a missing flag receives the default.
		await expect(api.timesheetLog({ ...time, billable: null }, enabled)).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it('rejects imprecise, fractional, non-finite and out-of-range integers', async () => {
		for (const totalMinor of [1.2, Infinity, NaN, Number.MAX_SAFE_INTEGER + 1, 9223372036854775808n, -9223372036854775809n]) {
			await expect(api.expenseClaimSubmit({ ...expense, totalMinor }, enabled)).rejects.toThrow(TypeError);
		}
		for (const minutes of [1.5, NaN, 2147483648, -2147483649]) {
			await expect(api.timesheetLog({ ...time, minutes }, enabled)).rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});

	it('rejects an invalid command key and a route outside the API namespace', async () => {
		const invalid = createV033OpsCnClient({ ...routes, erp_bom_edge_add: '/api/../other' });
		await expect(invalid.bomEdgeAdd(bom, enabled)).rejects.toThrow(TypeError);
		await expect(api.bomEdgeAdd(bom, { ...enabled, idempotencyKey: 'a b' })).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});
});

describe('V033 responses and failures', () => {
	it('does not dispatch an approval for an expired session', async () => {
		await expect(api.expenseClaimApprove(approval, { ...enabled, stillCurrent: () => false }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(send).not.toHaveBeenCalled();
	});

	it('rejects a partial response even when the approval body is null', async () => {
		const response = Response.json(null, { status: 206 });
		send.mockResolvedValueOnce(response);
		await expect(api.expenseClaimApprove(approval, enabled)).rejects.toThrow('Unconfirmed ERP command');
		expect(response.bodyUsed).toBe(false);
		expect(send).toHaveBeenCalledOnce();
	});

	it.each([1, '', '0', '01', '9223372036854775808', null, { id: '3' }])(
		'rejects invalid generated ID %j', async result => {
			send.mockResolvedValueOnce(Response.json(result));
			await expect(api.expenseClaimSubmit(expense, enabled)).rejects.toThrow(TypeError);
		}
	);

	it('accepts empty 204 responses only for unit results and refuses non-null unit receipts', async () => {
		send.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(new Response(null, { status: 204 }))
			.mockResolvedValueOnce(Response.json({ ok: true }));
		await expect(api.bomEdgeAdd(bom, enabled)).resolves.toBeNull();
		await expect(api.timesheetLog(time, enabled)).rejects.toThrow(TypeError);
		await expect(api.expenseClaimApprove(approval, enabled)).rejects.toThrow(TypeError);
	});

	it('does not acknowledge pending writes or expose malformed response text', async () => {
		send.mockResolvedValueOnce(Response.json('3', { status: 202 }))
			.mockResolvedValueOnce(new Response('private diagnostic'));
		await expect(api.expenseClaimSubmit(expense, enabled)).rejects.toThrow('Unconfirmed ERP command');
		await expect(api.expenseClaimSubmit(expense, enabled)).rejects.toMatchObject({
			message: 'Invalid ERP response', cause: expect.any(SyntaxError)
		});
	});

	it('exposes only redacted machine fields and preserves the original problem as cause', async () => {
		const response = Response.json({
			status: 500, code: 'BZ040', detail: 'private diagnostic',
			retryable: false, trace: 'private trace'
		}, { status: 409 });
		let cause: unknown;
		send.mockImplementationOnce(async (_, options) => {
			cause = await options?.onError?.(response);
			throw cause;
		});
		const error = await api.bankStatementImport(bank, enabled).catch((cause: unknown) => cause);
		expect(error).toBeInstanceOf(V033ProblemError);
		if (!(error instanceof V033ProblemError)) throw error;
		expect(cause).toBeInstanceOf(ProblemError);
		expect(error.cause).toBe(cause);
		expect(error.message).toBe('ERP command failed');
		expect(error.problem).toStrictEqual({ status: 409, code: 'BZ040', retryable: false });
		expect(JSON.stringify(error)).not.toContain('private');
		expect(send).toHaveBeenCalledTimes(1);
	});

	it('preserves transport and cancellation identity without replaying writes', async () => {
		for (const cause of [new TypeError('network'), new DOMException('cancelled', 'AbortError')]) {
			send.mockRejectedValueOnce(cause);
			await expect(api.cnSealRecord(seal, enabled)).rejects.toBe(cause);
		}
		expect(send).toHaveBeenCalledTimes(2);
	});

	it.each([409, 500])('leaves a stale %i error unread after revocation', async status => {
		let current = true;
		const response = Response.json({ detail: 'private diagnostic' }, { status });
		send.mockImplementationOnce(async (_, options) => {
			current = false;
			throw await options?.onError?.(response);
		});
		await expect(api.expenseClaimSubmit(expense, { ...enabled, stillCurrent: () => current }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	it('discards a parsed problem if the company changes before the request rejects', async () => {
		let current = true;
		const response = Response.json({ code: 'BZ040' }, { status: 409 });
		send.mockImplementationOnce(async (_, options) => {
			const problem = await options?.onError?.(response);
			current = false;
			throw problem;
		});
		await expect(api.expenseClaimSubmit(expense, { ...enabled, stillCurrent: () => current }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(true);
	});

	it('leaves the response unread if the session is revoked in flight', async () => {
		let current = true;
		let respond!: (response: Response) => void;
		send.mockReturnValueOnce(new Promise<Response>(resolve => { respond = resolve; }));
		const pending = api.expenseClaimSubmit(expense, { ...enabled, stillCurrent: () => current });
		expect(send).toHaveBeenCalledTimes(1);

		current = false;
		const response = Response.json(maxId);
		respond(response);
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	it('discards a failed body read after a company switch', async () => {
		let current = true;
		const response = Response.json('1');
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			current = false;
			throw new TypeError('Body read failed');
		});
		send.mockResolvedValueOnce(response);
		await expect(api.cnEinvoiceIssue(invoice, { ...enabled, stillCurrent: () => current }))
			.rejects.toMatchObject({ name: 'AbortError' });
	});

	it('discards a result if the session changed while reading the response', async () => {
		let current = true;
		const response = Response.json('1');
		vi.spyOn(response, 'json').mockImplementation(async () => {
			current = false;
			return '1';
		});
		send.mockResolvedValueOnce(response);
		await expect(api.cnEinvoiceIssue(invoice, { ...enabled, stillCurrent: () => current }))
			.rejects.toMatchObject({ name: 'AbortError' });
	});
});
