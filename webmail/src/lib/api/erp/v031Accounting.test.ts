import { assert, beforeEach, describe, expect, it, vi } from 'vitest';
import { httpRequest, problemFromResponse } from '$lib/http';
import { expectGatewayPathGap } from './gatewayPaths.test-support';
import {
	AccountingError,
	createV031AccountingClient,
	type JournalEntryPostRequest,
	type PartyCreateRequest,
	type V031AccountingRoutes
} from './v031Accounting';

vi.mock('$lib/http', async (importOriginal) => {
	const actual = await importOriginal<typeof import('$lib/http')>();
	return { ...actual, httpRequest: vi.fn() };
});

const send = vi.mocked(httpRequest);
const routes = {
	erp_account_create: '/api/fixtures/accounts',
	erp_journal_create: '/api/fixtures/journals',
	erp_party_create: '/api/fixtures/parties',
	erp_sequence_next: '/api/fixtures/sequences',
	erp_fiscal_period_transition: '/api/fixtures/periods',
	erp_journal_entry_post: '/api/fixtures/post',
	erp_journal_entry_reverse: '/api/fixtures/reverse'
} satisfies V031AccountingRoutes;
const client = createV031AccountingClient(routes);
const enabled = { enabled: true };
const maxId = '9223372036854775807';
const scope = { tenantId: '9007199254740992', companyId: '9007199254740993' };
const account = { ...scope, code: '1001', name: 'Cash', accountType: 'asset' };
const journal = { ...scope, code: 'G', name: 'General', journalKind: 'general' };
const party: PartyCreateRequest = {
	...scope, code: 'A', legalName: 'Alpha', taxId: null,
	isCustomer: true, isVendor: false, currencyCode: 'CNY'
};
const sequence = { ...scope, seriesKey: 'journal' };
const transition = { ...scope, periodId: '4', state: 'closing' };
const post: JournalEntryPostRequest = {
	...scope, journalId: '3', periodId: '4', postingDate: '2026-01-15', currencyCode: 'CNY',
	lines: [
		{ account_id: '5', debit_minor: 125 },
		{ account_id: '6', party_id: maxId, credit_minor: 125 }
	]
};
const reverse = { ...scope, entryId: maxId, periodId: '8', postingDate: '2026-02-01' };

beforeEach(() => {
	send.mockReset();
});

function expectCommand(path: string, input: typeof scope) {
	expect(send).toHaveBeenCalledOnce();
	const [url, options] = send.mock.calls[0];
	expect(url).toBe(path);
	expect(options?.method).toBe('POST');
	expect(options?.onError).toBe(problemFromResponse);
	expect(options?.headers).toStrictEqual({
		'content-type': 'application/json',
		'X-Tenant-Id': input.tenantId,
		'X-Company-Id': input.companyId
	});
	expect(JSON.parse(String(options?.body))).toStrictEqual(input);
}

describe('V031 reducer requests and scalar results', () => {
	it('maps the gateway path gap for V031', async () => {
		await expectGatewayPathGap(31, routes, 'erp_sequence_next',
			bindings => createV031AccountingClient(bindings).sequenceNext(sequence, enabled), send);
	});

	it('creates an account with small decimal IDs and returns the bare generated ID', async () => {
		const input = { ...account, tenantId: '1', companyId: '2', name: 'Cash "A"\nreserve' };
		send.mockResolvedValueOnce(Response.json(maxId, { status: 201 }));
		await expect(client.accountCreate(input, enabled)).resolves.toBe(maxId);
		expectCommand(routes.erp_account_create, input);
	});

	it('creates a journal without merging adjacent company and tenant IDs', async () => {
		send.mockResolvedValueOnce(Response.json('3'));
		await expect(client.journalCreate(journal, enabled)).resolves.toBe('3');
		expectCommand(routes.erp_journal_create, journal);
	});

	it.each([null, '001-A'])('includes the required party taxId %j and both flags', async taxId => {
		const input = { ...party, taxId };
		send.mockResolvedValueOnce(Response.json('7'));
		await expect(client.partyCreate(input, enabled)).resolves.toBe('7');
		expectCommand(routes.erp_party_create, input);
	});

	it.each(['000001', 'AR-000003'])('preserves sequence text %s', async receipt => {
		send.mockResolvedValueOnce(Response.json(receipt));
		await expect(client.sequenceNext(sequence, enabled)).resolves.toBe(receipt);
		expectCommand(routes.erp_sequence_next, sequence);
	});

	it.each([transition, { ...transition, state: 'open', reason: 'Correct opening balance' }])(
		'returns JSON null for a transition to $state', async input => {
			send.mockResolvedValueOnce(Response.json(null));
			await expect(client.fiscalPeriodTransition(input, enabled)).resolves.toBeNull();
			expectCommand(routes.erp_fiscal_period_transition, input);
		}
	);

	it('posts snake_case recordset keys and omits absent optional values', async () => {
		const input = {
			...post,
			lines: [{ ...post.lines[0], party_id: null, credit_minor: null }, post.lines[1]]
		};
		send.mockResolvedValueOnce(Response.json(maxId));
		await expect(client.journalEntryPost(input, enabled)).resolves.toBe(maxId);
		expectCommand(routes.erp_journal_entry_post, post);
		expect(input.lines[0].party_id).toBeNull();
	});

	it('sends signed i64 amounts as exact JSON numbers and leaves accounting rules to SQL', async () => {
		const input = {
			...post,
			lines: [
				{ account_id: '5', debit_minor: 9223372036854775807n, credit_minor: 0 },
				{ account_id: '6', credit_minor: -9223372036854775808n }
			]
		};
		send.mockResolvedValueOnce(Response.json('9'));
		await client.journalEntryPost(input, enabled);
		const body = send.mock.calls[0][1]?.body;
		expect(body).toContain('"debit_minor":9223372036854775807,"credit_minor":0');
		expect(body).toContain('"credit_minor":-9223372036854775808}');
	});

	it('reverses by entry, target period and date without copying the original lines', async () => {
		send.mockResolvedValueOnce(Response.json('10'));
		await expect(client.journalEntryReverse(reverse, enabled)).resolves.toBe('10');
		expectCommand(routes.erp_journal_entry_reverse, reverse);
	});
});

describe('V031 admission and wire validation', () => {
	it('defaults every command to off and checks the capability on every call', async () => {
		for (const request of [
			() => client.accountCreate(account),
			() => client.journalCreate(journal),
			() => client.partyCreate(party),
			() => client.sequenceNext(sequence),
			() => client.fiscalPeriodTransition(transition),
			() => client.journalEntryPost(post),
			() => client.journalEntryReverse(reverse)
		]) {
			await expect(request()).rejects.toThrow('ERP is disabled');
		}
		await expect(client.sequenceNext(sequence, { enabled: false })).rejects.toThrow('ERP is disabled');
		expect(send).not.toHaveBeenCalled();
	});

	it('keeps the command key and session controls out of the DTO', async () => {
		const signal = new AbortController().signal;
		const stillCurrent = () => true;
		const options = { ...enabled, signal, stillCurrent, idempotencyKey: 'Post:Ab!~' };
		send.mockResolvedValueOnce(Response.json('10'));
		await client.journalEntryPost(post, options);
		const init = send.mock.calls[0][1];
		expect(init?.signal).toBe(signal);
		expect(init?.stillCurrent).toBe(stillCurrent);
		expect(init?.headers).toMatchObject({ 'Idempotency-Key': 'Post:Ab!~' });
		expect(JSON.parse(String(init?.body))).toStrictEqual(post);
	});

	it.each([
		{ change: 'access revocation', nextCompany: null },
		{ change: 'a company switch', nextCompany: '2' }
	])('discards a successful posting after $change while in flight', async ({ nextCompany }) => {
		let companyId: string | null = scope.companyId;
		const reply = Promise.withResolvers<Response>();
		send.mockReturnValueOnce(reply.promise);
		const pending = client.journalEntryPost(post, {
			...enabled, stillCurrent: () => companyId === post.companyId
		});
		expect(send).toHaveBeenCalledOnce();
		companyId = nextCompany;
		const response = Response.json(maxId);
		reply.resolve(response);
		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(response.bodyUsed).toBe(false);
	});

	it('does not send a posting after revocation', async () => {
		await expect(client.journalEntryPost(post, { ...enabled, stillCurrent: () => false }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(send).not.toHaveBeenCalled();
	});

	it('discards a posting receipt when cancelled during the body read', async () => {
		const controller = new AbortController();
		const response = Response.json(maxId);
		vi.spyOn(response, 'json').mockImplementationOnce(async () => {
			controller.abort();
			return maxId;
		});
		send.mockResolvedValueOnce(response);
		await expect(client.journalEntryPost(post, { ...enabled, signal: controller.signal }))
			.rejects.toMatchObject({ name: 'AbortError' });
	});

	it('refuses invalid keys and routes before dispatch', async () => {
		await expect(client.accountCreate(account, { ...enabled, idempotencyKey: 'a\nb' }))
			.rejects.toThrow(TypeError);
		const invalid = createV031AccountingClient({ ...routes, erp_sequence_next: '/api/../other' });
		await expect(invalid.sequenceNext(sequence, enabled)).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it.each(['0', '01', '-1', '9223372036854775808', '1\n'])(
		'rejects noncanonical scope and nested IDs %j', async bad => {
			await expect(client.accountCreate({ ...account, tenantId: bad }, enabled)).rejects.toThrow(TypeError);
			await expect(client.accountCreate({ ...account, companyId: bad }, enabled)).rejects.toThrow(TypeError);
			await expect(client.journalEntryReverse({ ...reverse, entryId: bad }, enabled)).rejects.toThrow(TypeError);
			await expect(client.fiscalPeriodTransition({ ...transition, periodId: bad }, enabled)).rejects.toThrow(TypeError);
			for (const line of [{ account_id: bad }, { account_id: '1', party_id: bad }]) {
				await expect(client.journalEntryPost({ ...post, lines: [line] }, enabled)).rejects.toThrow(TypeError);
			}
			expect(send).not.toHaveBeenCalled();
		}
	);

	it('rejects numeric IDs, missing taxId and extra fields from untyped input', async () => {
		const numeric = { ...post };
		Reflect.set(numeric, 'journalId', 3);
		await expect(client.journalEntryPost(numeric, enabled)).rejects.toThrow(TypeError);
		const missing = { ...party };
		Reflect.deleteProperty(missing, 'taxId');
		await expect(client.partyCreate(missing, enabled)).rejects.toThrow(TypeError);
		const forged = { ...account, actorId: '1' };
		await expect(client.accountCreate(forged, enabled)).rejects.toThrow(TypeError);
		const lines = [{ account_id: '5', debitMinor: 125 }];
		await expect(client.journalEntryPost({ ...post, lines }, enabled)).rejects.toThrow(TypeError);
		expect(send).not.toHaveBeenCalled();
	});

	it('rejects fractional, imprecise and overflowing amounts before serialization', async () => {
		for (const amount of [0.5, NaN, Infinity, 2 ** 53, 9223372036854775808n, -9223372036854775809n]) {
			const lines = [{ account_id: '5', debit_minor: amount }];
			await expect(client.journalEntryPost({ ...post, lines }, enabled)).rejects.toThrow(TypeError);
		}
		expect(send).not.toHaveBeenCalled();
	});
});

describe('V031 failure handling', () => {
	it.each([202, 206])('rejects a posting ID on HTTP %i without replay', async status => {
		const response = Response.json(maxId, { status });
		send.mockResolvedValueOnce(response);
		await expect(client.journalEntryPost(post, enabled)).rejects.toBeInstanceOf(AccountingError);
		expect(response.bodyUsed).toBe(false);
		expect(send).toHaveBeenCalledOnce();
	});

	it('discards transport errors from a previous company', async () => {
		let current = true;
		send.mockImplementationOnce(async () => {
			current = false;
			throw new TypeError('Connection lost');
		});
		await expect(client.journalEntryPost(post, { ...enabled, stillCurrent: () => current }))
			.rejects.toMatchObject({ name: 'AbortError' });
		expect(send).toHaveBeenCalledOnce();
	});

	it('rejects wrapped, numeric or invalid IDs and incorrect scalar types', async () => {
		for (const receipt of [{ id: '1' }, 1, '0', '01', '9223372036854775808', null]) {
			send.mockResolvedValueOnce(Response.json(receipt));
			await expect(client.accountCreate(account, enabled)).rejects.toThrow(TypeError);
		}
		send.mockResolvedValueOnce(Response.json(1)).mockResolvedValueOnce(new Response(null, { status: 204 }));
		await expect(client.sequenceNext(sequence, enabled)).rejects.toThrow(TypeError);
		await expect(client.fiscalPeriodTransition(transition, enabled)).rejects.toThrow(TypeError);
	});

	it('redacts problem fields, preserves the original cause and never retries a posting', async () => {
		const cause = await problemFromResponse(Response.json({
			status: 400, code: 'ledger_busy', detail: 'Private diagnostic', retryable: true,
			trace: 'Internal event'
		}, { status: 503 }));
		send.mockRejectedValueOnce(cause);
		const error = await client.journalEntryPost(post, enabled).catch((reason: unknown) => reason);
		assert(error instanceof AccountingError);
		expect(error.message).toBe('Accounting request failed');
		expect(error.cause).toBe(cause);
		expect(error.problem).toStrictEqual({ status: 503, code: 'ledger_busy', retryable: true });
		expect(JSON.stringify(error)).not.toContain('Private diagnostic');
		expect(send).toHaveBeenCalledOnce();
	});

	it('preserves network failures as causes and propagates cancellation by identity', async () => {
		const cause = new TypeError('Connection lost');
		const abort = new DOMException('Superseded', 'AbortError');
		send.mockRejectedValueOnce(cause).mockRejectedValueOnce(abort);
		await expect(client.sequenceNext(sequence, enabled)).rejects.toMatchObject({
			cause, problem: { status: 500 }
		});
		await expect(client.sequenceNext(sequence, enabled)).rejects.toBe(abort);
		expect(send).toHaveBeenCalledTimes(2);
	});
});
