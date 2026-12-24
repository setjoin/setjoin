import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getAccountId } from './client';
import { savedSearchDelete, savedSearchList, savedSearchSet } from './savedsearches';

vi.mock('./client', async (importOriginal) => {
	const actual = await importOriginal<typeof import('./client')>();
	return { ...actual, getAccountId: vi.fn() };
});

const getAccountIdMock = vi.mocked(getAccountId);
const fetchMock = vi.fn<typeof fetch>();

function savedSearchResponse(created: { id: number; name: string; query: string; position: number }) {
	return {
		methodResponses: [
			['SavedSearch/set', { accountId: 'acct-primary', created }, '0'],
		],
	};
}

function jsonResponse(body: unknown): Response {
	return new Response(JSON.stringify(body), {
		status: 200,
		headers: { 'Content-Type': 'application/json' },
	});
}

type ListMethodResponse = [string, Record<string, unknown>, string];

const invalidSavedSearchListResponses: Array<[string, ListMethodResponse[]]> = [
	['wrong method', [['SavedSearch/set', { accountId: 'acct-primary', list: [] }, '0']]],
	['wrong call id', [['SavedSearch/list', { accountId: 'acct-primary', list: [] }, '1']]],
	['wrong account', [['SavedSearch/list', { accountId: 'other-account', list: [] }, '0']]],
	['missing account', [['SavedSearch/list', { list: [] }, '0']]],
	['missing list', [['SavedSearch/list', { accountId: 'acct-primary' }, '0']]],
	['malformed row', [['SavedSearch/list', { accountId: 'acct-primary', list: [{ id: '9', position: -1 }] }, '0']]],
	['multiple replies', [
		['SavedSearch/list', { accountId: 'acct-primary', list: [] }, '0'],
		['SavedSearch/list', { accountId: 'acct-primary', list: [] }, '1'],
	]],
];

describe('savedSearchList guard', () => {
	beforeEach(() => {
		getAccountIdMock.mockReset();
		fetchMock.mockReset();
		vi.stubGlobal('fetch', fetchMock);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('lists with exact account-scoped wire arguments and returns a normal server response', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({
			methodResponses: [['SavedSearch/list', {
				accountId: 'acct-primary',
				list: [
					{ id: '7', name: 'Example saved search', query: 'from:sample@example.test', position: 0 },
					{ id: 9, name: 'Second saved search', query: 'proposal', position: 2 },
				],
			}, '0']],
		}));

		const listed = await savedSearchList(() => true);

		expect(fetchMock).toHaveBeenCalledTimes(1);
		const init = fetchMock.mock.calls[0]?.[1];
		const body = JSON.parse(String(init?.body)) as { methodCalls: unknown };
		expect(body.methodCalls).toEqual([
			['SavedSearch/list', { accountId: 'acct-primary' }, '0'],
		]);
		expect(listed).toEqual([
			{ id: '7', name: 'Example saved search', query: 'from:sample@example.test', position: 0 },
			{ id: '9', name: 'Second saved search', query: 'proposal', position: 2 },
		]);
	});

	it.each([null, '', '   '])('does not list saved searches without a usable account id (%s)', async (accountId) => {
		getAccountIdMock.mockResolvedValueOnce(accountId);
		await expect(savedSearchList()).rejects.toThrow('Missing account id for saved searches');
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('rejects an empty SavedSearch/list methodResponses array before destructuring', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses: [] }));
		await expect(savedSearchList()).rejects.toThrow('SavedSearch/list returned no method responses');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it.each(invalidSavedSearchListResponses)('rejects a SavedSearch/list response with %s', async (_case, methodResponses) => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses }));
		await expect(savedSearchList()).rejects.toThrow();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it.each([
		['wrong method', [['SavedSearch/set', { type: 'error', description: 'Wrong-call failure' }, '0']]],
		['wrong call id', [['SavedSearch/list', { type: 'error', description: 'Wrong-call failure' }, '1']]],
		['unrelated error', [['error', { type: 'serverFail', description: 'Wrong-call failure' }, '1']]],
	] as Array<[string, ListMethodResponse[]]>)('does not surface a %s error description', async (_case, methodResponses) => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses }));
		await expect(savedSearchList()).rejects.toThrow('Unexpected saved search response');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('surfaces a correct-method error envelope description', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({
			methodResponses: [['error', {
				type: 'serverFail',
				description: 'Saved search list unavailable',
			}, '0']],
		}));
		await expect(savedSearchList()).rejects.toThrow('Saved search list unavailable');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
});
describe('savedSearchSet guard', () => {
	beforeEach(() => {
		getAccountIdMock.mockReset();
		fetchMock.mockReset();
		vi.stubGlobal('fetch', fetchMock);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it('stops after getAccountId resolves when the editor retired without dispatching', async () => {
		let resolveAccountId: (accountId: string | null) => void = () => {};
		const pendingAccountId = new Promise<string | null>((resolve) => {
			resolveAccountId = resolve;
		});
		getAccountIdMock.mockReturnValueOnce(pendingAccountId);
		let stillCurrent = true;

		const pending = savedSearchSet(
			'Example saved search',
			'from:alpha@example.test',
			() => stillCurrent,
		);
		stillCurrent = false;
		resolveAccountId('acct-delegated');

		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('does not load saved searches from the next login after a successful save', async () => {
		let current = true;
		getAccountIdMock.mockImplementationOnce(async () => {
			current = false;
			return 'next-account';
		});
		await expect(savedSearchList(() => current)).rejects.toMatchObject({ name: 'AbortError' });
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it.each(['another-account', ''])('rejects a receipt for a different mailbox (%s)', async (accountId) => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({
			methodResponses: [['SavedSearch/set', {
				accountId, created: { id: '42', name: 'Example', query: 'proposal', position: 0 }
			}, '0']]
		}));
		await expect(savedSearchSet('Example', 'proposal', () => true)).rejects.toThrow();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('creates with exact account-scoped wire arguments and returns only the created row', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(
			jsonResponse(
				savedSearchResponse({
					id: 42,
					name: 'Example saved search',
					query: 'from:alpha@example.test',
					position: 2,
				}),
			),
		);

		const created = await savedSearchSet(
			'Example saved search',
			'from:alpha@example.test',
			() => true,
		);

		expect(fetchMock).toHaveBeenCalledTimes(1);
		const init = fetchMock.mock.calls[0]?.[1];
		const body = JSON.parse(String(init?.body)) as { methodCalls: unknown };
		expect(body.methodCalls).toEqual([
			[
				'SavedSearch/set',
				{
					accountId: 'acct-primary',
					name: 'Example saved search',
					query: 'from:alpha@example.test',
				},
				'0',
			],
		]);
		expect(created).toEqual({
			id: '42',
			name: 'Example saved search',
			query: 'from:alpha@example.test',
			position: 2,
		});
	});

	it.each([null, '', '   '])('does not create a saved search without a usable account id (%s)', async (accountId) => {
		getAccountIdMock.mockResolvedValueOnce(accountId);
		await expect(savedSearchSet('Example saved search', 'proposal', () => true)).rejects.toThrow('Missing account id for saved searches');
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('rejects an empty SavedSearch/set methodResponses array before destructuring', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses: [] }));
		await expect(savedSearchSet('Example saved search', 'proposal', () => true)).rejects.toThrow('SavedSearch/set returned no method responses');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it.each([
		['SavedSearch/list', '0', { id: '1', name: 'Example', query: 'proposal', position: 0 }],
		['SavedSearch/set', 'wrong', { id: '1', name: 'Example', query: 'proposal', position: 0 }],
		['SavedSearch/set', '0', { id: '1', name: 'Example', query: 'other', position: 0 }],
		['SavedSearch/set', '0', { id: '1', name: 'Other', query: 'proposal', position: 0 }],
		['SavedSearch/set', '0', { id: '', name: 'Example', query: 'proposal', position: 0 }],
		['SavedSearch/set', '0', { id: '1', name: 'Example', query: 'proposal', position: -1 }],
	])('rejects mismatched %s call %s and row %j', async (method, callId, created) => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses: [[method, { accountId: 'acct-primary', created }, callId]] }));
		await expect(savedSearchSet('Example', 'proposal')).rejects.toThrow();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('uses the normal live HTTP timeout signal for an unchanged two-argument caller', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(
			jsonResponse(
				savedSearchResponse({
					id: 43,
					name: 'Legacy saved search',
					query: 'from:beta@example.test',
					position: 3,
				}),
			),
		);

		const created = await savedSearchSet('Legacy saved search', 'from:beta@example.test');

		expect(fetchMock).toHaveBeenCalledTimes(1);
		expect(fetchMock.mock.calls[0]?.[1]?.signal?.aborted).toBe(false);
		expect(created).toEqual({
			id: '43',
			name: 'Legacy saved search',
			query: 'from:beta@example.test',
			position: 3,
		});
	});

	it.each([
		['wrong method', [['SavedSearch/list', { type: 'error', description: 'Wrong-call failure' }, '0']]],
		['wrong call id', [['SavedSearch/set', { type: 'error', description: 'Wrong-call failure' }, '1']]],
		['unrelated error', [['error', { type: 'serverFail', description: 'Wrong-call failure' }, '1']]],
	] as Array<[string, ListMethodResponse[]]>)('does not surface a %s error description', async (_case, methodResponses) => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses }));
		await expect(savedSearchSet('Example', 'proposal')).rejects.toThrow('Unexpected saved search response');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('surfaces a correct-method error envelope description', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({
			methodResponses: [['error', {
				type: 'serverFail',
				description: 'Saved search save unavailable',
			}, '0']],
		}));
		await expect(savedSearchSet('Example', 'proposal')).rejects.toThrow('Saved search save unavailable');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
});

describe('savedSearchDelete guard', () => {
	const invalidSavedSearchDeleteResponses: Array<[string, ListMethodResponse[]]> = [
		['wrong method', [['SavedSearch/set', { accountId: 'acct-primary', result: { deleted: true, id: '7' } }, '0']]],
		['wrong call id', [['SavedSearch/delete', { accountId: 'acct-primary', result: { deleted: true, id: '7' } }, '1']]],
		['wrong account', [['SavedSearch/delete', { accountId: 'other-account', result: { deleted: true, id: '7' } }, '0']]],
		['missing account', [['SavedSearch/delete', { result: { deleted: true, id: '7' } }, '0']]],
		['wrong id', [['SavedSearch/delete', { accountId: 'acct-primary', result: { deleted: true, id: '8' } }, '0']]],
		['missing result id', [['SavedSearch/delete', { accountId: 'acct-primary', result: { deleted: true } }, '0']]],
		['missing result deleted', [['SavedSearch/delete', { accountId: 'acct-primary', result: { id: '7' } }, '0']]],
		['result deleted false', [['SavedSearch/delete', { accountId: 'acct-primary', result: { deleted: false, id: '7' } }, '0']]],
		['missing result', [['SavedSearch/delete', { accountId: 'acct-primary' }, '0']]],
		['non-record result', [['SavedSearch/delete', { accountId: 'acct-primary', result: true }, '0']]],
		['multiple replies', [
			['SavedSearch/delete', { accountId: 'acct-primary', result: { deleted: true, id: '7' } }, '0'],
			['SavedSearch/delete', { accountId: 'acct-primary', result: { deleted: true, id: '7' } }, '1'],
		]],
	];

	beforeEach(() => {
		getAccountIdMock.mockReset();
		fetchMock.mockReset();
		vi.stubGlobal('fetch', fetchMock);
	});

	afterEach(() => {
		vi.unstubAllGlobals();
	});

	it.each(['', '   ', undefined])('rejects a missing target %s before discovery', async (id) => {
		await expect(savedSearchDelete(id as string)).rejects.toThrow();
		expect(getAccountIdMock).not.toHaveBeenCalled();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('does not discover accounts for a retired command', async () => {
		await expect(savedSearchDelete('7', () => false)).rejects.toMatchObject({ name: 'AbortError' });
		expect(getAccountIdMock).not.toHaveBeenCalled();
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('does not surface a failure from a second unrelated reply', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses: [
			['error', { type: 'serverFail', description: 'Unrelated command' }, '0'],
			['SavedSearch/delete', { accountId: 'acct-primary' }, '1'],
		] }));
		await expect(savedSearchDelete('7')).rejects.toThrow('Unexpected saved search response');
	});

	it('stops after getAccountId resolves when the command retired without dispatching', async () => {
		let resolveAccountId: (accountId: string | null) => void = () => {};
		const pendingAccountId = new Promise<string | null>((resolve) => {
			resolveAccountId = resolve;
		});
		getAccountIdMock.mockReturnValueOnce(pendingAccountId);
		let stillCurrent = true;

		const pending = savedSearchDelete('7', () => stillCurrent);
		stillCurrent = false;
		resolveAccountId('acct-delegated');

		await expect(pending).rejects.toMatchObject({ name: 'AbortError' });
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('deletes with exact account-scoped wire arguments and accepts the matching receipt', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({
			methodResponses: [['SavedSearch/delete', {
				accountId: 'acct-primary',
				result: { deleted: true, id: '7' },
			}, '0']],
		}));

		await savedSearchDelete('7', () => true);

		expect(fetchMock).toHaveBeenCalledTimes(1);
		const init = fetchMock.mock.calls[0]?.[1];
		const body = JSON.parse(String(init?.body)) as { methodCalls: unknown };
		expect(body.methodCalls).toEqual([
			['SavedSearch/delete', { accountId: 'acct-primary', id: '7' }, '0'],
		]);
	});

	it.each([null, '', '   '])('does not delete a saved search without a usable account id (%s)', async (accountId) => {
		getAccountIdMock.mockResolvedValueOnce(accountId);
		await expect(savedSearchDelete('7', () => true)).rejects.toThrow('Missing account id for saved searches');
		expect(fetchMock).not.toHaveBeenCalled();
	});

	it('rejects an empty SavedSearch/delete methodResponses array before destructuring', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses: [] }));
		await expect(savedSearchDelete('7', () => true)).rejects.toThrow('SavedSearch/delete returned no method responses');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it.each(invalidSavedSearchDeleteResponses)('rejects a SavedSearch/delete response with %s', async (_case, methodResponses) => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses }));
		await expect(savedSearchDelete('7', () => true)).rejects.toThrow();
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it.each([
		['wrong method', [['SavedSearch/set', { type: 'error', description: 'Wrong-call failure' }, '0']]],
		['wrong call id', [['SavedSearch/delete', { type: 'error', description: 'Wrong-call failure' }, '1']]],
		['unrelated error', [['error', { type: 'serverFail', description: 'Wrong-call failure' }, '1']]],
	] as Array<[string, ListMethodResponse[]]>)('does not surface a %s error description', async (_case, methodResponses) => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({ methodResponses }));
		await expect(savedSearchDelete('7', () => true)).rejects.toThrow('Unexpected saved search response');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});

	it('surfaces a correct-method error envelope description', async () => {
		getAccountIdMock.mockResolvedValueOnce('acct-primary');
		fetchMock.mockResolvedValueOnce(jsonResponse({
			methodResponses: [['error', {
				type: 'serverFail',
				description: 'Saved search delete unavailable',
			}, '0']],
		}));
		await expect(savedSearchDelete('7', () => true)).rejects.toThrow('Saved search delete unavailable');
		expect(fetchMock).toHaveBeenCalledTimes(1);
	});
});
