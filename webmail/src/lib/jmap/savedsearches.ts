// Saved-search JMAP client — thin wrappers over SavedSearch/{list,set,delete}.
//
// The gateway resolves the mailbox id from the auth context (never the request)
// and the reducer carries the ownership predicate. This module only shapes the
// call and surfaces the method-level error envelope as a thrown Error. IDs come
// back as strings from the reducer; we re-String() defensively.

import { mailLoginSignal } from '$lib/offline/mailLogin';
import { jmapCall, getAccountId } from './client';
import type { JmapMethodResponse, SavedSearch } from '$lib/types/jmap';

/** Throw if the gateway returned a method-level error envelope (name "error"). */
function assertOk(resp: JmapMethodResponse): JmapMethodResponse {
	if (resp && typeof resp.type === 'string') {
		throw new Error(resp.description || resp.type);
	}
	return resp;
}

/** Validate one method tuple (call id 0) before trusting any error description. */
function singleResponse(
	data: Awaited<ReturnType<typeof jmapCall>>,
	method: string,
	accountId: string,
	emptyMessage = 'Unexpected saved search response',
): JmapMethodResponse {
	if (data.methodResponses.length === 0) {
		throw new Error(emptyMessage);
	}
	if (data.methodResponses.length !== 1) {
		throw new Error('Unexpected saved search response');
	}
	// The response can also carry JMAP's error tuple, outside the request method union.
	const [name, resp, callId]: [string, JmapMethodResponse, string] = data.methodResponses[0];
	if (callId !== '0') {
		throw new Error('Unexpected saved search response');
	}
	if (name === 'error') {
		assertOk(resp);
		throw new Error('Unexpected saved search response');
	}
	if (name !== method || 'type' in resp ||
		typeof resp.accountId !== 'string' || resp.accountId !== accountId) {
		throw new Error('Unexpected saved search response');
	}
	return resp;
}

/** Validate and normalize a raw saved-search row. */
function normalize(row: unknown): SavedSearch {
	if (typeof row !== 'object' || row === null || Array.isArray(row) ||
		!('id' in row) || !(typeof row.id === 'string' && row.id.trim() ||
			typeof row.id === 'number' && Number.isSafeInteger(row.id) && row.id > 0) ||
		!('name' in row) || typeof row.name !== 'string' ||
		!('query' in row) || typeof row.query !== 'string' ||
		!('position' in row) || typeof row.position !== 'number' ||
		!Number.isSafeInteger(row.position) || row.position < 0) {
		throw new Error('Malformed saved search row');
	}
	return { id: String(row.id), name: row.name, query: row.query, position: row.position };
}

/** List the account's saved searches, ordered by position. */
export async function savedSearchList(stillCurrent?: () => boolean): Promise<SavedSearch[]> {
	if (stillCurrent && !stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
	const login = mailLoginSignal();
	const accountId = await getAccountId();
	login.throwIfAborted();
	if (stillCurrent && !stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
	if (!accountId || !accountId.trim()) {
		throw new Error('Missing account id for saved searches');
	}
	const data = await jmapCall(
		[['SavedSearch/list', { accountId }, '0']],
		undefined,
		undefined,
		stillCurrent,
	);
	const resp = singleResponse(
		data,
		'SavedSearch/list',
		accountId,
		'SavedSearch/list returned no method responses',
	);
	if (!Array.isArray(resp.list)) {
		throw new Error('Unexpected saved search response');
	}
	return resp.list.map(normalize);
}

/** Create a saved search from a name + raw query string. Returns the created row. */
export async function savedSearchSet(
	name: string,
	query: string,
	stillCurrent?: () => boolean,
): Promise<SavedSearch> {
	if (stillCurrent && !stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
	const login = mailLoginSignal();
	const accountId = await getAccountId();
	login.throwIfAborted();
	if (stillCurrent && !stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
	if (!accountId || !accountId.trim()) {
		throw new Error('Missing account id for saved searches');
	}
	const data = await jmapCall(
		[['SavedSearch/set', { accountId, name, query }, '0']],
		undefined,
		undefined,
		stillCurrent,
	);
	const resp = singleResponse(
		data,
		'SavedSearch/set',
		accountId,
		'SavedSearch/set returned no method responses',
	);
	const row = normalize(resp.created);
	if (row.name !== name || row.query !== query) {
		throw new Error('Saved search was not confirmed');
	}
	return row;
}

/** Delete a saved search by id. */
export async function savedSearchDelete(
	id: string,
	stillCurrent?: () => boolean,
): Promise<void> {
	if (stillCurrent && !stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
	if (typeof id !== 'string' || !id.trim()) {
		throw new Error('Missing saved search id');
	}
	const login = mailLoginSignal();
	const accountId = await getAccountId();
	login.throwIfAborted();
	if (stillCurrent && !stillCurrent()) throw new DOMException('Operation expired', 'AbortError');
	if (!accountId || !accountId.trim()) {
		throw new Error('Missing account id for saved searches');
	}
	const data = await jmapCall(
		[['SavedSearch/delete', { accountId, id }, '0']],
		undefined,
		undefined,
		stillCurrent,
	);
	const resp = singleResponse(data, 'SavedSearch/delete', accountId, 'SavedSearch/delete returned no method responses');
	const result = 'result' in resp ? resp.result : undefined;
	if (
		typeof result !== 'object' || result === null || Array.isArray(result) ||
		Object.keys(result).length !== 2 ||
		!('id' in result) || !('deleted' in result) ||
		result.id !== id || result.deleted !== true
	) {
		throw new Error('Unexpected saved search response');
	}
}
