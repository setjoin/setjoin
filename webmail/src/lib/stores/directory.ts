// Directory store — department tree and member browsing for HAB-style directory
import { getAccountId, jmapCall } from '$lib/jmap/client';
import { mailLoginGeneration } from '$lib/offline/mailLogin';
import type { DirectoryAddress } from '$lib/types/jmap';
import type { LocalPresence } from '$lib/components/ui';

// ContactCard/* requires the contacts capability — jmapCall derives it from
// the method name via the c4 capability table (client.ts usingFor).

let _accountId = '-1';
let directoryScope = new AbortController();

function replaceDirectoryScope(id: string) {
	const previous = directoryScope;
	directoryScope = new AbortController();
	_accountId = id;
	previous.abort();
}

mailLoginGeneration.subscribe(() => replaceDirectoryScope('-1'));

export function setDirectoryAccountId(id: string) {
	if (id !== _accountId) replaceDirectoryScope(id);
}

async function resolvedDirectoryAccountId(): Promise<string> {
	if (_accountId !== '-1') return _accountId;
	const primaryAccountId = await getAccountId();
	if (!primaryAccountId) throw new Error('No primary JMAP account');
	return primaryAccountId;
}

function directoryReply(
	res: Awaited<ReturnType<typeof jmapCall>>, method: string, callId: string, accountId: string, failure: string
) {
	const replies = res.methodResponses;
	if (!Array.isArray(replies) || replies.length !== 1 || !Array.isArray(replies[0]) ||
		replies[0].length !== 3 || replies[0][2] !== callId) throw new Error(failure);
	const [name, body] = replies[0];
	if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error(failure);
	if (name !== method || 'type' in body) throw new Error(body.description || failure);
	const matchesAccount = body.accountId === accountId || (method === 'ContactCard/directoryTree' && body.accountId === '-1');
	if (!matchesAccount || !Array.isArray(body.list)) throw new Error(failure);
	for (const row of body.list) {
		if (!row || typeof row !== 'object' || Array.isArray(row) || !('id' in row) ||
			typeof row.id !== 'string' || !row.id.trim()) throw new Error(failure);
	}
	return body;
}

export async function directoryTree() {
	const { signal } = directoryScope;
	const accountId = await resolvedDirectoryAccountId();
	signal.throwIfAborted();
	const res = await jmapCall([['ContactCard/directoryTree', { accountId }, 't']], undefined, signal);
	signal.throwIfAborted();
	return directoryReply(res, 'ContactCard/directoryTree', 't', accountId, 'Failed to load directory').list as DirectoryNode[];
}

export async function directoryMembers(departmentId: number, offset = 0, limit = 50) {
	const { signal } = directoryScope;
	const accountId = await resolvedDirectoryAccountId();
	signal.throwIfAborted();
	const res = await jmapCall([['ContactCard/directoryMembers',
		{ accountId, departmentId, offset, limit }, 'm']], undefined, signal);
	signal.throwIfAborted();
	const body = directoryReply(res, 'ContactCard/directoryMembers', 'm', accountId, 'Failed to load members') as DirectoryMembersResponse;
	if (body.departmentId !== String(departmentId) || body.offset !== offset ||
		!Number.isSafeInteger(body.total) || body.total < 0 || body.list.length > Math.max(0, body.total - offset)) {
		throw new Error('Failed to load members');
	}
	return body;
}

export async function directorySearch(query: string, limit = 50) {
	const { signal } = directoryScope;
	const accountId = await resolvedDirectoryAccountId();
	signal.throwIfAborted();
	const res = await jmapCall([['ContactCard/directorySearch',
		{ accountId, query, limit }, 's']], undefined, signal);
	signal.throwIfAborted();
	return directoryReply(res, 'ContactCard/directorySearch', 's', accountId, 'Search failed').list as DirectoryMember[];
}

export interface DirectoryNode {
	id: string;
	name: string;
	parentId: string | null;
	path: string;
	depth: number;
	memberCount: number;
	hasManagers: boolean;
}

export interface DirectoryMember {
	id: string;
	email: string;
	// ARCH-004: full address set (primary ∪ aliases ∪ UPN), org-wide + address-aware.
	addresses?: DirectoryAddress[];
	displayName: string;
	firstName: string | null;
	lastName: string | null;
	phone: string | null;
	jobTitle: string | null;
	department: string | null;
	isManager: boolean;
	avatar: { blobId: string } | null;
	presence?: LocalPresence | null;
	external?: boolean;
	federated?: boolean;
}

export interface DirectoryMembersResponse {
	accountId: string;
	departmentId: string;
	list: DirectoryMember[];
	total: number;
	offset: number;
}
