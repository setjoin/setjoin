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

function directoryReply(res: Awaited<ReturnType<typeof jmapCall>>, callId: string, accountId: string) {
	const [reply] = res.methodResponses;
	if (res.methodResponses.length !== 1 || reply[2] !== callId) throw new Error('Unexpected directory reply');
	const body = reply[1];
	if (reply[0] !== 'error' && ('type' in body || !('list' in body) || !Array.isArray(body.list) ||
		('accountId' in body && body.accountId !== accountId))) throw new Error('Invalid directory response');
	return reply;
}

export async function directoryTree() {
	const { signal } = directoryScope;
	const accountId = await resolvedDirectoryAccountId();
	signal.throwIfAborted();
	const res = await jmapCall([['ContactCard/directoryTree', { accountId }, 't']], undefined, signal);
	signal.throwIfAborted();
	const r = directoryReply(res, 't', accountId);
	if (r[0] !== 'ContactCard/directoryTree') throw new Error((r[1] as any)?.description || 'Failed to load directory');
	return (r[1] as any).list as DirectoryNode[];
}

export async function directoryMembers(departmentId: number, offset = 0, limit = 50) {
	const { signal } = directoryScope;
	const accountId = await resolvedDirectoryAccountId();
	signal.throwIfAborted();
	const res = await jmapCall([['ContactCard/directoryMembers',
		{ accountId, departmentId, offset, limit }, 'm']], undefined, signal);
	signal.throwIfAborted();
	const r = directoryReply(res, 'm', accountId);
	if (r[0] !== 'ContactCard/directoryMembers') throw new Error((r[1] as any)?.description || 'Failed to load members');
	return r[1] as DirectoryMembersResponse;
}

export async function directorySearch(query: string, limit = 50) {
	const { signal } = directoryScope;
	const accountId = await resolvedDirectoryAccountId();
	signal.throwIfAborted();
	const res = await jmapCall([['ContactCard/directorySearch',
		{ accountId, query, limit }, 's']], undefined, signal);
	signal.throwIfAborted();
	const r = directoryReply(res, 's', accountId);
	if (r[0] !== 'ContactCard/directorySearch') throw new Error((r[1] as any)?.description || 'Search failed');
	return (r[1] as any).list as DirectoryMember[];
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
