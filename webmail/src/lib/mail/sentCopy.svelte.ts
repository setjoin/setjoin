import { SvelteSet } from 'svelte/reactivity';
import { jmapCall, loadSession } from '$lib/jmap/client';
import { emailSet } from '$lib/jmap/offline-client';
import { captureMailLogin, mailLoginSignal } from '$lib/offline/personalSession';
import { confirmedEdit, requireCurrent, type Current } from '$lib/stores/mailWrite';
import type { JmapSession, Mailbox } from '$lib/types/jmap';

export class SentCopyUnavailable extends Error {}

type Folder = Mailbox & {
	accountId?: string;
	isReadOnly?: boolean;
	deleted?: boolean;
	isDeleted?: boolean;
	deletedAt?: string | null;
	revoked?: boolean;
	isRevoked?: boolean;
};

function writableAccount(session: JmapSession, shared: string | null) {
	const primary = session.primaryAccounts?.['urn:ietf:params:jmap:mail'];
	const id = shared ?? primary;
	const account = session.accounts?.[id];
	if (!primary || !account || account.isReadOnly || session.isGuest) return null;
	if (shared !== null) {
		const vendor = account.accountCapabilities?.['urn:setjoin:params:jmap:mail'] as
			{ delegateGrants?: string[] } | undefined;
		if (id === primary || account.isReadOnly !== false || !Array.isArray(vendor?.delegateGrants) ||
			!vendor.delegateGrants.includes('full_access')) return null;
	}
	return id;
}

export function writableFolders(rows: Folder[], accountId: string) {
	const seen = new SvelteSet<string>();
	return rows.filter(folder => {
		if (!folder || typeof folder.id !== 'string' || !folder.id.trim() ||
			typeof folder.name !== 'string' || !folder.name.trim()) return false;
		// Setjoin includes delegated tags in a personal Mailbox/get. Only the
		// account's own rows have mayCreateChild, even for full-access delegates.
		const rights = folder.myRights;
		const owned = folder.accountId === undefined ? rights?.mayCreateChild === true : folder.accountId === accountId;
		if (!owned) return false;
		if (seen.has(folder.id)) throw new SentCopyUnavailable();
		seen.add(folder.id);
		// Some system tags have no role. Unlike user tags they cannot be renamed.
		const filing = folder.role === 'sent' || folder.role === 'inbox' || folder.role === 'archive' ||
			(folder.role == null && rights?.mayRename !== false && folder.isSubscribed !== false);
		return filing && rights?.mayAddItems === true && rights.mayReadItems !== false &&
			!folder.isReadOnly && !folder.deleted && !folder.isDeleted && !folder.deletedAt &&
			!folder.revoked && !folder.isRevoked;
	});
}

const membership = (id: string) => 'mailboxIds/' + id.replaceAll('~', '~0').replaceAll('/', '~1');

// One instance per compose and sender mailbox. Once accepted, this instance
// only has authority to update memberships of the returned Sent message.
export class SentCopy {
	readonly #login = captureMailLogin();
	#accountId = '';
	#source = '';
	#messageId = '';
	folders = $state.raw<Folder[]>([]);
	#choice = $state<string | null>(null);
	invalid = $state(false);
	busy = $state(false);
	sent = $state(false);
	filed = $state(false);
	failed = $state(false);

	constructor(readonly shared: string | null, private readonly signal = mailLoginSignal()) {}

	get choice() {
		return this.#choice;
	}

	get destination() {
		return this.invalid ? '' : this.choice ?? this.folders.find(f => f.role === 'sent')?.id ?? '';
	}

	get custom() {
		return this.choice !== null && this.choice !== this.#source;
	}

	select(id: string) {
		if (this.signal.aborted || !this.#login() || this.busy || this.filed || !this.folders.some(f => f.id === id)) return;
		this.#choice = id;
		this.invalid = false;
	}

	get accountId() {
		return this.#accountId;
	}

	async #readFolders(current: Current) {
		try {
			const signal = this.signal;
			const session = await loadSession({ fresh: true, stillCurrent: current, signal });
			requireCurrent(current);
			const accountId = writableAccount(session, this.shared);
			if (!accountId || (this.#accountId && accountId !== this.#accountId)) throw new SentCopyUnavailable();
			const { methodResponses } = await jmapCall(
				[['Mailbox/get', { accountId }, '0']], undefined, signal, current,
			);
			requireCurrent(current);
			const [name, response, tag] = methodResponses[0];
			if (methodResponses.length !== 1 || name !== 'Mailbox/get' || tag !== '0' ||
				response.accountId !== accountId || response.type || !Array.isArray(response.list)) {
				throw new SentCopyUnavailable();
			}
			const folders = writableFolders(response.list as Folder[], accountId);
			const sources = folders.filter(f => f.role === 'sent');
			if (sources.length !== 1 || sources[0].myRights?.mayRemoveItems !== true ||
				(this.#source && this.#source !== sources[0].id)) throw new SentCopyUnavailable();
			this.#accountId = accountId;
			this.#source = sources[0].id;
			this.folders = folders;
			this.invalid = this.choice !== null && !folders.some(f => f.id === this.choice);
			return !this.invalid;
		} catch {
			this.folders = [];
			this.invalid = this.choice !== null;
			return false;
		}
	}

	async refresh(allowed: Current = this.#login) {
		const current = () => !this.signal.aborted && this.#login() && allowed();
		if (this.busy || !current()) return false;
		this.busy = true;
		try {
			return await this.#readFolders(current);
		} finally {
			this.busy = false;
		}
	}

	async verify(current: Current) {
		if (this.invalid || !await this.refresh(current)) throw new SentCopyUnavailable();
	}

	accept(messageId: string) {
		this.#messageId = messageId;
		this.sent = true;
	}

	// No submission callback or draft payload crosses this boundary. A lost
	// receipt can safely repeat the same patch without replacing other tags.
	async file(allowed: Current) {
		const current = () => !this.signal.aborted && this.#login() && allowed();
		if (!this.sent || this.filed || this.invalid || this.busy || !current()) return;
		this.busy = true;
		this.failed = false;
		try {
			if (!await this.#readFolders(current)) throw new SentCopyUnavailable();
			requireCurrent(current);
			const account = this.#accountId;
			const target = this.destination;
			const patch = target === this.#source
				? { [membership(target)]: true }
				: { [membership(this.#source)]: null, [membership(target)]: true };
			const result = await emailSet(null, { [this.#messageId]: patch }, null, account, { onlineOnly: true, current });
			requireCurrent(current);
			if (result.kind !== 'online' || result.response.accountId !== account) throw new SentCopyUnavailable();
			confirmedEdit(result, [this.#messageId], account);
			this.filed = true;
		} catch {
			this.failed = true;
		} finally {
			this.busy = false;
		}
	}
}
