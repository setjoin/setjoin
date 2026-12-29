// EmailActionStore — the inbox's mutation/intent seam (Svelte 5 $state rune class).
//
// Owns the ~13 reading-pane / message-list mutations as a typed `EmailAction`
// union behind a single async `dispatch(action) → DispatchResult`. The page no
// longer wires 23 individual JMAP callbacks into ReadingPane / MessageList — it
// passes one `actions` facade backed by this store. Toast + undo copy STAYS in
// `+page.svelte`: a mutation returns a `Snapshot`, the page shows the toast and,
// on Undo, calls `store.undo(snapshot)` to replay the inverse JMAP patch.
//
// State lives in the InboxStore (the list/view seam, candidate 6). This store
// reaches it through the small `ActionHost` interface so the two stores stay
// decoupled and the action store is unit-testable against a plain host object.

import { SvelteDate, SvelteMap, SvelteSet } from 'svelte/reactivity';
import type { Email, JmapMethodResponse, Mailbox } from '$lib/types/jmap';
import { httpRequest } from '$lib/http';
import { captureMailLogin } from '$lib/offline/personalSession';
import { checkAccount, confirmedEdit, createdItem, MailWriteIssue, pendingEdit, requireCurrent, type Current, type PendingEdit } from './mailWrite';
import { emailGet, emailSubmissionCancel, isJmapMethodError, loadSession, setMessageFocus, threadGet } from '$lib/jmap/client';
import { emailSet, emailSubmissionSet } from '$lib/jmap/offline-client';
import { isPositiveBigIntId } from '$lib/jmap/calendarAvailability';
import { applyQuickStep } from '$lib/jmap/quicksteps';
import { messagePolicy } from '$lib/mail/sensitivity';
import { replyRecipients } from './inboxModel';
import { isSystemLocation, stripLocationTags } from '$lib/stores/tagHelpers';

// Use the smaller of Setjoin's core maxObjectsInGet (256) and maxObjectsInSet (128).
const THREAD_BATCH_SIZE = 128;

/** Reactive thread bucket shape the host exposes (mirrors InboxStore.InboxThread). */
interface HostThread {
	emails: Email[];
	expanded: boolean;
	muted: boolean;
}

/**
 * The slice of InboxStore this store mutates. The page binds the real InboxStore;
 * tests bind a plain object. Keeping it an interface (not the concrete class)
 * keeps the action seam independently testable and the two stores decoupled.
 */
export interface ActionHost {
	mailboxes: Mailbox[];
	cachedInboxId?(email: Email): string | null;
	selectedEmail: Email | null;
	threadEmails: Email[];
	recordFlagChange(id: string, apply: (copy: Email) => void): void;
	emails: Email[];
	threads: Map<string, HostThread>;
	mutating: Set<string>;
	mutedTagId: string | null;
	/** The `Other` pile tag id (Focused/Other split, V078) — used by the focus move. */
	otherTagId: string | null;
	/** #13 shared-mailbox use-surface: non-null while browsing a delegated
	 *  mailbox's workspace — threaded into every JMAP call this store makes. */
	accountOverride: string | null;
	readonly workspaceSignal?: AbortSignal;
	/** #13: set by `dispatch()` when a shared-context call is denied
	 *  (accountNotFound/forbidden) — the page renders the "access removed"
	 *  full-pane state instead of a toast. */
	accessRevoked: boolean;
	revokeSharedMailbox?(mailboxId: string): void;
	loadEmails(reset?: boolean): Promise<void>;
	refreshMailboxes(): Promise<void>;
}

/** The typed reading-pane / message-list mutation union. */
export type EmailAction =
	| { type: 'archive'; email: Email; threadId?: string }
	| { type: 'trash'; email: Email }
	| { type: 'snooze'; email: Email; date: Date }
	| { type: 'mute'; email: Email }
	| { type: 'focus'; email: Email; focused: boolean }
	| { type: 'star'; email: Email }
	| { type: 'toggleTag'; email: Email; tagId: string }
	| { type: 'setRead'; email: Email; read: boolean }
	| { type: 'followUp'; email: Email; dueAt: Date; reminderAt: Date | null }
	| { type: 'blockSender'; email: Email }
	| { type: 'notSpam'; email: Email }
	| { type: 'applyQuickStep'; email: Email; id: string }
	| { type: 'recall'; email: Email }
	| { type: 'sendReply'; email: Email; text: string; selfEmail: string; sourceAccount?: string; paneCurrent?: Current }
	| { type: 'cancelScheduled'; emailId: string };

// A reactive wrapper can change the snapshot's identity, but not its function key.
const undoKey = Symbol('undo');

/**
 * Inverse-patch record returned by undoable mutations. The page captures it and,
 * on the toast's Undo, calls `store.undo(snapshot)`.
 *
 * - `prevMailboxIds` set → undo restores the email's prior location set.
 * - Archive restores only the removed location. Mute restores the prior sets.
 */
export interface Snapshot {
	readonly [undoKey]?: Current;
	emailId: string;
	prevMailboxIds?: Record<string, boolean>;
	removedTagId?: string;
	archived?: { location: string; ids: string[] };
	threadPatch?: Record<string, Record<string, boolean>>;
}

/** Result of a recall POST. */
export interface RecallResult {
	ok: boolean;
	status: number;
	recalledCount: number;
}

/** Result of an inline reply submission. */
export interface ReplyResult {
	submissionId: string | null;
	undoUntil?: number;
	offline: boolean;
	queued?: 'submission' | 'create';
	held?: boolean;
}

/**
 * What `dispatch` returns. Undoable mutations yield a `Snapshot`; recall and
 * sendReply yield their own typed result; non-undoable mutations yield `null`.
 */
export type DispatchResult =
	| Snapshot
	| PendingEdit
	| { recall: RecallResult }
	| { reply: ReplyResult }
	| null;
export type TrashReviewReason =
	| 'already_in_trash'
	| 'destination_missing'
	| 'destination_ambiguous'
	| 'invalid_target';

export class TrashReviewError extends Error {
	readonly reason: TrashReviewReason;

	constructor(reason: TrashReviewReason) {
		super(`Trash review rejected: ${reason}`);
		this.name = 'TrashReviewError';
		this.reason = reason;
	}
}

export function sharedWriteDenied(error: unknown) {
	const reason = isJmapMethodError(error) ? error.jmapType : error instanceof MailWriteIssue ? error.code : undefined;
	return reason === 'forbidden' || reason === 'accountNotFound' ||
		reason === 'urn:ietf:params:jmap:error:forbidden' ||
		reason === 'urn:ietf:params:jmap:error:accountNotFound';
}

interface Scope {
	account: string | null;
	signal?: AbortSignal;
	current: Current;
}

async function edit({ current, account }: Scope, update: Record<string, unknown>) {
	requireCurrent(current);
	const result = await emailSet(null, update, null, account, { current });
	requireCurrent(current);
	return confirmedEdit(result, Object.keys(update), account);
}

function requireCancellation(receipt: JmapMethodResponse, emailId: string, account: string | null) {
	checkAccount(receipt, account);
	if (receipt.type !== undefined || !('messageId' in receipt) || receipt.messageId !== emailId) {
		throw new MailWriteIssue('unknown');
	}
	if (receipt.cancelled !== true) {
		throw new MailWriteIssue(receipt.cancelled === false ? 'rejected' : 'unknown');
	}
}

export class EmailActionStore {
	#undoScopes = new WeakMap<Current, Scope>();
	#initialMailbox: Current;
	#active = new SvelteMap<string, Current>();
	#host: ActionHost;

	/** Per-email tail of in-flight tag writes (see toggleTag). */
	#tagChains = new Map<string, Promise<unknown>>();

	constructor(host: ActionHost) {
		this.#host = host;
		const login = captureMailLogin();
		const account = host.accountOverride;
		const signal = host.workspaceSignal;
		this.#initialMailbox = () => !signal?.aborted && login() && host.accountOverride === account;
	}

	private get host(): ActionHost {
		return this.#host;
	}

	/** Clear the host selection when the dispatched email is the open one. */
	private clearIfSelected(emailId: string): void {
		if (this.host.selectedEmail?.id === emailId) this.host.selectedEmail = null;
	}

	// Capture before loadSession, delayed tag serialization or any other await.
	// The route additionally supplies the lifetime of the URL and grant.
	private capture(allowed: Current): Scope {
		const login = captureMailLogin();
		const account = this.host.accountOverride;
		const signal = this.host.workspaceSignal;
		const current = () => !signal?.aborted && login() && allowed() && account === this.host.accountOverride && !this.host.accessRevoked;
		requireCurrent(current);
		return { account, signal, current };
	}

	async dispatch(action: EmailAction, allowed: Current = () => true): Promise<DispatchResult> {
		const email = 'email' in action ? action.email : undefined;
		const id = action.type === 'cancelScheduled' ? action.emailId : action.email.id;
		const scope = this.capture(() => allowed() && (!email || email.id === id));
		const tag = action.type === 'toggleTag' ? action.tagId : '';
		// Unflagging also clears the follow-up schedule.
		const mutation = action.type === 'followUp' ? 'star' : action.type;
		const key = JSON.stringify([scope.account, mutation, id, tag]);
		if (this.#active.get(key)?.()) {
			if (action.type === 'mute') return null;
			throw new MailWriteIssue('busy');
		}
		this.#active.set(key, scope.current);
		try {
			const result = await this.perform(action, scope);
			requireCurrent(scope.current);
			if (result && 'emailId' in result) {
				Object.defineProperty(result, undoKey, { value: scope.current });
				this.#undoScopes.set(scope.current, scope);
			}
			return result;
		} catch (e) {
			if (scope.account && scope.current() && sharedWriteDenied(e)) {
				if (this.host.revokeSharedMailbox) this.host.revokeSharedMailbox(scope.account);
				else this.host.accessRevoked = true;
			}
			throw e;
		} finally {
			if (this.#active.get(key) === scope.current) this.#active.delete(key);
		}
	}

	private async perform(action: EmailAction, scope: Scope): Promise<DispatchResult> {
		switch (action.type) {
			case 'archive':
				return await this.archive(scope, action.email, action.threadId);
			case 'trash':
				return await this.trash(scope, action.email);
			case 'snooze':
				return await this.snooze(scope, action.email, action.date);
			case 'mute':
				return await this.mute(scope, action.email);
			case 'focus':
				return await this.focus(scope, action.email, action.focused);
			case 'star':
				return await this.star(scope, action.email);
			case 'toggleTag':
				return await this.toggleTag(scope, action.email, action.tagId);
			case 'setRead':
				return await this.setRead(scope, action.email, action.read);
			case 'followUp':
				return await this.followUp(scope, action.email, action.dueAt, action.reminderAt);
			case 'blockSender':
				return await this.blockSender(scope, action.email);
			case 'notSpam':
				return await this.notSpam(scope, action.email);
			case 'applyQuickStep':
				return await this.applyQuickStepAction(scope, action.email, action.id);
			case 'recall':
				return { recall: await this.recall(scope, action.email) };
			case 'sendReply':
				return { reply: await this.sendReply(scope, action) };
			case 'cancelScheduled':
				return await this.cancelScheduled(scope, action.emailId);
		}
	}

	/** Replay the inverse JMAP patch for a captured snapshot (the toast's Undo). */
	async undo(snap: Snapshot, onError?: (error: unknown) => void): Promise<void | PendingEdit> {
		const key = snap[undoKey];
		const original = key && this.#undoScopes.get(key);
		if (key && !original) return;
		try {
			const scope = original ?? this.capture(this.#initialMailbox);
			if (key) this.#undoScopes.delete(key);
			else Object.defineProperty(snap, undoKey, { value: scope.current });
			requireCurrent(scope.current);
			if (snap.removedTagId !== undefined) {
				const { emailId, removedTagId } = snap;
				const tag = removedTagId.replaceAll('~', '~0').replaceAll('/', '~1');
				const pending = await this.queueTagWrite(emailId, async () => {
					const result = await edit(scope, { [emailId]: { [`mailboxIds/${tag}`]: true } });
					requireCurrent(scope.current);
					const apply = (copy: Email) => {
						copy.mailboxIds = { ...copy.mailboxIds, [removedTagId]: true };
					};
					if (!result) this.host.recordFlagChange(emailId, apply);
					this.emailCopies(emailId).forEach(apply);
					return result;
				});
				requireCurrent(scope.current);
				if (pending) return pending;
				return await this.host.loadEmails();
			}
			const update: Record<string, unknown> = Object.create(null);
			if (snap.archived) {
				const { location, ids } = snap.archived;
				for (const id of ids) update[id] = { [`mailboxIds/${location}`]: true };
			} else if (snap.threadPatch) {
				for (const [id, ids] of Object.entries(snap.threadPatch)) update[id] = { mailboxIds: ids };
			} else if (snap.prevMailboxIds) {
				update[snap.emailId] = { mailboxIds: snap.prevMailboxIds };
			}
			if (Object.keys(update).length && await this.editBatches(scope, update)) {
				if (scope.current()) return pendingEdit;
				return;
			}
			requireCurrent(scope.current);
			await this.host.loadEmails();
		} catch (error) {
			if (original?.current()) onError?.(error);
		}
	}

	// The toast owns its one-shot guard and the original mailbox predicate.
	// Direct calls without a toast remain limited to the store's initial scope.
	async cancelReply(submissionId: string, allowed: Current = this.#initialMailbox, sourceAccount?: string): Promise<boolean> {
		try {
			const scope = this.capture(allowed);
			if (sourceAccount !== undefined && (!isPositiveBigIntId(sourceAccount) ||
				(scope.account !== null && sourceAccount !== scope.account))) return false;
			const account = sourceAccount ?? scope.account;
			const receipt = await emailSubmissionCancel(submissionId, account);
			requireCurrent(scope.current);
			requireCancellation(receipt, submissionId, account);
			return true;
		} catch {
			return false;
		}
	}

	// ── Individual mutations ──

	// Reconcile possible server-side changes without masking the original failure.
	private async refreshAfterFailure(scope: Scope, error: unknown) {
		if (scope.current() && !sharedWriteDenied(error)) {
			await this.host.loadEmails().catch(() => undefined);
		}
	}

	private async editBatches(scope: Scope, update: Record<string, unknown>): Promise<PendingEdit | null> {
		const entries = Object.entries(update);
		let pending: PendingEdit | null = null;
		for (let i = 0; i < entries.length; i += THREAD_BATCH_SIZE) {
			const batch = Object.fromEntries(entries.slice(i, i + THREAD_BATCH_SIZE));
			try {
				if (await edit(scope, batch)) pending = pendingEdit;
			} catch (error) {
				if (i > 0) await this.refreshAfterFailure(scope, error);
				throw error;
			}
		}
		return pending;
	}

	private archiveLocation(email: Email): string | null {
		const locations = this.host.mailboxes.filter(m => email.mailboxIds?.[m.id] === true && isSystemLocation(m));
		if (!locations.length) return null;
		if (locations.length !== 1 || !locations[0].id.trim()) throw new MailWriteIssue('unknown');
		return locations[0].id;
	}

	private async archiveThread(scope: Scope, email: Email, threadId: string): Promise<Snapshot | PendingEdit> {
		// Thread/get spans folders. Only archive members in the initiating location.
		const location = this.archiveLocation(email);
		if (!location || !threadId.trim() || email.threadId !== threadId) {
			throw new MailWriteIssue('unknown');
		}
		const visible = this.host.threads.get(threadId)?.emails.map(row => row.id) ?? [];
		await loadSession();
		requireCurrent(scope.current);
		const options = { accountId: scope.account, errorPolicy: 'throw' } as const;
		const threads = await threadGet([threadId], options);
		requireCurrent(scope.current);
		const ids = threads[0]?.emailIds;
		if (threads.length !== 1 || threads[0]?.id !== threadId || !Array.isArray(ids) ||
			!ids.every(id => typeof id === 'string' && id.trim())) throw new MailWriteIssue('unknown');
		const members = new SvelteSet(ids);
		if (members.size !== ids.length || !members.has(email.id) || visible.some(id => !members.has(id))) {
			throw new MailWriteIssue('unknown');
		}

		// Validate the whole read before any writes. Email/get can omit vanished rows.
		const update: Record<string, unknown> = Object.create(null);
		for (let i = 0; i < ids.length; i += THREAD_BATCH_SIZE) {
			const batch = ids.slice(i, i + THREAD_BATCH_SIZE);
			const remaining = new SvelteSet(batch);
			const rows = await emailGet(batch, ['id', 'threadId', 'mailboxIds'], undefined, options);
			requireCurrent(scope.current);
			for (const row of rows) {
				const boxes = row?.mailboxIds;
				if (!boxes || !remaining.delete(row.id) || row.threadId !== threadId ||
					typeof boxes !== 'object' || Array.isArray(boxes) ||
					!Object.values(boxes).every(value => value === true)) throw new MailWriteIssue('unknown');
				if (boxes[location] !== true) continue;
				// Remove only this location, preserving labels added since Email/get.
				update[row.id] = { [`mailboxIds/${location}`]: null };
			}
			if (remaining.size) throw new MailWriteIssue('unknown');
		}
		if (!Object.hasOwn(update, email.id)) throw new MailWriteIssue('unknown');
		if (await this.editBatches(scope, update)) return pendingEdit;
		requireCurrent(scope.current);
		const selected = this.host.selectedEmail;
		if (selected && Object.hasOwn(update, selected.id)) this.clearIfSelected(selected.id);
		await this.host.loadEmails();
		return { emailId: email.id, archived: { location, ids: Object.keys(update) } };
	}

	private async archive(scope: Scope, email: Email, threadId?: string): Promise<Snapshot | PendingEdit | null> {
		if (threadId !== undefined) {
			const locks = this.host.mutating;
			if (locks.has(threadId)) return null;
			locks.add(threadId);
			try {
				return await this.archiveThread(scope, email, threadId);
			} finally {
				locks.delete(threadId);
			}
		}
		const cached = scope.account === null ? this.host.cachedInboxId?.(email) : null;
		const location = cached ?? this.archiveLocation(email);
		if (!location) return null;
		if (!location.trim() || !email.id.trim()) throw new MailWriteIssue('unknown');
		// As with thread archive, never replay a stale label set on Archive or Undo.
		const current = cached
			? () => scope.current() && this.host.cachedInboxId?.(email) === cached
			: scope.current;
		if (!cached) await loadSession();
		requireCurrent(current);
		const update = { [email.id]: { [`mailboxIds/${location}`]: null } };
		const result = await emailSet(null, update, null, scope.account, { current });
		requireCurrent(current);
		if (confirmedEdit(result, [email.id], scope.account)) return pendingEdit;
		this.clearIfSelected(email.id);
		await this.host.loadEmails();
		// Acknowledging an already removed location does not grant us an Undo.
		const receipt = result.kind === 'online' ? result.response : null;
		if (receipt && 'oldState' in receipt && 'newState' in receipt &&
			typeof receipt.oldState === 'string' && receipt.oldState && receipt.oldState === receipt.newState) return null;
		return { emailId: email.id, archived: { location, ids: [email.id] } };
	}

	private async trash(scope: Scope, email: Email): Promise<Snapshot | PendingEdit> {
		const prevMailboxIds = { ...(email.mailboxIds ?? {}) };
		const trashMailboxes = this.host.mailboxes.filter((m) => m.role === 'trash' && isSystemLocation(m));
		if (trashMailboxes.some((m) => prevMailboxIds[m.id] === true)) {
			throw new TrashReviewError('already_in_trash');
		}
		if (trashMailboxes.length === 0) throw new TrashReviewError('destination_missing');
		if (trashMailboxes.length > 1) throw new TrashReviewError('destination_ambiguous');
		const trashMb = trashMailboxes[0];
		if (!trashMb || !email.id?.trim() || !trashMb.id?.trim() ||
				this.host.mailboxes.filter((m) => m.id === trashMb.id).length !== 1) {
			throw new TrashReviewError('invalid_target');
		}
		await loadSession();
		requireCurrent(scope.current);
		const currentMailboxes = this.host.mailboxes;
		const currentMailboxIds = currentMailboxes.map((m) => m.id);
		if (new SvelteSet(currentMailboxIds).size !== currentMailboxIds.length) {
			throw new TrashReviewError('invalid_target');
		}
		const currentTrash = currentMailboxes.filter((m) => m.role === 'trash' && isSystemLocation(m));
		if (currentTrash.length === 0) throw new TrashReviewError('destination_missing');
		if (currentTrash.length !== 1 || currentTrash[0].id !== trashMb.id) {
			throw new TrashReviewError('destination_ambiguous');
		}
		const mailboxIds = { ...stripLocationTags(prevMailboxIds, currentMailboxes), [trashMb.id]: true };
		if (await edit(scope, { [email.id]: { mailboxIds } })) return pendingEdit;
		requireCurrent(scope.current);
		this.clearIfSelected(email.id);
		await this.host.loadEmails();
		requireCurrent(scope.current);
		return { emailId: email.id, prevMailboxIds };
	}

	private async snooze(scope: Scope, email: Email, date: Date): Promise<Snapshot | PendingEdit> {
		const prevMailboxIds = { ...(email.mailboxIds ?? {}) };
		await loadSession();
		requireCurrent(scope.current);
		if (await edit(scope, { [email.id]: { snoozeUntil: date.toISOString() } })) return pendingEdit;
		requireCurrent(scope.current);
		this.clearIfSelected(email.id);
		await this.host.loadEmails();
		requireCurrent(scope.current);
		return { emailId: email.id, prevMailboxIds };
	}

	private async mute(scope: Scope, email: Email): Promise<Snapshot | null | PendingEdit> {
		const mutedTagId = this.host.mutedTagId;
		if (!mutedTagId) return null;
		const tid = email.threadId || email.id;
		const thread = this.host.threads.get(tid);
		if (!thread) return null;
		const locks = this.host.mutating;
		if (locks.has(tid)) return null;
		locks.add(tid);
		const wasMuted = thread.muted;
		try {
			await loadSession();
			requireCurrent(scope.current);
			const update: Record<string, { mailboxIds: Record<string, boolean> }> = {};
			const threadPatch: Record<string, Record<string, boolean>> = {};
			for (const e of thread.emails) {
				const current = { ...(e.mailboxIds ?? {}) };
				// inverse patch (for undo) is the pre-mutation set.
				threadPatch[e.id] = { ...current };
				let next: Record<string, boolean>;
				if (wasMuted) {
					// Unmute: drop the Muted tag; leave the thread archived (Gmail parity —
					// Undo restores the full prior set via threadPatch).
					next = { ...current };
					delete next[mutedTagId];
				} else {
					// Mute: archive (strip the Inbox/location tag) AND add Muted, so the
					// thread leaves the Inbox for every client, not just this view. Future
					// replies auto-archive via the deliver() muted-thread check.
					next = stripLocationTags(current, this.host.mailboxes);
					next[mutedTagId] = true;
				}
				update[e.id] = { mailboxIds: next };
			}
			if (await edit(scope, update)) return pendingEdit;
			requireCurrent(scope.current);
			thread.muted = !wasMuted;
			this.host.threads = new Map(this.host.threads);
			// Only muting (not un-muting) offers an Undo.
			return wasMuted ? null : { emailId: email.id, threadPatch };
		} finally {
			locks.delete(tid);
		}
	}

	/**
	 * Move a message to Focused (focused=true) or Other (focused=false) in the
	 * Focused/Other split (V078). Optimistically toggles the Other tag on the row's
	 * mailboxIds (so the row flips its label / drops out of the current tab instantly),
	 * POSTs to /messages/{id}/focus (which also learns a per-sender override), then
	 * reloads. Reverts the optimistic patch if the POST fails.
	 */
	private async focus(scope: Scope, email: Email, focused: boolean): Promise<null> {
		if (scope.account !== null) throw new MailWriteIssue('unavailable');
		const otherTagId = this.host.otherTagId;
		if (!otherTagId) return null;
		const prev = { ...(email.mailboxIds ?? {}) };
		const next = { ...prev };
		if (focused) delete next[otherTagId];
		else next[otherTagId] = true;
		email.mailboxIds = next;
		const optimistic = email.mailboxIds;
		try {
			await setMessageFocus(email.id, focused);
			requireCurrent(scope.current);
		} catch (e) {
			if (scope.current() && email.mailboxIds === optimistic) email.mailboxIds = prev;
			throw e;
		}
		await this.host.loadEmails();
		requireCurrent(scope.current);
		return null;
	}

	private emailCopies(email: Email | string): Email[] {
		const id = typeof email === 'string' ? email : email.id;
		const copies = typeof email === 'string' ? [] : [email];
		const include = (candidate: Email | null) => {
			if (candidate?.id === id && !copies.includes(candidate)) copies.push(candidate);
		};
		include(this.host.selectedEmail);
		this.host.threadEmails.forEach(include);
		this.host.emails.forEach(include);
		for (const thread of this.host.threads.values()) thread.emails.forEach(include);
		return copies;
	}

	private confirmFlag(email: Email, apply: (copy: Email) => void) {
		this.host.recordFlagChange(email.id, apply);
		this.emailCopies(email).forEach(apply);
	}

	private async star(scope: Scope, email: Email): Promise<null | PendingEdit> {
		const wasFlagged = email.keywords?.['$flagged'] || false;
		const previous = this.emailCopies(email).map(copy => ({
			copy, flagged: !!copy.keywords?.$flagged, due: copy.flagDueAt, reminder: copy.flagReminderAt,
		}));
		const apply = (copy: Email) => {
			copy.keywords = { ...copy.keywords, $flagged: !wasFlagged };
			if (wasFlagged) {
				copy.flagDueAt = undefined;
				copy.flagReminderAt = undefined;
			}
		};
		for (const { copy } of previous) apply(copy);
		try {
			await loadSession();
			requireCurrent(scope.current);
			if (await edit(scope, { [email.id]: { keywords: { $flagged: !wasFlagged } } })) return pendingEdit;
			requireCurrent(scope.current);
			this.confirmFlag(email, apply);
		} catch (e) {
			if (scope.current()) for (const { copy, flagged, due, reminder } of previous) {
				if (copy.keywords?.$flagged !== !wasFlagged) continue;
				copy.keywords = { ...copy.keywords, $flagged: flagged };
				if (wasFlagged) {
					copy.flagDueAt = due;
					copy.flagReminderAt = reminder;
				}
			}
			throw e;
		}
		return null;
	}

	private toggleTag(scope: Scope, email: Email, tagId: string): Promise<Snapshot | null | PendingEdit> {
		return this.queueTagWrite(email.id, () => this.doToggleTag(scope, email, tagId));
	}

	private queueTagWrite<T>(id: string, write: () => Promise<T>): Promise<T> {
		// Serialize tag writes PER EMAIL: Email/set replaces the WHOLE mailboxIds
		// map (jmap_email_set_update deletes all tags then re-inserts the map), so
		// two overlapping read-modify-write toggles are last-writer-wins — the
		// first request to commit last silently drops the other tag. Queue each
		// toggle behind the previous one so `prev` is read post-commit.
		// ponytail: single-client serialization; cross-tab/device rapid tagging
		// still races — upgrade path is RFC 8620 patch paths (mailboxIds/<id>).
		const tail = this.#tagChains.get(id) ?? Promise.resolve();
		const run = tail.then(write, write);
		this.#tagChains.set(id, run.catch(() => undefined));
		return run;
	}

	private async doToggleTag(scope: Scope, email: Email, tagId: string): Promise<Snapshot | null | PendingEdit> {
		requireCurrent(scope.current);
		const locks = this.host.mutating;
		if (locks.has(tagId)) return null;
		const prev = { ...(email.mailboxIds ?? {}) };
		const next = { ...prev };
		const wasRemoved = !!next[tagId];
		if (next[tagId]) delete next[tagId];
		else next[tagId] = true;
		email.mailboxIds = next;
		const optimistic = email.mailboxIds;
		locks.add(tagId);
		try {
			await loadSession();
			requireCurrent(scope.current);
			const pending = await edit(scope, { [email.id]: { mailboxIds: next } });
			requireCurrent(scope.current);
			// The next serialized toggle may come from a different copy of this message.
			const apply = (copy: Email) => {
				if (!!copy.mailboxIds?.[tagId] !== wasRemoved) return;
				const ids = { ...copy.mailboxIds };
				if (wasRemoved) delete ids[tagId];
				else ids[tagId] = true;
				copy.mailboxIds = ids;
			};
			if (pending) {
				this.emailCopies(email).forEach(apply);
				return pendingEdit;
			}
			this.confirmFlag(email, apply);
			// Only removal offers an Undo (adding a tag is trivially reversible by the user).
			return wasRemoved ? { emailId: email.id, prevMailboxIds: prev, removedTagId: tagId } : null;
		} catch (e) {
			if (scope.current() && email.mailboxIds === optimistic) email.mailboxIds = prev;
			throw e;
		} finally {
			locks.delete(tagId);
		}
	}

	private async setRead(scope: Scope, email: Email, read: boolean): Promise<null | PendingEdit> {
		if ((email.keywords?.$seen ?? false) === read) return null;
		// A conversation card and its list row can be separate Email/get results.
		const previous = this.emailCopies(email).map(copy => ({ copy, seen: copy.keywords?.$seen }));
		const apply = (copy: Email) => {
			if (copy.keywords?.$seen !== read) copy.keywords = { ...copy.keywords, $seen: read };
		};
		for (const { copy } of previous) apply(copy);
		try {
			await loadSession();
			requireCurrent(scope.current);
			// Other flags may still be optimistic on this copy. Write only our field.
			if (await edit(scope, { [email.id]: { keywords: { $seen: read } } })) return pendingEdit;
			requireCurrent(scope.current);
		} catch (e) {
			if (scope.current()) for (const { copy, seen } of previous) {
				if (seen === read || copy.keywords?.$seen !== read) continue;
				const keywords = { ...copy.keywords };
				if (seen === undefined) delete keywords.$seen;
				else keywords.$seen = seen;
				copy.keywords = keywords;
			}
			throw e;
		}
		// A later count refresh can fail independently of the accepted edit.
		this.confirmFlag(email, apply);
		await this.host.refreshMailboxes();
		return null;
	}

	private async followUp(scope: Scope, email: Email, dueAt: Date, reminderAt: Date | null): Promise<null | PendingEdit> {
		await loadSession();
		requireCurrent(scope.current);
		if (await edit(scope, {
			[email.id]: {
				keywords: { $flagged: true },
				flagDueAt: dueAt.toISOString(),
				flagReminderAt: reminderAt ? reminderAt.toISOString() : null,
			},
		})) return pendingEdit;
		requireCurrent(scope.current);
		this.confirmFlag(email, copy => {
			copy.keywords = { ...copy.keywords, $flagged: true };
			copy.flagDueAt = dueAt.toISOString();
			copy.flagReminderAt = reminderAt?.toISOString();
		});
		return null;
	}

	private async blockSender(scope: Scope, email: Email): Promise<Snapshot | null | PendingEdit> {
		const spamMb = this.host.mailboxes.find((m) => (m.role === 'spam' || m.role === 'junk') && isSystemLocation(m));
		if (!spamMb) return null;
		const prevMailboxIds = { ...(email.mailboxIds ?? {}) };
		await loadSession();
		requireCurrent(scope.current);
		if (await edit(scope, { [email.id]: { mailboxIds: { [spamMb.id]: true } } })) return pendingEdit;
		requireCurrent(scope.current);
		this.clearIfSelected(email.id);
		await this.host.loadEmails();
		requireCurrent(scope.current);
		await this.host.refreshMailboxes();
		return { emailId: email.id, prevMailboxIds };
	}

	private async notSpam(scope: Scope, email: Email): Promise<null | PendingEdit> {
		const inboxMb = this.host.mailboxes.find((m) => m.role === 'inbox' && isSystemLocation(m));
		if (!inboxMb) return null;
		if (await edit(scope, { [email.id]: { mailboxIds: { [inboxMb.id]: true } } })) return pendingEdit;
		await this.host.loadEmails();
		requireCurrent(scope.current);
		return null;
	}

	private async applyQuickStepAction(scope: Scope, email: Email, id: string): Promise<null> {
		if (scope.account !== null) throw new MailWriteIssue('unavailable');
		await applyQuickStep(id, email.id);
		requireCurrent(scope.current);
		await this.host.loadEmails();
		requireCurrent(scope.current);
		await this.host.refreshMailboxes();
		return null;
	}

	private async recall(scope: Scope, email: Email): Promise<RecallResult> {
		if (scope.account !== null) throw new MailWriteIssue('unavailable');
		// Routes through httpRequest for the shared timeout/abort, but recall NEVER
		// throws on non-ok — it returns {ok,status,recalledCount} for every status
		// (the page maps verdict→status). httpRequest throws on non-ok, so onError
		// captures the Response and we recover it instead of propagating the throw.
		let nonOk: Response | null = null;
		const res = await httpRequest(`/api/messages/${email.id}/recall`, {
			method: 'POST',
			loginRedirect: null,
			signal: scope.signal,
			stillCurrent: scope.current,
			onError: (r) => {
				nonOk = r;
				return '';
			},
		}).catch((err) => {
			if (nonOk) return nonOk;
			throw err;
		});
		requireCurrent(scope.current);
		let recalledCount = 0;
		if (res.ok) {
			try {
				const data = await res.json();
				recalledCount = data.recalled_count ?? 0;
			} catch {
				/* tolerate empty body */
			}
		}
		return { ok: res.ok, status: res.status, recalledCount };
	}

	private async sendReply(scope: Scope, action: Extract<EmailAction, { type: 'sendReply' }>): Promise<ReplyResult> {
		const { email, text, selfEmail, paneCurrent, sourceAccount } = action;
		// A closed pane may not initiate a new submission. Once submitted,
		// settle the original mailbox's receipt independently of selection.
		const preparing = () => scope.current() && (paneCurrent?.() ?? true);
		const recipients = replyRecipients(email, selfEmail).to.map(email => ({ email }));
		const draftsMb = this.host.mailboxes.find((m) => m.role === 'drafts' && isSystemLocation(m));
		const subject = email.subject?.startsWith('Re:')
			? email.subject
			: 'Re: ' + (email.subject || '');

		const discovery = await loadSession({ stillCurrent: preparing });
		requireCurrent(preparing);
		if (sourceAccount !== undefined && (!isPositiveBigIntId(sourceAccount) || scope.account !== null ||
			discovery.username !== selfEmail || discovery.primaryAccounts?.['urn:ietf:params:jmap:mail'] !== sourceAccount ||
			discovery.accounts?.[sourceAccount]?.isPersonal !== true)) throw new MailWriteIssue('stale');
		const pin = sourceAccount ? { personalAccountId: sourceAccount } : {};
		// Inline replies contain only the author's new text, never a source quote.
		const policy = messagePolicy(email);
		const msg: Partial<Email> & Record<string, unknown> = {
			mailboxIds: draftsMb ? { [draftsMb.id]: true } : {},
			...(policy.kind === 'advisory' && policy.label !== 'normal' ? { sensitivity: policy.label } : {}),
			...(selfEmail ? { from: [{ email: selfEmail }] } : {}),
			to: recipients,
			subject,
			inReplyTo: email.id,
			bodyValues: { text: { value: text, partId: 'text' } },
			textBody: [{ partId: 'text', type: 'text/plain' }],
		};
		const created = await emailSet({ 'reply-1': msg }, null, null, scope.account, { current: preparing, ...pin });
		requireCurrent(preparing);
		if (created.kind === 'queued' && created.operation === 'create') {
			return { submissionId: null, offline: true, queued: 'create' };
		}
		if (!created.kind) throw new MailWriteIssue('unavailable');
		if (created.kind !== 'online') throw new MailWriteIssue('unknown');
		const account = sourceAccount ?? scope.account;
		checkAccount(created.response, account);
		const replyId = createdItem(created.response, 'reply-1', 'Failed to create reply').id;
		// Ordinary personal delivery requires a future sendAt to create the
		// scheduled action targeted by EmailSubmission/cancel.
		const undoSeconds = 5;
		const undoUntil = Date.now() + undoSeconds * 1000;
		const submitted = await emailSubmissionSet({
			'sub-1': {
				emailId: replyId,
				envelope: {
					mailFrom: { email: selfEmail || 'unknown@unknown' },
					rcptTo: recipients,
				},
				onSendUndoWindowSeconds: undoSeconds,
				sendAt: new SvelteDate(undoUntil).toISOString(),
			},
		}, scope.account, { current: scope.current, ...pin });
		if (submitted.kind === 'unknown') throw new MailWriteIssue('unknown');
		requireCurrent(scope.current);
		if (submitted.kind === 'queued' && submitted.operation === 'submission') {
			return { submissionId: null, offline: true, queued: 'submission' };
		}
		if (!submitted.kind) throw new MailWriteIssue('unavailable');
		if (submitted.kind !== 'online') throw new MailWriteIssue('unknown');
		checkAccount(submitted.response, account);
		const accepted = createdItem(submitted.response, 'sub-1', 'Failed to submit reply');
		if (accepted.emailId !== undefined && accepted.emailId !== replyId) throw new MailWriteIssue('unknown');
		if (accepted.heldForApproval) return { submissionId: null, offline: false, held: true };
		if ('undoStatus' in accepted && accepted.undoStatus === 'pending') {
			if (!account || submitted.response.accountId !== account || accepted.id !== replyId ||
				accepted.emailId !== replyId || !('sendAt' in accepted) || typeof accepted.sendAt !== 'string' ||
				Date.parse(accepted.sendAt) !== undoUntil) throw new MailWriteIssue('unknown');
			if (undoUntil > Date.now()) return { submissionId: replyId, undoUntil, offline: false };
		}
		return { submissionId: null, offline: false };
	}

	private async cancelScheduled(scope: Scope, emailId: string): Promise<null> {
		const locks = this.host.mutating;
		if (locks.has(emailId)) throw new MailWriteIssue('busy');
		if (!emailId.trim()) throw new MailWriteIssue('unknown');
		locks.add(emailId);
		try {
			const session = await loadSession();
			requireCurrent(scope.current);
			try {
				const receipt = await emailSubmissionCancel(emailId, scope.account);
				requireCurrent(scope.current);
				requireCancellation(receipt, emailId, scope.account ?? session?.primaryAccounts?.['urn:ietf:params:jmap:mail'] ?? null);
			} catch (error) {
				// Dispatch may already have won, even on a method-level success.
				await this.refreshAfterFailure(scope, error);
				throw error;
			}
			await this.host.loadEmails();
		} finally {
			locks.delete(emailId);
		}
		return null;
	}
}
