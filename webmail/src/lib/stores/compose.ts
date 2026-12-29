import { mailLoginGeneration } from '$lib/offline/mailLogin';
import { mailTeardownPending } from '$lib/offline/personalSession';
import { writable, get } from 'svelte/store';
import type { EncryptionMode } from '$lib/mail/protectedMail';
import type { SensitivityChoice } from '$lib/mail/sensitivity';

export interface ComposeAttachment {
	name: string;
	size: number;
	blobId: string;
	type: string;
}

export interface ComposeOpts {
	to?: string;
	cc?: string;
	bcc?: string;
	from?: string;
	delegateMode?: 'send_as' | 'send_on_behalf';
	/** #13 shared-mailbox use-surface: the delegated mailbox's accountId when
	 *  composing FROM a shared-mailbox workspace — threads through ComposeStore
	 *  to scope mailbox reads and submission. The server determines Sent
	 *  copy placement from mailbox policy. Absent = personal. */
	accountId?: string;
	replyToAddr?: string;
	subject?: string;
	body?: string;
	replyTo?: string;
	/** Verified source mailbox for this reply. A personal ID does not select a delegate. */
	replyAccountId?: string;
	/** Preserve the source restriction even if a fresh reply fetch lacks metadata. */
	omitReplyQuote?: boolean;
	expanded?: boolean;
	priority?: 'high' | 'normal' | 'low';
	sensitivity?: SensitivityChoice;
	encryptionMode?: EncryptionMode;
	categories?: string[];
	attachments?: ComposeAttachment[];
	scheduledAt?: string;
	readReceipt?: boolean;
	flagFollowUp?: boolean;
	voteOptions?: string[];
	voteResponse?: string;
	draftId?: string;
	/** The original pending operation can belong to a different mailbox after a From change. */
	recoveryDraftAccountId?: string | null;
	/** True when the draft is being silently restored (undo-send / reopen),
	 * not opened for intentional editing — drives the "restored" toast. */
	restored?: boolean;
	/** True when opened from a 401 sessionStorage recovery snapshot —
	 *  skips loadDraft/loadReplyContext/auto-signature and restores sanitized body directly. */
	isRecoveredSnapshot?: boolean;
}

export interface ComposeLiveSnapshot {
	to: string;
	cc: string;
	bcc: string;
	from: string;
	delegateMode?: ComposeOpts['delegateMode'];
	accountId: string | null;
	replyToAddr: string;
	replyTo?: string;
	replyAccountId?: string;
	subject: string;
	body: string;
	priority: 'high' | 'normal' | 'low';
	sensitivity: SensitivityChoice;
	encryptionMode?: EncryptionMode;
	categories: string[];
	scheduledAt: string;
	readReceipt: boolean;
	useVoting: boolean;
	voteOptions: string[];
	voteResponse: string;
	editingDraftId: string | null;
	/** Only for checking pending writes. Never use this reference for replacement or deletion. */
	recoveryDraft?: { id: string; accountId: string | null };
}

export function recoveryDraftFor(opts: ComposeOpts): ComposeLiveSnapshot['recoveryDraft'] {
	if (!opts.isRecoveredSnapshot || !opts.draftId) return undefined;
	return {
		id: opts.draftId,
		accountId: opts.recoveryDraftAccountId === undefined ? opts.accountId ?? null : opts.recoveryDraftAccountId,
	};
}

// A mounted editor can suppress recovery while an accepted send awaits Undo.
export type ComposeSnapshotReader = () => ComposeLiveSnapshot | null;

/** Gmail-style multi-compose cap. A 4th concurrent compose is refused — the caller
 *  toasts and asks the user to close one (design fix, binding). */
export const MAX_COMPOSE_SESSIONS = 3;

/** One live compose window. Each session drives its OWN mounted ComposeScreen /
 *  ComposeStore (NEVER unmounted while minimized — that would lose in-flight
 *  uploads + editor content; the panel is only CSS-hidden). Exactly one session is
 *  maximized at a time (the one-maximized invariant), enforced by open()/restore(). */
export interface ComposeSession {
	id: number;
	opts: ComposeOpts;
	minimized: boolean;
	/** Dock-bar display metadata, pushed by the mounted ComposeScreen so the
	 *  minimized dock can render subject/recipient + an autosave-error badge
	 *  without reaching into the per-session ComposeStore instance. */
	subject: string;
	recipient: string;
	saveError: boolean;
}

interface ComposeState {
	sessions: ComposeSession[];
}

let nextId = 1;

function createComposeStore() {
	const store = writable<ComposeState>({ sessions: [] });
	const { subscribe, set, update } = store;
	const snapshotReaders = new Map<number, ComposeSnapshotReader>();
	const closeRequests = new Map<number, () => void>();

	function snapshotFromOpts(opts: ComposeOpts): ComposeLiveSnapshot {
		return {
			to: opts.to ?? '',
			cc: opts.cc ?? '',
			bcc: opts.bcc ?? '',
			from: opts.from ?? '',
			delegateMode: opts.delegateMode,
			accountId: opts.accountId ?? null,
			replyToAddr: opts.replyToAddr ?? '',
			...(opts.replyTo ? { replyTo: opts.replyTo, replyAccountId: opts.replyAccountId } : {}),
			subject: opts.subject ?? '',
			body: opts.body ?? '',
			priority: opts.priority ?? 'normal',
			sensitivity: opts.sensitivity ?? 'normal',
			encryptionMode: opts.encryptionMode,
			categories: opts.categories ? [...opts.categories] : [],
			scheduledAt: opts.scheduledAt ?? '',
			readReceipt: opts.readReceipt ?? false,
			useVoting: (opts.voteOptions?.length ?? 0) > 0,
			voteOptions: opts.voteOptions ? [...opts.voteOptions] : [''],
			voteResponse: opts.voteResponse ?? '',
			editingDraftId: opts.isRecoveredSnapshot ? null : opts.draftId ?? null,
			recoveryDraft: recoveryDraftFor(opts)
		};
	}

	// A pending inline submission can suppress its snapshot. Keep the ID
	// alongside the draft so navigation still restores the correct editor.
	function collectSessionSnapshots() {
		return get(store).sessions.flatMap(session => {
			const reader = snapshotReaders.get(session.id);
			const draft = reader ? reader() : snapshotFromOpts(session.opts);
			return draft ? [{ id: session.id, draft }] : [];
		});
	}

	// Ignore a late request for a closed editor instead of minimizing its peers.
	function restore(id: number) {
		update((s) => {
			if (!s.sessions.some((session) => session.id === id)) return s;
			return { sessions: s.sessions.map((x) => ({ ...x, minimized: x.id !== id })) };
		});
	}
	const close = (id?: number) => {
		update((s) => {
			const target = id ?? s.sessions.find((x) => !x.minimized)?.id;
			if (target !== undefined) {
				snapshotReaders.delete(target);
				closeRequests.delete(target);
			}
			return { sessions: s.sessions.filter((x) => x.id !== target) };
		});
	};
	return {
		subscribe,
		/**
		 * Open a new maximized compose, minimizing any current maximized one (swap).
		 * Returns the new session id, or `null` when the concurrent-session cap
		 * (MAX_COMPOSE_SESSIONS) is already reached — the caller toasts and asks the
		 * user to close one.
		 */
		open(opts: ComposeOpts = {}): number | null {
			if (mailTeardownPending()) return null;
			let newId: number | null = null;
			update((s) => {
				if (s.sessions.length >= MAX_COMPOSE_SESSIONS) return s; // capped — no-op
				newId = nextId++;
				const sessions = s.sessions.map((x) => ({ ...x, minimized: true }));
				sessions.push({ id: newId, opts, minimized: false, subject: '', recipient: '', saveError: false });
				return { sessions };
			});
			return newId;
		},
		/** Close a session. No id → close the current maximized one (single-window
		 *  back-compat for the Escape / close-button call sites). */
		close,
		/** Register the live close-request handler for a mounted ComposeScreen. */
		registerCloseRequest(sessionId: number, callback: () => void): () => void {
			closeRequests.set(sessionId, callback);
			return () => {
				if (closeRequests.get(sessionId) === callback) {
					closeRequests.delete(sessionId);
				}
			};
		},
		/** The mounted editor alone can confirm that a draft is clean.
		 *  If it is still loading, bring it back without losing inputs. */
		requestClose(id: number) {
			const handler = closeRequests.get(id);
			if (handler) handler();
			else restore(id);
		},
		/** Register a live state reader for a mounted ComposeScreen session. */
		registerSnapshotReader(sessionId: number, reader: ComposeSnapshotReader): () => void {
			snapshotReaders.set(sessionId, reader);
			return () => {
				if (snapshotReaders.get(sessionId) === reader) {
					snapshotReaders.delete(sessionId);
				}
			};
		},
		collectSessionSnapshots,
		/** Collect live snapshots across all open compose sessions (maximized + minimized). */
		collectLiveSnapshots(): ComposeLiveSnapshot[] {
			return collectSessionSnapshots().map(({ draft }) => draft);
		},
		/** Minimize a session to the dock. No id → minimize the current maximized one. */
		minimize(id?: number) {
			update((s) => {
				const target = id ?? s.sessions.find((x) => !x.minimized)?.id;
				return { sessions: s.sessions.map((x) => (x.id === target ? { ...x, minimized: true } : x)) };
			});
		},
		restore,
		/** Merge dock-bar display metadata pushed by a mounted ComposeScreen. Returns
		 *  the SAME array reference when nothing changed, so a no-op push does not
		 *  churn subscribers (prevents the meta-effect ↔ store-update feedback loop). */
		setMeta(id: number, patch: Partial<Pick<ComposeSession, 'subject' | 'recipient' | 'saveError'>>) {
			update((s) => {
				const cur = s.sessions.find((x) => x.id === id);
				if (!cur) return s;
				const changed =
					(patch.subject !== undefined && patch.subject !== cur.subject) ||
					(patch.recipient !== undefined && patch.recipient !== cur.recipient) ||
					(patch.saveError !== undefined && patch.saveError !== cur.saveError);
				if (!changed) return s;
				return { sessions: s.sessions.map((x) => (x.id === id ? { ...x, ...patch } : x)) };
			});
		},
		/** Close every session (test teardown / hard reset). */
		reset() {
			snapshotReaders.clear();
			closeRequests.clear();
			set({ sessions: [] });
		}
	};
}

export const composeStore = createComposeStore();
// Retire minimized editors and their live snapshot callbacks synchronously.
mailLoginGeneration.subscribe(() => composeStore.reset());

export function reset() {
	composeStore.reset();
}
