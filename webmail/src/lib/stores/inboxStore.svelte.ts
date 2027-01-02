// InboxStore — the inbox surface's state owner (Svelte 5 $state rune class).
//
// Promotes the former `inboxModel.ts` page-local let-declarations into a single
// reactive seam: the ~23 inbox state vars + the $derived projections (counts,
// selectedRole, flatForView, effectiveViewMode, threadList) + the Email/query
// data flow. The inbox page binds the template to this store and registers
// its sync adapter with SyncCoordinator for debounced wakeups, reconnect
// catch-up and shared-mailbox revocation. The page keeps the JMAP mutations
// (archive/trash/snooze/tag/reply, undo toasts) and DOM glue.
//
// Pure helpers stay in `inboxModel.ts` (computeCounts, computeListFilter,
// resolveViewMailbox, selectionFromUrl, replyAllRecipients, isMonoBody) — they
// remain independently unit-tested there.

import { get } from 'svelte/store';
import { SvelteMap, SvelteSet } from 'svelte/reactivity';
import { withKnownSensitivity } from '$lib/mail/sensitivity';
import { jmapSession } from './session';
import { captureMailLogin, mailLoginSignal, onlineMailPrimary } from '$lib/offline/personalSession';
import type { Email, EmailBundle, Mailbox } from '$lib/types/jmap';
import type { ViewId } from '$lib/components/mail/MailSidebar.svelte';
import type { ReceiptPolicy } from '$lib/mail/readReceipt';
import { isCiphertext } from '$lib/mail/protectedMail';
import type { QuickStep, SavedSearch } from '$lib/types/jmap';
import { savedSearchList, savedSearchSet, savedSearchDelete } from '$lib/jmap/savedsearches';
import {
	loadSession,
	mailboxGet,
	emailQuery,
	emailGet,
	emailGetWithState,
	emailChanges,
	mailboxState,
	isJmapMethodError,
	emailSubmissionQuery,
	emailSubmissionGet,
	emailBundles,
	searchSnippetGet,
	threadGet,
	FULL_EMAIL_PROPS,
	type MailReadOptions,
} from '$lib/jmap/client';
import { loadList, searchList } from '$lib/offline/readpath';
import { offline } from '$lib/offline/state.svelte';
import { parseSearch } from '$lib/stores/searchQuery';
import { isUserTag } from '$lib/stores/tagHelpers';
import {
	computeCounts,
	computeListFilter,
	inQueryOrder,
	resolveViewMailbox,
	type MailCounts,
} from '$lib/stores/inboxModel';

/** State-token map carried by a SyncWakeup frame. */
export type PushChanges = Record<string, unknown>;

/** Reactive thread bucket: the emails of a thread plus its UI flags. */
export interface InboxThread {
	emails: Email[];
	expanded: boolean;
	muted: boolean;
}

/** Flattened thread shape consumed by `MessageList`. */
export interface InboxThreadItem extends InboxThread {
	id: string;
}

/** The JMAP data types the inbox list depends on (push skip rule). */
const INBOX_PUSH_TYPES = ['Email', 'Mailbox'] as const;
/** One bounded Email/changes page is enough to answer "did anything change". */
const RESYNC_MAX_CHANGES = 64;

function sharedReadDenied(error: unknown): boolean {
	return isJmapMethodError(error, 'accountNotFound') || isJmapMethodError(error, 'forbidden') ||
		isJmapMethodError(error, 'urn:ietf:params:jmap:error:accountNotFound') ||
		isJmapMethodError(error, 'urn:ietf:params:jmap:error:forbidden');
}

/** Email/query sort whitelist — must match jmap_email.sql's ORDER BY CASE
 *  (receivedAt/sentAt/size/subject/from; asc/desc + pinned-first applied server-side). */
const SORT_PROPERTIES = ['receivedAt', 'sentAt', 'size', 'subject', 'from'] as const;
const SORT_STORAGE_KEY = 'sj-inbox-sort';

/** Read the persisted list-sort preference; falls back to receivedAt/desc. */
function loadSortPref(): { property: string; ascending: boolean } {
	const fallback = { property: 'receivedAt', ascending: false };
	if (typeof localStorage === 'undefined') return fallback;
	try {
		const raw = localStorage.getItem(SORT_STORAGE_KEY);
		if (!raw) return fallback;
		const p = JSON.parse(raw) as { property?: unknown; ascending?: unknown };
		if (
			typeof p.property === 'string' &&
			(SORT_PROPERTIES as readonly string[]).includes(p.property) &&
			typeof p.ascending === 'boolean'
		) {
			return { property: p.property, ascending: p.ascending };
		}
	} catch {
		/* ignore malformed pref */
	}
	return fallback;
}

export class InboxStore {
	// ── $state (the ~23 inbox vars formerly in +page.svelte) ──
	mailboxes = $state<Mailbox[]>([]);
	primaryFolders = $state.raw<Mailbox[] | null>(null);
	emails = $state<Email[]>([]);
	// Cache membership belongs to a particular local row and lease. Never
	// present it to whole-map edits as the complete set of mailboxIds.
	#cachedInboxIds = new WeakMap<Email, () => string | null>();

	cachedInboxId(email: Email): string | null {
		if (this.accountOverride !== null || this.view !== 'inbox' || this.tagFilter ||
			(this.online && !offline.effectiveOffline) || !this.emails.includes(email)) return null;
		return this.#cachedInboxIds.get(email)?.() ?? null;
	}

	threads = $state<Map<string, InboxThread>>(new Map());
	#selectedEmail = $state<Email | null>(null);
	// A missing Reply-To is meaningful only on a confirmed full read. A
	// fallback thread can contain the very same partial row as the list.
	#replyProjection?: Email;
	get replyProjection() { return this.#replyProjection; }
	get selectedEmail(): Email | null {
		return this.#selectedEmail;
	}
	set selectedEmail(email: Email | null) {
		// Replacing a list row with full detail for the same ID keeps the current thread read.
		if (this.#selectedEmail?.id !== email?.id) {
			this.#detailGen++;
			this.#threadGen++;
			this.#replyProjection = undefined;
		}
		this.#selectedEmail = email;
	}
	/**
	 * Conversation-view depth: the full thread of `selectedEmail`, oldest→newest,
	 * with bodies, for the stacked message cards in the reading pane. Fetched fresh
	 * via loadThread (Thread/get + Email/get) — NOT reused from `threads`, which only
	 * holds the current page/view (missing older + cross-folder Sent messages).
	 */
	threadEmails = $state<Email[]>([]);

	// Replay only writes confirmed during a read. Later reads remain
	// authoritative, including changes made by another client.
	#flagReads = new SvelteSet<Array<(email: Email) => void>>();

	private beginFlagRead() {
		const changes: Array<(email: Email) => void> = [];
		this.#flagReads.add(changes);
		return {
			apply: (email: Email) => changes.forEach(change => change(email)),
			close: () => this.#flagReads.delete(changes),
		};
	}

	recordFlagChange(id: string, apply: (copy: Email) => void) {
		for (const changes of this.#flagReads) {
			changes.push(email => { if (email.id === id) apply(email); });
		}
	}

	async loadSelectedEmail(email: Email, current: () => boolean, primaryId?: string) {
		const signal = this.workspaceSignal;
		const accountId = this.accountOverride ?? primaryId;
		const selected = () => !signal.aborted && !this.accessRevoked && current() && this.selectedEmail?.id === email.id;
		if (!selected()) return;
		const ticket = ++this.#detailGen;
		const stillCurrent = () => ticket === this.#detailGen && selected();
		const flags = this.beginFlagRead();
		this.#replyProjection = undefined;
		try {
			const rows = await emailGet([email.id], FULL_EMAIL_PROPS, signal,
				accountId ? { accountId, errorPolicy: 'throw', stillCurrent } : this.accountOverride);
			const full = rows[0];
			if (!stillCurrent() || rows.length !== 1 || full?.id !== email.id ||
				(email.threadId && email.threadId !== full.threadId)) return;
			flags.apply(full);
			// Only a newer thread read can have published since this detail read began.
			const latest = this.replyProjection ?? full;
			this.selectedEmail = withKnownSensitivity(latest, this.selectedEmail ?? email);
			if (accountId) this.#replyProjection = latest;
		} catch (error) {
			if (!stillCurrent()) return;
			if (this.accountOverride && sharedReadDenied(error)) this.revokeSharedMailbox(this.accountOverride);
			throw error;
		} finally {
			flags.close();
		}
	}

	view = $state<ViewId>('inbox');
	tagFilter = $state<string | null>(null);
	/** Only the unfiltered Scheduled destination lists submissions. A tag lists mail. */
	isScheduled = $derived(this.view === 'scheduled' && !this.tagFilter);
	#rawSearch = $state('');
	get rawSearch() { return this.#rawSearch; }
	set rawSearch(query: string) { this.#rawSearch = this.isScheduled ? '' : query; }
	/** The query whose result is on screen. Editing the input alone does not run it. */
	appliedSearch = $state('');
	/** Flat vs threaded list mode — driven by the topbar Tabs (user intent). */
	viewMode = $state<'flat' | 'threaded'>('threaded');
	loading = $state(false);
	loadingMore = $state(false);
	error = $state('');
	currentPosition = $state(0);
	totalEmails = $state(0);
	hasMore = $state(false);
	online = $state(true);
	quarantineCount = $state(0);
	mutedTagId = $state<string | null>(null);
	/** Focused/Other inbox-split tab (V078). Only meaningful on the plain Inbox view. */
	focusTab = $state<'focused' | 'other'>('focused');
	mutating = $state.raw<Set<string>>(new SvelteSet<string>());
	/** Maps emailId → sendAt (ISO) for the Scheduled view. Populated by loadEmails. */
	scheduledMap = $state<Record<string, string>>({});
	/** Newsletter bundles from Email/bundles (B5). */
	bundles = $state<EmailBundle[]>([]);
	/** Effective read-receipt policy (Track A privacy). Default 'ask'. */
	readReceiptPolicy = $state<ReceiptPolicy>('ask');
	/** User-defined Quick Steps (A2). */
	quickSteps = $state<QuickStep[]>([]);
	/** Id of the quick step currently running (disables its button). */
	applyingQuickStep = $state<string | null>(null);
	/** User-defined saved-search folders (named re-runnable queries). */
	savedSearches = $state<SavedSearch[]>([]);
	/** Monotonic sequence for saved-search list reads; stale responses are ignored. */
	private savedSearchReadSeq = 0;
	/** Bumped by resetSavedSearches so pre-switch mutations cannot publish. */
	private savedSearchGeneration = 0;
	private confirmedSearches: SavedSearch[] | null = null;
	/** List-sort property + direction passed to Email/query (backend whitelist:
	 *  receivedAt/sentAt/size/subject/from). Seeded from localStorage; default date-desc. */
	sortProperty = $state<string>(loadSortPref().property);
	sortAsc = $state<boolean>(loadSortPref().ascending);

	// ── #13 shared-mailbox use-surface ──
	/** Non-null while browsing a delegated (shared) mailbox's workspace
	 *  (/inbox?mbx=<id>) — threaded into every MAIL-family JMAP call as the
	 *  per-call accountId override. Null = the caller's own mail. */
	#accountOverride = $state<string | null>(null);
	get accountOverride(): string | null { return this.#accountOverride; }
	set accountOverride(value: string | null) {
		if (this.workspaceSignal.aborted || this.#accountOverride === value) return;
		this.#accountOverride = value;
		this.#clearMailbox();
		this.accessRevoked = false;
	}
	/** True once a shared-context call comes back accountNotFound/forbidden
	 *  (grant revoked mid-session, or the caller never had one). The page
	 *  renders the full-pane "access removed" state instead of retrying —
	 *  never a toast loop. Manual refresh (loadEmails) is the only way to
	 *  re-check; there is no push subscription in shared context (v1 pin). */
	accessRevoked = $state(false);
	/** A failed read and an empty, confirmed page have different UI states. */
	listIssue = $state<'offline' | 'failed' | 'folders' | 'more' | null>(null);
	#criteria = $derived(JSON.stringify(this.isScheduled
		? [this.accountOverride, this.view]
		: [this.accountOverride, this.view, this.tagFilter, this.rawSearch, this.focusTab, this.sortProperty, this.sortAsc]));
	#loadedCriteria = $state<string | null>(null);
	listConfirmed = $derived(this.#loadedCriteria === this.#criteria);

	// ── $derived projections ──
	counts: MailCounts = $derived(computeCounts(this.mailboxes));

	/** The `Other` pile tag's mailbox id (Focused/Other split, V078), or null when the
	 *  account has no Other tag. Derived from mailboxes the same way the page derives
	 *  mutedTagId (by system-tag name). */
	otherTagId = $derived(this.mailboxes.find((m) => m.name === 'Other')?.id ?? null);

	/** Unread count of the Other pile — drives the Other tab badge. Synced to the
	 *  client via the mailbox list, like every sidebar tag count. */
	otherUnread = $derived(this.mailboxes.find((m) => m.name === 'Other')?.unreadEmails ?? 0);

	selectedRole = $derived(
		this.mailboxes.find((m) => m.id === this.tagFilter && !isUserTag(m))?.role ??
			resolveViewMailbox(this.view, this.mailboxes)?.role ??
			null,
	);

	/** Some views are intrinsically flat (tag filter, All Mail, Scheduled). */
	flatForView = $derived(
		this.tagFilter !== null || this.view === 'all' || this.view === 'scheduled',
	);

	/** Effective list mode: flat when the view forces it OR the user chose Flat. */
	effectiveViewMode: 'flat' | 'threaded' = $derived(
		this.flatForView || this.viewMode === 'flat' ? 'flat' : 'threaded',
	);

	threadList: InboxThreadItem[] = $derived(
		this.effectiveViewMode === 'flat'
			? this.emails.map((e) => ({ id: e.id, emails: [e], expanded: true, muted: false }))
			: [...this.threads.entries()].map(([id, t]) => ({ id, ...t })).filter((t) => !t.muted),
	);

	// ── Sync / abort internals ──
	#abortController: AbortController | null = null;
	/** Optional hook the page wires so a WS reload can restore a deep link. */
	onAfterPushReload: (() => void) | null = null;
	/**
	 * #222: the primary account's Email state the displayed list reflects (the
	 * `state` of the list's own Email/get). null = unknown (offline/scheduled/
	 * shared views, an empty result, or nothing fetched yet). Reconnect resyncs
	 * from it. #225: it is taken ONLY from a reset (first-page / full) load,
	 * which re-reads the whole visible list; a load-more page never advances it,
	 * because the earlier pages were read at the older state and a change between
	 * the two reads would otherwise be marked as already reflected.
	 */
	#emailState: string | null = null;
	/**
	 * #225: the Mailbox state read at the start of the last reset load (null =
	 * unknown). Read before the list so it can only be older than what the list
	 * shows, never newer.
	 */
	#mailboxState: string | null = null;
	/** Bumped by every loadEmails() so an in-flight resync can tell it was superseded. */
	// Folder, pane and auxiliary reads share the workspace lifetime. List
	// pagination also has its own shorter-lived cancellation controller.
	#workspace = new AbortController();
	#login = mailLoginSignal();
	get workspaceSignal() { return this.#workspace.signal; }

	constructor() {
		this.#login.addEventListener('abort', this.#retire, { once: true });
	}

	#retire = () => {
		this.#accountOverride = null;
		this.#clearMailbox();
		this.#workspace.abort();
		this.quickSteps = [];
		this.quarantineCount = 0;
		this.readReceiptPolicy = 'ask';
		this.onAfterPushReload = null;
	};

	#loadGen = 0;
	#detailGen = 0;
	#threadGen = 0;
	#foldersGen = 0;
	#bundlesGen = 0;
	#pageAccount: string | null = null;
	#pageState: string | undefined;
	#pageTotal: number | undefined;
	#pageIds = new SvelteSet<string>();
	#refreshPrimary = false;

	#clearList(): void {
		this.#loadedCriteria = null;
		// The screen no longer shows the previously applied query once its rows
		// are cleared (reset load, mailbox switch, or All Mail scope withdrawal).
		this.appliedSearch = '';
		this.scheduledMap = {};
		this.#emailState = null;
		this.#mailboxState = null;
		this.#pageAccount = null;
		this.#pageState = undefined;
		this.#pageTotal = undefined;
		this.#pageIds.clear();
		this.emails = [];
		this.threads = new Map();
		this.totalEmails = 0;
		this.currentPosition = 0;
		this.hasMore = false;
		this.loadingMore = false;
	}

	#clearMailbox(): void {
		this.#cancelReads();
		this.#workspace = new AbortController();
		this.#clearList();
		this.resetSavedSearches();
		this.view = 'inbox';
		this.focusTab = 'focused';
		this.#refreshPrimary = false;
		this.mutating = new SvelteSet();
		this.applyingQuickStep = null;
		this.error = '';
		this.listIssue = null;
		this.rawSearch = '';
		this.tagFilter = null;
		this.selectedEmail = null;
		this.threadEmails = [];
		this.mailboxes = [];
		this.primaryFolders = null;
		this.mutedTagId = null;
		this.bundles = [];
	}

	/** Withdraw even a completed All Mail page when its scope goes away. */
	checkAllMailScope(primary: string | null, disconnected: boolean): void {
		if (this.view !== 'all' || this.accountOverride) return;
		if (!disconnected && primary && (!this.#pageAccount || this.#pageAccount === primary)) return;
		this.#loadGen++;
		this.#abortController?.abort();
		this.#clearList();
		this.selectedEmail = null;
		this.threadEmails = [];
		this.loading = false;
		this.listIssue = disconnected ? 'offline' : 'failed';
		this.#refreshPrimary = true;
	}

	/** Retire pending detail reads as well as the already rendered personal page. */
	withdrawInbox(): void {
		if (this.workspaceSignal.aborted || this.accountOverride || this.view !== 'inbox' || this.tagFilter) return;
		this.#cancelReads();
		this.#workspace = new AbortController();
		this.#clearList();
		this.listIssue = null;
		this.selectedEmail = null;
		this.threadEmails = [];
		this.bundles = [];
		this.error = '';
	}

	/**
	 * #225: true only when EVERY inbox data type the push names carries exactly
	 * the token the list already reflects. Any unknown or moved state (e.g. a
	 * Mailbox-only change) means the push is not yet reflected.
	 */
	#reflects(changes: PushChanges): boolean {
		const known: Record<(typeof INBOX_PUSH_TYPES)[number], string | null> = {
			Email: this.#emailState,
			Mailbox: this.#mailboxState,
		};
		let named = 0;
		for (const type of INBOX_PUSH_TYPES) {
			const token = changes[type];
			if (token === undefined) continue;
			named++;
			if (known[type] === null || known[type] !== token) return false;
		}
		return named > 0;
	}

	/** Mailbox state for the anchor; a failed read leaves it unknown (never fatal). */
	async #readMailboxState(signal?: AbortSignal, options?: MailReadOptions): Promise<string | null> {
		try {
			return (await mailboxState(options, signal)) || null;
		} catch {
			return null;
		}
	}

	// ── JMAP data flow ──
	async loadEmails(
		reset = true,
		syncExec?: { signal?: AbortSignal; fence?: { assertCommitAllowed(): void } },
	): Promise<void> {
		syncExec?.fence?.assertCommitAllowed();
		// A cancelled wakeup must not supersede the read that owns the loading flags.
		if (syncExec?.signal?.aborted) return;
		const account = this.accountOverride;
		const allMail = this.view === 'all';
		if (this.workspaceSignal.aborted || this.accessRevoked || ((allMail || this.isScheduled) && account)) return;
		if (this.isScheduled) {
			// EmailSubmission/query does not apply the message search or sort.
			this.rawSearch = '';
			this.appliedSearch = '';
		}
		if (this.listIssue === 'folders') return;
		const connected = () => this.online && !offline.effectiveOffline && !offline.needsUnlock;
		const primary = allMail ? onlineMailPrimary(get(jmapSession)) : null;
		if (allMail) {
			if (!connected() || !primary) {
				this.checkAllMailScope(primary, !connected());
				return;
			}
			if (!reset && (this.loading || this.loadingMore)) return;
			if (this.#pageAccount !== primary) reset = true;
		}
		if (!this.listConfirmed) reset = true;
		const login = captureMailLogin();
		const criteria = this.#criteria;
		const gen = ++this.#loadGen;
		const query = this.rawSearch.trim();
		this.#abortController?.abort();
		const controller = new AbortController();
		this.#abortController = controller;
		const signal = controller.signal;
		const ownsLoad = () => gen === this.#loadGen && login() && this.accountOverride === account;
		const current = () => ownsLoad() && !signal.aborted && !this.accessRevoked && criteria === this.#criteria &&
			(!allMail || (connected() && primary === onlineMailPrimary(get(jmapSession))));
		const onExternalAbort = () => controller.abort();
		syncExec?.signal?.addEventListener('abort', onExternalAbort, { once: true });
		this.error = '';
		this.listIssue = null;
		if (reset) {
			if (!this.listConfirmed) {
				this.selectedEmail = null;
				this.threadEmails = [];
			}
			this.#clearList();
			this.loading = true;
		} else {
			this.loadingMore = true;
		}

		const flags = this.beginFlagRead();
		try {
			if (allMail) this.#pageAccount = primary;
			if (allMail && this.#refreshPrimary) {
				const fresh = await loadSession({ fresh: true, stillCurrent: current, signal });
				if (!current()) return;
				if (onlineMailPrimary(fresh) !== primary) {
					this.listIssue = 'failed';
					return;
				}
				this.#refreshPrimary = false;
			}
			// Scheduled view: load via EmailSubmission APIs (B2)
			if (this.isScheduled) {
				this.#emailState = null;
				this.#mailboxState = null;
				const subResult = await emailSubmissionQuery(
					{},
					reset ? undefined : this.currentPosition,
					50,
					signal,
				);
				if (!current()) return;
				const subIds = subResult.ids;
				if (!Array.isArray(subIds) || subIds.some(id => typeof id !== 'string' || !id.trim()) ||
					new SvelteSet(subIds).size !== subIds.length) throw new Error('Invalid scheduled query');
				if (subIds.length > 0) {
					const submissions = await emailSubmissionGet(subIds, signal);
					if (!current()) return;
					if (!Array.isArray(submissions) || submissions.length !== subIds.length) {
						throw new Error('Invalid scheduled submissions');
					}
					const bySubmission = new SvelteMap<string, string>();
					const next = { ...this.scheduledMap };
					for (const sub of submissions) {
						if (!sub || typeof sub !== 'object' || Array.isArray(sub) || !('id' in sub) ||
							typeof sub.id !== 'string' || typeof sub.emailId !== 'string' || !sub.emailId.trim() ||
							(sub.sendAt != null && typeof sub.sendAt !== 'string')) throw new Error('Invalid scheduled submissions');
						bySubmission.set(sub.id, sub.emailId);
						if (sub.sendAt) next[sub.emailId] = sub.sendAt;
					}
					const ids = subIds.map(id => {
						const emailId = bySubmission.get(id);
						if (!emailId || this.#pageIds.has(emailId)) throw new Error('Invalid scheduled submissions');
						return emailId;
					});
					const remaining = new SvelteSet(ids);
					if (remaining.size !== ids.length) throw new Error('Invalid scheduled submissions');
					const rows = await emailGet(ids, undefined, signal);
					if (!current()) return;
					if (!Array.isArray(rows) || rows.length !== ids.length ||
						rows.some(row => !row || typeof row !== 'object' || !remaining.delete(row.id))) {
						throw new Error('Invalid scheduled messages');
					}
					const fetched = inQueryOrder(ids, rows);
					syncExec?.fence?.assertCommitAllowed();
					for (const id of ids) this.#pageIds.add(id);
					fetched.forEach(flags.apply);
					this.emails = reset ? fetched : [...this.emails, ...fetched];
					this.scheduledMap = next;
				} else if (reset) {
					this.emails = [];
				}
				this.currentPosition = (subResult.position ?? this.currentPosition) + subIds.length;
				this.totalEmails = subResult.total ?? 0;
				this.hasMore = subIds.length > 0 && this.currentPosition < this.totalEmails;
			} else if ((!this.online || offline.effectiveOffline) && !this.tagFilter && this.view === 'inbox' && !this.accountOverride) {
				// Only the unfiltered personal Inbox has local membership data.
				this.#emailState = null;
				this.#mailboxState = null;
				const offset = reset ? 0 : this.currentPosition;
				const rows = query ? await searchList(query, 50) : await loadList({ limit: 50, offset });
				const fetched = rows.map((r) => ({
					id: r.id,
					mailboxIds: {},
					receivedAt: new Date(r.receivedAt).toISOString(),
					subject: r.subject,
					from: r.from ? [{ email: r.from, name: r.from }] : undefined,
				} satisfies Email));
				if (!current()) return;
				syncExec?.fence?.assertCommitAllowed();
				this.emails = reset ? fetched : [...this.emails, ...fetched];
				// The list and reading pane use Svelte's proxies, not the raw rows.
				const first = this.emails.length - rows.length;
				rows.forEach((row, i) => this.#cachedInboxIds.set(this.emails[first + i], row.currentInboxId));
				this.currentPosition = (reset ? 0 : this.currentPosition) + fetched.length;
				this.totalEmails = this.currentPosition; // unknown offline; disable "load more"
				this.hasMore = false;
			} else {
				// Standard Email/query path (online)
				const searchFilter = parseSearch(this.rawSearch, this.mailboxes);
				const filter = computeListFilter({
					view: this.view,
					tagFilter: this.tagFilter,
					mailboxes: this.mailboxes,
					searchFilter,
					focusTab: this.focusTab,
				});
				const sort = [{ property: this.sortProperty, isAscending: this.sortAsc }];
				// #225: anchors come only from a reset load of the primary account.
				// The Mailbox state is requested before the list so the anchor can
				// only lag what the list shows (a lag costs one extra reload; a lead
				// would hide a change).
				const anchor = reset && !account;
				const guarded: MailReadOptions | undefined = allMail
					? { accountId: primary, errorPolicy: 'throw', stillCurrent: current }
					: undefined;
				const options = guarded ?? account;
				const offset = reset ? 0 : this.currentPosition;
				const mailboxStateRead = anchor ? this.#readMailboxState(signal, guarded) : null;
				const result = await emailQuery(filter, sort, 50, reset ? undefined : offset, signal, options);
				if (!current()) return;
				// Deleting an earlier row can skip an ID without any overlap.
				// Compare each available signal independently. All Mail requires both.
				const stateComparable = result.queryState !== undefined && this.#pageState !== undefined;
				const totalComparable = result.total !== undefined && this.#pageTotal !== undefined;
				const populationChanged =
					((allMail || totalComparable) && result.total !== this.#pageTotal) ||
					((allMail || stateComparable) && result.queryState !== this.#pageState);
				// A reset page must also yield unique rows without restarting again.
				const ids = [...new SvelteSet(result.ids)];
				const repeated = ids.length !== result.ids.length || ids.some(id => this.#pageIds.has(id));
				if (!reset && (populationChanged || repeated)) {
					// The positions now describe another population. Re-anchor once at
					// zero rather than splicing incompatible pages into a keyed list.
					return this.loadEmails(true, syncExec);
				}

				let fetched: Email[] = [];
				let emailState: string | null = null;
				if (ids.length > 0) {
					const got = await emailGetWithState(ids, undefined, signal, options);
					if (!current()) return;
					emailState = got.state || null;
					fetched = inQueryOrder(ids, got.list);
					if (searchFilter.text && fetched.length) {
						try {
							const snippets = await searchSnippetGet(filter, ids, account
								? { accountId: account, errorPolicy: 'throw', stillCurrent: current } : options, signal);
							if (!current()) return;
							const byId = new SvelteMap(snippets.map(s => [s.emailId, s] as const));
							fetched = fetched.map(email => {
								const snippet = byId.get(email.id);
								return snippet && !isCiphertext(email)
									? { ...email, searchSubject: snippet.subject, searchPreview: snippet.preview }
									: email;
							});
						} catch (error) {
							// Highlights are optional. A superseded page is not.
							if (!current()) return;
							if (account && sharedReadDenied(error)) throw error;
						}
					}
				}

				const mailboxAnchor = mailboxStateRead ? await mailboxStateRead : null;
				if (!current()) return;
				syncExec?.fence?.assertCommitAllowed();
				if (allMail && reset && result.ids.length && !fetched.length) {
					// A completely vanished page cannot support a visible empty count.
					this.listIssue = 'failed';
					return;
				}
				if (anchor) {
					this.#emailState = emailState;
					this.#mailboxState = mailboxAnchor;
				}
				if (result.queryState !== undefined) this.#pageState = result.queryState;
				if (result.total !== undefined) this.#pageTotal = result.total;
				for (const id of ids) this.#pageIds.add(id);
				fetched.forEach(flags.apply);
				this.emails = reset ? fetched : [...this.emails, ...fetched];
				// Query positions count consumed IDs, even if an individual
				// message disappeared before Email/get returned.
				this.currentPosition = (result.position ?? offset) + result.ids.length;
				this.totalEmails = this.#pageTotal ?? 0;
				this.hasMore = ids.length > 0 && this.currentPosition < this.totalEmails;
			}
			syncExec?.fence?.assertCommitAllowed();
			this.buildThreads();
			this.#loadedCriteria = criteria;
			if (reset && gen === this.#loadGen) this.appliedSearch = query;
		} catch (e) {
			if (!current() || (e as Error | null)?.name === 'SyncFenceAbortedError') return;
			if (allMail) {
				// A timeout of the active read can also be reported as AbortError.
				this.listIssue = reset ? 'failed' : 'more';
			} else if ((e as Error | null)?.name === 'AbortError') {
				return;
			} else if (account) {
				this.revokeSharedMailbox(account);
			} else {
				throw e;
			}
		} finally {
			flags.close();
			syncExec?.signal?.removeEventListener('abort', onExternalAbort);
			if (ownsLoad()) {
				this.loading = false;
				this.loadingMore = false;
			}
		}
	}

	buildThreads(): void {
		const map = new Map<string, InboxThread>();
		for (const email of this.emails) {
			const tid = email.threadId || email.id;
			if (!map.has(tid)) {
				const isMuted = this.mutedTagId ? email.mailboxIds?.[this.mutedTagId] || false : false;
				map.set(tid, { emails: [], expanded: false, muted: isMuted });
			}
			map.get(tid)!.emails.push(email);
		}
		for (const t of map.values()) {
			t.emails.sort(
				(a, b) => new Date(b.receivedAt!).getTime() - new Date(a.receivedAt!).getTime(),
			);
		}
		this.threads = map;
	}

	/**
	 * Load the full conversation of `email` into `threadEmails` (oldest→newest, with
	 * bodies) for the stacked message cards. Cross-folder + full-history via Thread/get.
	 * Guards against a race (a newer open supersedes this one) and falls back to the
	 * single message on any fetch error so the pane never breaks.
	 */
	async loadThread(email: Email, primaryId?: string): Promise<void> {
		const ticket = ++this.#threadGen;
		const detail = this.#detailGen;
		const threadId = email.threadId || email.id;
		const account = this.accountOverride;
		const login = captureMailLogin();
		const signal = this.workspaceSignal;
		if (signal.aborted) return;
		const stillCurrent = () => ticket === this.#threadGen && !signal.aborted && login() &&
			account === this.accountOverride && !this.accessRevoked && this.selectedEmail?.id === email.id &&
			(this.selectedEmail.threadId || this.selectedEmail.id) === threadId;
		const flags = this.beginFlagRead();
		try {
			const [thread] = await threadGet([threadId], account, signal);
			if (!stillCurrent()) return;
			if (thread?.id !== threadId || !Array.isArray(thread.emailIds) || !thread.emailIds.includes(email.id) ||
				thread.emailIds.some(id => typeof id !== 'string' || !id.trim())) {
				this.threadEmails = [this.selectedEmail ?? email];
				return;
			}
			const remaining = new SvelteSet(thread.emailIds);
			if (remaining.size !== thread.emailIds.length) {
				this.threadEmails = [this.selectedEmail ?? email];
				return;
			}
			const accountId = account ?? primaryId;
			const msgs = await emailGet(thread.emailIds, FULL_EMAIL_PROPS, signal,
				accountId ? { accountId, errorPolicy: 'throw', stillCurrent } : account);
			if (!stillCurrent()) return;
			// Consume each requested ID once so duplicate cards cannot share a key.
			if (!msgs.some(msg => msg.id === email.id) ||
				msgs.some(msg => !remaining.delete(msg.id) || (msg.threadId || msg.id) !== threadId)) {
				const fallback = this.selectedEmail ?? email;
				flags.apply(fallback);
				this.threadEmails = [fallback];
				return;
			}
			msgs.forEach(flags.apply);
			if (accountId && detail === this.#detailGen) this.#replyProjection = msgs.find(msg => msg.id === email.id);
			const newerDetail = detail !== this.#detailGen ? this.replyProjection : undefined;
			this.threadEmails = msgs
				.map(msg => newerDetail && msg.id === email.id ? newerDetail : msg)
				.sort((a, b) => new Date(a.receivedAt ?? 0).getTime() - new Date(b.receivedAt ?? 0).getTime());
		} catch (error) {
			if (!stillCurrent()) return;
			if (account && sharedReadDenied(error)) {
				this.revokeSharedMailbox(account);
				return;
			}
			const fallback = this.selectedEmail ?? email;
			flags.apply(fallback);
			this.threadEmails = [fallback];
		} finally {
			flags.close();
		}
	}

	/** Load the newsletter bundles (B5) when bundling is enabled for the user. */
	async loadBundles(bundlingEnabled: boolean): Promise<void> {
		const ticket = ++this.#bundlesGen;
		const signal = this.workspaceSignal;
		if (signal.aborted || this.accountOverride || !bundlingEnabled) {
			this.bundles = [];
			return;
		}
		const current = () => !signal.aborted && ticket === this.#bundlesGen;
		try {
			await loadSession({ signal });
			if (!current()) return;
			const result = await emailBundles(50, 0, signal);
			if (current()) this.bundles = result.bundles;
		} catch {
			if (current()) this.bundles = [];
		}
	}

	/** Refresh the mailbox list (e.g. after a count-affecting mutation). */
	async refreshMailboxes(): Promise<void> {
		const signal = this.workspaceSignal;
		if (signal.aborted || this.accessRevoked) return;
		const ticket = ++this.#foldersGen;
		const login = captureMailLogin();
		const account = this.accountOverride;
		const current = () => login() && account === this.accountOverride && ticket === this.#foldersGen;
		try {
			const mailboxes = await mailboxGet(undefined, account, signal);
			if (current()) {
				this.mailboxes = mailboxes;
				if (!account) this.primaryFolders = mailboxes;
			}
		} catch (e) {
			if (!current()) return;
			if (account) {
				this.revokeSharedMailbox(account);
				return;
			}
			throw e;
		}
	}

	// ── View / tag selection ──
	#reloadSelection(): void {
		const read = this.loadEmails();
		const ticket = this.#loadGen;
		void read.catch(() => {
			if (ticket === this.#loadGen) this.listIssue = 'failed';
		});
	}

	selectView(v: ViewId): void {
		if (this.accountOverride && (v === 'all' || v === 'scheduled')) return;
		this.view = v;
		this.tagFilter = null;
		this.selectedEmail = null;
		this.#reloadSelection();
	}

	selectTag(tagId: string): void {
		this.tagFilter = tagId;
		this.selectedEmail = null;
		this.#reloadSelection();
	}

	// ── Saved-search folders ──
	resetSavedSearches(): void {
		this.savedSearchGeneration++;
		this.savedSearchReadSeq++;
		this.confirmedSearches = null;
		this.savedSearches = [];
	}

	private personalSearchScope(current: () => boolean) {
		const owner = this.savedSearchGeneration;
		return () => !this.#login.aborted && owner === this.savedSearchGeneration && !this.accountOverride && current();
	}

	/** A failed read after a write preserves all confirmed changes, never a replay. */
	async loadSavedSearches(current: () => boolean = () => true): Promise<void> {
		const owner = this.personalSearchScope(current);
		if (!owner()) return;
		const request = ++this.savedSearchReadSeq;
		const live = () => request === this.savedSearchReadSeq && owner();
		try {
			const saved = await savedSearchList(live);
			if (live()) this.savedSearches = saved;
		} catch {
			if (live()) this.savedSearches = this.confirmedSearches ?? [];
		} finally {
			if (request === this.savedSearchReadSeq) this.confirmedSearches = null;
		}
	}

	/**
	 * Re-run a saved search: point the inbox at its raw query (searched across All
	 * Mail, no sidebar tag filter). The page then calls handleSearch()/loadEmails to
	 * re-run the whole parseSearch→loadEmails pipeline against the live index.
	 */
	selectSavedSearch(s: SavedSearch): void {
		if (this.accountOverride || this.accessRevoked) return;
		this.view = 'all';
		this.tagFilter = null;
		this.rawSearch = s.query;
	}

	async saveSearch(name: string, query = this.rawSearch, current: () => boolean = () => true): Promise<void> {
		if (this.isScheduled) return;
		const live = this.personalSearchScope(current);
		if (!live()) return;
		const created = await savedSearchSet(name, query, live);
		if (!live()) return;
		const rows = this.confirmedSearches ?? this.savedSearches;
		this.confirmedSearches = [...rows.filter((row) => row.id !== created.id), created];
		await this.loadSavedSearches(live);
	}

	async deleteSavedSearch(id: string, current: () => boolean = () => true): Promise<void> {
		const live = this.personalSearchScope(current);
		if (!live()) return;
		await savedSearchDelete(id, live);
		if (!live()) return;
		const rows = this.confirmedSearches ?? this.savedSearches;
		this.confirmedSearches = rows.filter((row) => row.id !== id);
		await this.loadSavedSearches(live);
	}

	/** Change the list sort property/direction, persist it, and re-query. The property
	 *  is bounded by the Select's options + the reducer's ORDER BY whitelist (ELSE default). */
	setSort(property: string, ascending: boolean): void {
		if (this.isScheduled) return;
		this.sortProperty = property;
		this.sortAsc = ascending;
		if (typeof localStorage !== 'undefined') {
			try {
				localStorage.setItem(SORT_STORAGE_KEY, JSON.stringify({ property, ascending }));
			} catch {
				/* ignore quota / private-mode write failures */
			}
		}
		this.selectedEmail = null;
		this.#reloadSelection();
	}

	/** Switch the Focused/Other tab and re-query (V078). No-op when already on `tab`. */
	setFocusTab(tab: 'focused' | 'other'): void {
		if (this.focusTab === tab) return;
		this.focusTab = tab;
		this.selectedEmail = null;
		this.#reloadSelection();
	}

	// ── SyncCoordinator push/reconnect handlers ──
	async #pushReload(
		syncExec?: { signal?: AbortSignal; fence?: { assertCommitAllowed(): void } },
	): Promise<void> {
		const expected = this.#loadGen + 1;
		await this.loadEmails(true, syncExec);
		syncExec?.fence?.assertCommitAllowed();
		if (syncExec?.signal?.aborted || this.#loadGen !== expected || !this.listConfirmed) return;
		this.onAfterPushReload?.();
	}

	/**
	 * SyncCoordinator wakeup entry point (#555): preserves `#reflects` + `#loadGen`
	 * stale-load fencing and shared-mailbox isolation.
	 */
	async handleSyncWakeup(
		changes?: PushChanges,
		syncExec?: { signal?: AbortSignal; fence?: { assertCommitAllowed(): void } },
	): Promise<void> {
		if (this.accountOverride) return;
		if (changes && this.#reflects(changes)) return;
		await this.#pushReload(syncExec);
	}

	/** SyncCoordinator reconnect entry point (#555). */
	async resyncFromReconnect(
		syncExec?: { signal?: AbortSignal; fence?: { assertCommitAllowed(): void } },
	): Promise<void> {
		await this.#resyncAfterReconnect(syncExec);
	}

	/**
	 * Shared-mailbox `scope_revoked` eviction (#555): evicts ONLY InboxStore
	 * in-memory state and sets `accessRevoked = true` — NEVER touches native
	 * SQLCipher `db.wipe('mail')` because shared mailboxes are online-only.
	 */
	revokeSharedMailbox(mailboxId?: string): void {
		if (mailboxId !== undefined && this.accountOverride !== mailboxId) return;
		this.#clearMailbox();
		this.accessRevoked = true;
	}

	/**
	 * #222: StateChanges pushed while the socket was down are lost, so after a
	 * reconnect ask the server what changed since the list's last known Email
	 * state. Nothing changed → no fetch. Something changed → reload the list (a
	 * filtered/sorted view can gain or lose rows on any change, so the list is
	 * re-queried rather than patched). cannotCalculateChanges (pruned or unknown
	 * state) → the same reload as the fallback. Other errors are left to the next
	 * push rather than turned into a blanket reload. #225: the Mailbox state is
	 * re-read alongside, so a Mailbox-only change made while disconnected (or an
	 * unknown Mailbox anchor) also reloads.
	 */
	async #resyncAfterReconnect(
		syncExec?: { signal?: AbortSignal; fence?: { assertCommitAllowed(): void } },
	): Promise<void> {
		if (this.accountOverride) return;
		syncExec?.fence?.assertCommitAllowed();
		const since = this.#emailState;
		const mailboxSince = this.#mailboxState;
		const gen = this.#loadGen;
		if (since === null) {
			// No anchor to diff from is the client-side cannotCalculateChanges.
			await this.#pushReload(syncExec);
			return;
		}
		const mailboxNow = this.#readMailboxState(syncExec?.signal);
		let changed: boolean;
		try {
			const r = await emailChanges(since, RESYNC_MAX_CHANGES, syncExec?.signal);
			changed =
				r.newState !== since ||
				r.hasMoreChanges ||
				r.created.length + r.updated.length + r.destroyed.length > 0;
		} catch (e) {
			if (!isJmapMethodError(e, 'cannotCalculateChanges')) {
				console.error('InboxStore reconnect resync failed', e);
				return;
			}
			changed = true;
		}
		const mb = await mailboxNow;
		syncExec?.fence?.assertCommitAllowed();
		if (mailboxSince === null || mb === null || mb !== mailboxSince) changed = true;
		// A load that started meanwhile (push, navigation) already re-read the list.
		if (!changed || gen !== this.#loadGen || this.accountOverride) return;
		await this.#pushReload(syncExec);
	}

	teardown(): void {
		this.#login.removeEventListener('abort', this.#retire);
		this.#retire();
	}

	#cancelReads(): void {
		this.#workspace.abort();
		this.#loadGen++;
		this.#foldersGen++;
		this.#abortController?.abort();
		this.#abortController = null;
		this.loading = false;
		this.loadingMore = false;
	}
}
