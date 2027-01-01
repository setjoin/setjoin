<svelte:options runes={true} />

<script lang="ts">
	import { onMount, onDestroy, getContext, untrack } from 'svelte';
	import { SvelteMap, SvelteSet } from 'svelte/reactivity';
	import { goto, replaceState } from '$app/navigation';
	import { page } from '$app/stores';
	import { user } from '$lib/stores/auth';
	import { discoveryRevision, jmapSession } from '$lib/stores/session';
	import { composeStore, MAX_COMPOSE_SESSIONS } from '$lib/stores/compose';
	import {
		loadSession,
		emailGet,
		FULL_EMAIL_PROPS,
		getDelegatedAccounts,
		isJmapMethodError,
	} from '$lib/jmap/client';
	import type { DelegatedAccount } from '$lib/jmap/client';
	import type { ComposeOpts } from '$lib/stores/compose';
	import { createTask } from '$lib/stores/tasks';
	import { isOnline, onNetworkChange } from '$lib/offline/network';
	import { logger } from '$lib/logger';
	import { selectionFromUrl, resolveViewMailbox, taskFromEmail, replyRecipients, replyAllRecipients, forwardPrefill, resendPrefill } from '$lib/stores/inboxModel';
	import { isCiphertext } from '$lib/mail/protectedMail';
	import { blocks, composeSource, messagePolicy, threadWithListSensitivity, withKnownSensitivity, withReplySensitivity } from '$lib/mail/sensitivity';
	import { InboxStore } from '$lib/stores/inboxStore.svelte';
	import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
	import { createInboxSyncAdapter } from '$lib/sync/webmail/adapters/jmapOnline';
	import { vipSenders } from '$lib/stores/vipSenders.svelte';
	import { captureMailLogin, mailLoginGeneration, mailLoginSignal, onlineMailPrimary, personalLease } from '$lib/offline/personalSession';
	import { MailWriteIssue, type Current, type ReplyOutcome } from '$lib/stores/mailWrite';
	import { EmailActionStore, sharedWriteDenied, TrashReviewError, type TrashReviewReason, type Snapshot, type EmailAction, type DispatchResult } from '$lib/stores/emailActionStore.svelte';
	import { listQuickSteps } from '$lib/jmap/quicksteps';
	import { parseError } from '$lib/errors';
	import { httpRequest, typedFetch } from '$lib/http';
	import { tagChangeConfirmed, type TagChange } from './tagReceipt';
	import { isSystemLocation, tomorrowMorning } from '$lib/stores/tagHelpers';
	import { registerShortcut, EMAIL_SHORTCUTS } from '$lib/hooks/useKeyboard.svelte';
	import { consumePendingPushAction } from '$lib/native/pushAction.svelte';
	import { markProductInteractive, markProductReady } from '$lib/performance/marks';
	import { Input, IconButton, Button, Dialog, Drawer, Tabs, Badge, Select, Toast, showToast, EmptyState } from '$lib/components/ui';
	import { formatNumber, t, locale } from '$lib/i18n';
	import Icon from '$lib/components/Icon.svelte';
	import SearchIntentRail from '$lib/components/mail/SearchIntentRail.svelte';
	import { mailIdentity } from '$lib/mail/identity';
	import { buildSearchIntentPreview, tokenizeSearch } from '$lib/search/searchIntent';
	import { parseSearch, type SearchFilter } from '$lib/stores/searchQuery';
	import OfflineStatus from '$lib/components/OfflineStatus.svelte';
	import BiometricUnlock from '$lib/components/BiometricUnlock.svelte';
	import { rememberInbox } from '$lib/offline/readpath';
	import { offline } from '$lib/offline/state.svelte';
	import { installIdleRelock, lockMail } from '$lib/offline/biometric';
	import MailSidebar, { SHARED_VIEW_IDS, VIEWS, tagLabel, viewLabel } from '$lib/components/mail/MailSidebar.svelte';
	import ResponsiveComposeAction from '$lib/components/mail/ResponsiveComposeAction.svelte';
	import type { ViewId } from '$lib/components/mail/MailSidebar.svelte';
	import MessageList, { type MessageListActions } from '$lib/components/mail/MessageList.svelte';
	import ReadingPane, { type ReadingPaneActions } from '$lib/components/mail/ReadingPane.svelte';
	import ErrorFallback from '$lib/components/ErrorFallback.svelte';
	import NewsletterBundle from '$lib/components/NewsletterBundle.svelte';
	import NudgeBanner from '$lib/components/NudgeBanner.svelte';
	import type { EmailNudge } from '$lib/types/jmap';
	import type { FollowUpSelection } from '$lib/components/FollowUpPicker.svelte';
	import type { Email, SavedSearch } from '$lib/types/jmap';
	import { mailWorkGet, mailWorkMatchesFilter, type MailWorkFilter, type MailWorkItem } from '$lib/mail/mailWork';
	import {
		TOUR_HOST_CONTEXT,
		type TourHostContext,
	} from '$lib/onboarding/host';

	// ── Stores ──
	// InboxStore owns the list, view and reading-pane state. Its registered
	// SyncCoordinator adapter handles push wakeups, reconnects and revocations.
	// EmailActionStore owns the ~13 reading-pane / message-list JMAP mutations
	// behind a typed dispatch()→Snapshot seam. The page keeps only the toast/undo
	// copy + the compose hand-offs + the DOM glue.
	const store = new InboxStore();
	const mountedLogin = captureMailLogin();
	// Discovery and the initial mailbox read precede the first query. Do
	// not present a genuine empty result before that query has completed.
	let initialLoad = $state(true);
	const actionStore = new EmailActionStore(store);
	const tourHost = getContext<TourHostContext>(TOUR_HOST_CONTEXT);
	tourHost?.setInboxReadiness('loading');

	// ── #13 shared-mailbox use-surface ──────────────────────────────────────
	// Workspace = /inbox?mbx=<delegated mailbox id>. sharedAccounts is the ONE
	// identity enumeration (session accounts, from getDelegatedAccounts) that
	// backs the sidebar's SHARED MAILBOXES section, the context-guard header/
	// info-strip, and (in ComposeScreen) the From Select.
	let sharedAccounts = $state<DelegatedAccount[]>([]);
	let mbxParam = $derived($page?.url?.searchParams?.get('mbx') || null);
	const folderParam = $derived($page?.url?.searchParams?.get('folder'));
	let currentShared = $derived(mbxParam ? sharedAccounts.find((a) => a.id === mbxParam) ?? null : null);
	/** True whenever the URL carries ?mbx=, even before sharedAccounts resolves
	 *  (the read path must not wait — accountOverride is set immediately). */
	let inSharedContext = $derived(!!mbxParam);
	const localInbox = $derived(!inSharedContext && !store.accountOverride && store.view === 'inbox' &&
		!store.tagFilter && (!store.online || offline.effectiveOffline));
	const cacheUnavailable = $derived(localInbox && (!offline.controlsActive ||
		offline.lockState !== 'unlocked' || !$personalLease?.isCurrent()));
	const sharedScope = $derived(mailIdentity('shared', mbxParam ?? '', currentShared?.name ?? ''));
	let sharedGrants = $derived(currentShared?.grants ?? []);
	// Full access allows organizing mail and composing drafts. Sending is separate.
	const sharedCanSend = $derived(!inSharedContext || sharedGrants.includes('send_as') || sharedGrants.includes('send_on_behalf'));
	const sharedCanMutate = $derived(!inSharedContext || sharedGrants.includes('full_access'));
	const sharedReadOnly = $derived(!sharedCanSend && !sharedCanMutate);
	let sharedPermissionLabel = $derived.by(() => {
		if (!inSharedContext) return '';
		const labels = [];
		if (sharedCanMutate) labels.push(t('inbox.shared.perm_full'));
		if (sharedGrants.includes('send_as')) labels.push(t('inbox.shared.perm_send_as'));
		if (sharedGrants.includes('send_on_behalf')) labels.push(t('inbox.shared.perm_send_on_behalf'));
		return labels.join(' · ') || t('inbox.shared.perm_read');
	});

	// ── Shared-context mutate gate (S20 hardening) ──
	// The server's gateMutate class 403s every Email/set under a delegate
	// without full_access, and EmailActionStore maps ANY denied shared-context
	// call to the full-pane "access removed" state — so a healthy send-grant
	// delegate firing a one-click mutation got a false "access removed". Gate
	// at the source instead: every Email/set-class page mutation is refused
	// (with the context's permission label as feedback) unless the current
	// context can mutate. Personal contexts always pass.
	function guardMutate(): boolean {
		if (sharedCanMutate && !store.accessRevoked && store.accountOverride === mbxParam) return true;
		store.error = t('inbox.shared.perm_read');
		return false;
	}
	let mailWorkFilter = $state<MailWorkFilter>('all');
	let mailWorkByThread = $state<Record<string, MailWorkItem>>({});
	let mailWorkLoadEpoch = 0;
	let visibleThreadList = $derived.by(() => {
		if (!inSharedContext || mailWorkFilter === 'all') return store.threadList;
		const selfId = $user?.userId == null ? null : String($user.userId);
		return store.threadList.filter((thread) => mailWorkMatchesFilter(mailWorkByThread[thread.id], mailWorkFilter, selfId));
	});
	const memberMailbox = $derived($user?.hasMailbox && $user.accountType !== 'guest' && !$jmapSession?.isGuest);
	let compactViews = $state(false);

	$effect(() => {
		if (store.view !== 'all' || inSharedContext) return;
		const primary = onlineMailPrimary($jmapSession);
		const disconnected = !store.online || offline.effectiveOffline || offline.needsUnlock;
		untrack(() => store.checkAllMailScope(primary, disconnected));
	});

	let compactInbox = $state(false);
	let folderDrawerOpen = $state(false);
	let selectedSearch = $state<string | null>(null);
	const activeSaved = $derived(!inSharedContext && store.view === 'all' && !store.tagFilter
		? store.savedSearches.find((search) => search.id === selectedSearch && search.query === store.rawSearch)
		: undefined);
	const activeTag = $derived(store.mailboxes.find((mailbox) => mailbox.id === store.tagFilter));
	const currentFolderName = $derived(activeSaved?.name ?? (activeTag ? tagLabel(activeTag.name) : t('inbox.view.' + store.view)));
	let searchInputWrap = $state<HTMLDivElement>();
	let workFiltersRow = $state<HTMLDivElement>();
	const searchId = $props.id();

	function clearSearchFilter() {
		selectedSearch = null;
		store.rawSearch = '';
		handleSearch();
		searchInputWrap?.querySelector('input')?.focus();
	}

	function clearWorkFilter() {
		mailWorkFilter = 'all';
		workFiltersRow?.querySelector('button')?.focus();
	}

	const emptyList = $derived.by(() => {
		if (localInbox) return { title: t('inbox.list.local_empty') };
		if (inSharedContext && mailWorkFilter !== 'all' && store.threadList.length) {
			return { title: t('inbox.list.work'), action: { label: t('inbox.list.clear_work'), run: clearWorkFilter } };
		}
		if (store.appliedSearch) {
			return { title: t('inbox.list.search'), action: { label: t('inbox.list.clear_search'), run: clearSearchFilter } };
		}
		// #924: All Mail has no inbox-zero copy; a confirmed empty page reads No messages found.
		if (store.view === 'all') return { title: t('inbox.no_results') };
		if (!store.tagFilter && store.view === 'drafts') return { title: t('inbox.list.drafts') };
		if (!store.tagFilter && store.view === 'inbox' && (!showFocusTabs || store.focusTab === 'focused')) {
			return { title: t('inbox.list.inbox') };
		}
		return { title: t('inbox.list.empty') };
	});

	function closeFolderDrawer() {
		folderDrawerOpen = false;
	}

	function leaveFilters() {
		closeFolderDrawer();
		selectedSearch = null;
		store.rawSearch = '';
		mailWorkFilter = 'all';
	}

	function selectShared(id: string) {
		closeFolderDrawer();
		goto('/inbox?mbx=' + encodeURIComponent(id));
	}


	// Folder and sort changes also reload the list directly through the store.
	const workListKey = $derived(mbxParam && store.accountOverride === mbxParam &&
		!store.loading && store.listConfirmed && (!store.listIssue || store.listIssue === 'more') && !store.accessRevoked
		? JSON.stringify([mbxParam, store.threadList.map(thread => thread.id)]) : null);
	$effect(() => {
		const key = workListKey;
		if (key !== null) untrack(() => { void loadMailWorkList(key); });
	});

	async function loadMailWorkList(key: string): Promise<void> {
		const epoch = ++mailWorkLoadEpoch;
		const accountId = mbxParam;
		if (!accountId) return;
		const signal = store.workspaceSignal;
		const current = () => mountedLogin() && !signal.aborted && !store.accessRevoked &&
			epoch === mailWorkLoadEpoch && key === workListKey && accountId === mbxParam && accountId === store.accountOverride;
		if (!current()) return;
		const ids = store.threadList.map((thread) => thread.id);
		const items: MailWorkItem[] = [];
		const batchSize = 256;
		try {
			for (let offset = 0; offset < ids.length; offset += batchSize) {
				const projection = await mailWorkGet(accountId, ids.slice(offset, offset + batchSize));
				if (!current()) return;
				items.push(...projection.list);
			}
			mailWorkByThread = Object.fromEntries(items.map((item) => [item.threadId, item]));
		} catch {
			if (current()) mailWorkByThread = {};
		}
	}

	/** Build an `/inbox` URL carrying `t` (a deep-linked thread) when given, and
	 *  ALWAYS re-attaching the current `?mbx=` (bug found finishing #13: `goto`
	 *  replaces the whole query string, not just `t` — a bare `goto('/inbox?t=…')`
	 *  from inside the shared-mailbox workspace silently dropped `mbx`, which the
	 *  `$effect` below reads as "back to my mail" and kicked the reading pane's
	 *  own fetches onto the caller's personal account mid-open). Only the
	 *  explicit `backToMyMail()` action may drop `mbx` on purpose. */
	function inboxUrl(t?: string): string {
		const params = new URLSearchParams();
		if (t) params.set('t', t);
		if (mbxParam) params.set('mbx', mbxParam);
		const qs = params.toString();
		return qs ? `/inbox?${qs}` : '/inbox';
	}

	/** Load the delegated-account list (sidebar + context guard + From Select). */
	async function loadSharedAccounts(discovery: Awaited<ReturnType<typeof loadSession>>) {
		try {
			const accounts = await getDelegatedAccounts(discovery);
			if (mountedLogin()) sharedAccounts = accounts;
		} catch {
			if (mountedLogin()) sharedAccounts = [];
		}
	}

	let workspaceEpoch = 0;
	let paneEpoch = 0;

	function workspace(send = false) {
		const login = captureMailLogin();
		const epoch = workspaceEpoch;
		const account = store.accountOverride;
		const grants = sharedGrants.join(',');
		return () => login() && epoch === workspaceEpoch && !store.accessRevoked &&
			account === store.accountOverride && account === mbxParam &&
			(account === null || (currentShared?.id === account && grants === sharedGrants.join(',') &&
				(send ? sharedCanSend : sharedCanMutate)));
	}

	function routeCurrent() {
		const login = captureMailLogin();
		const epoch = workspaceEpoch;
		return () => login() && epoch === workspaceEpoch;
	}

	/** Switch the store's accountOverride + reload for a context change (initial
	 *  mount, a sidebar shared-mailbox click, or "back to my mail"). Views outside
	 *  the shared 4 (Inbox/Drafts/Sent/Trash) collapse to Inbox — the personal-only
	 *  views (Tags/Saved searches/Snoozed/Scheduled/Archive/All Mail) don't exist
	 *  in shared context. */
	async function switchContext(mbx: string | null) {
		if (!mountedLogin()) return;
		foldersReady = false;
		workspaceEpoch++;
		mailWorkLoadEpoch++;
		mailWorkByThread = {};
		const route = routeCurrent();
		const attempt = readEpoch;
		const current = () => attempt === readEpoch && route() && store.accountOverride === mbx && mbxParam === mbx;
		const initialPane = ++paneEpoch;
		pendingSavedDeletes.clear();
		store.resetSavedSearches();
		leaveFilters();
		resetSearchDraft();
		store.applyingQuickStep = null;
		store.mutating = new SvelteSet<string>();
		store.accountOverride = mbx;
		store.accessRevoked = false;
		store.selectedEmail = null;
		store.threadEmails = [];
		store.tagFilter = null;
		if (mbx && !SHARED_VIEW_IDS.includes(store.view)) store.view = 'inbox';
		// MUST resolve before loadEmails(): computeListFilter maps the view (e.g.
		// 'inbox') to a mailbox id via store.mailboxes — racing the two left
		// loadEmails reading the STALE (pre-switch) mailbox list, so the very
		// first shared-context load filtered by the caller's OWN inbox mailbox
		// id (invalid under the new accountId) and read as a denied/empty load.
		store.listIssue = null;
		store.loading = true;
		try {
			await store.refreshMailboxes();
			if (!current() || store.accessRevoked) return;
			store.mutedTagId = store.mailboxes.find((m) => m.name === 'Muted')?.id || null;
			// A newer command may have arrived during discovery or a retry.
			// Set the destination before issuing this workspace's first query.
			foldersReady = true;
			const view = consumeFolderParam();
			if (view) {
				leaveFilters();
				store.tagFilter = null;
				store.view = view;
			}
			if (!mbx) {
				void loadBundles();
				const savedSearchCurrent = () => current() && !store.accessRevoked && !store.accountOverride && mbxParam === null;
				if (savedSearchCurrent()) void store.loadSavedSearches(savedSearchCurrent);
			}
			await loadEmails();
			if (current() && initialPane === paneEpoch && !store.accessRevoked && store.listConfirmed) restoreDeepLink();
		} catch {
			if (!current()) return;
			foldersReady = false;
			store.loading = false;
			store.listIssue = 'folders';
		}
	}

	// Only an account change requires fresh folders. The mounted palette
	// follows exactly the same filter and selection path as the sidebar.
	let mbxInitialized = false;
	let foldersReady = $state(false);
	const listReady = $derived(localInbox || (foldersReady && store.accountOverride === mbxParam));
	$effect(() => {
		const mbx = mbxParam;
		const folder = folderParam;
		untrack(() => {
			if (!mbxInitialized || !mountedLogin()) return;
			if (mbx !== store.accountOverride) {
				initialLoad = false;
				void switchContext(mbx);
			} else if (folder && foldersReady && !store.accessRevoked) {
				const view = consumeFolderParam();
				if (view) selectView(view);
			}
		});
	});

	// Wave 2.8 (#555): attach the active mailbox scope (personal or shared ?mbx=)
	// to the shared SyncCoordinator for SyncWakeup + shared-mailbox scope_revoked.
	$effect(() => {
		const mailboxScopeId = mbxParam ?? 'primary';
		const isSharedMailbox = mbxParam !== null;
		const coord = getWebmailSyncCoordinator('member');
		return coord.register(
			createInboxSyncAdapter({
				store,
				mailboxScopeId,
				isSharedMailbox,
			}),
		);
	});

	const selectedSource = $derived(store.selectedEmail && composeSource(store.selectedEmail.id, store));
	const selectedPolicy = $derived(selectedSource && messagePolicy(selectedSource));
	const readingRole = $derived.by(() => {
		if (!store.appliedSearch && !store.tagFilter) return store.selectedRole;
		const email = store.selectedEmail;
		if (!email) return null;
		const locations = store.mailboxes.filter(
			(mailbox) => email.mailboxIds?.[mailbox.id] === true && isSystemLocation(mailbox),
		);
		return locations.length === 1 ? locations[0]?.role ?? null : null;
	});

	// The SINGLE compose-open gate: every compose entry point (Compose button,
	// reply/reply-all/forward/resend/schedule-reply/vote, the 'c'/'r'/'a'/'f'
	// keyboard shortcuts) routes through this function, so the read-only DANGER
	// STATE (compose/reply/forward disabled) is enforced once here rather than
	// re-checked at every call site (and covers the keyboard shortcuts, which
	// bypass a merely-disabled toolbar button).
	function openComposeInContext(opts: ComposeOpts = {}, projection?: Email) {
		if (!mountedLogin() || !memberMailbox || store.accessRevoked || sharedReadOnly || store.accountOverride !== mbxParam) return null;
		const known = opts.replyTo ? composeSource(opts.replyTo, store) : undefined;
		const source = projection ? withKnownSensitivity(projection, known) : known;
		if (source && isCiphertext(source)) {
			showToast(t('protection.reply'));
			return null;
		}
		opts = withReplySensitivity(opts, { selectedEmail: source ?? null, threadEmails: store.threadEmails, emails: store.emails });
		// Multi-compose cap (QoL #18): open() returns null when 3 windows are already
		// open — toast and ask the user to close one rather than silently no-op.
		const id =
			inSharedContext && currentShared
				? composeStore.open({ accountId: currentShared.id, from: currentShared.name, ...opts })
				: composeStore.open(opts);
		if (id === null) {
			showToast(t('compose.cap_reached', { n: String(MAX_COMPOSE_SESSIONS) }));
		}
		return id;
	}

	function backToMyMail() {
		leaveFilters();
		goto('/inbox', { replaceState: false, keepFocus: true, noScroll: true });
	}

	interface NewsletterSender {
		id: string;
		fromName: string;
		fromAddr: string;
		subject: string;
		count: number;
	}

	// ── Page-local derived (bundles) ──
	// Per-message body render (sanitization + remote-image blocking + mono) now lives
	// in MessageCard — each card of the conversation-view stack owns its own state.

	// loadEmails surfaces store errors onto the page error banner (the store
	// rethrows non-abort failures so the page owns the user-facing message).
	async function loadEmails(reset = true) {
		if (cacheUnavailable || !listReady) return;
		const epoch = workspaceEpoch;
		const login = captureMailLogin();
		const current = () => login() && epoch === workspaceEpoch && !store.accessRevoked;
		if (reset) tourHost?.setInboxReadiness('loading');
		try {
			await store.loadEmails(reset);
			if (!current() || store.listIssue || !store.listConfirmed) return;
			if (current() && reset && store.listConfirmed) {
				tourHost?.setInboxReadiness(store.emails.length > 0 ? 'loaded-populated' : 'loaded-empty');
				markProductReady('inbox-list-visible');
				markProductInteractive('inbox-interactive');
			}
		} catch (e) {
			if (current() && localInbox) {
				store.withdrawInbox();
				store.listIssue = 'failed';
			} else if (current()) store.error = parseError(e).message;
		}
	}

	/** Retry a failed list read/folder load; a confirmed retry restores ?t= like
	 *  a first load or a WS reload does. */
	async function retryList(reset = true) {
		if (!mbxInitialized && !localInbox) {
			if (!initialLoad && mountedLogin()) await startInbox();
			return;
		}
		if (store.listIssue === 'folders') return switchContext(mbxParam);
		const current = routeCurrent();
		const epoch = paneEpoch;
		await loadEmails(reset);
		if (current() && epoch === paneEpoch && reset && !store.accessRevoked && !store.listIssue && store.listConfirmed) restoreDeepLink();
	}

	async function loadQuarantineCount() {
		try {
			const data = await typedFetch<{ count?: number }>('/api/quarantine/count', {
				signal: mailLoginSignal(), stillCurrent: mountedLogin, loginRedirect: null
			});
			if (mountedLogin()) store.quarantineCount = data.count || 0;
		} catch { /* quarantine endpoint may not be available */ }
	}

	// Load the effective read-receipt policy (the global notification-prefs row).
	async function loadReadReceiptPolicy() {
		try {
			const data = await typedFetch<{
				preferences?: Array<{ device_fingerprint?: string; read_receipt_policy?: string }>;
			}>('/api/user/notification-preferences', {
				signal: mailLoginSignal(), stillCurrent: mountedLogin, loginRedirect: null
			});
			if (!mountedLogin()) return;
			const global = (data.preferences ?? []).find(
				(p) => !p.device_fingerprint,
			);
			const p = global?.read_receipt_policy;
			if (p === 'ask' || p === 'always' || p === 'never') store.readReceiptPolicy = p;
		} catch { /* prefs endpoint may not be available — default 'ask' (privacy-safe) */ }
	}

	// Relay the recipient's read-receipt consent to the server. The reducer is the hard
	// privacy gate: 'never' suppresses regardless of consent, 'ask' needs consent=true.
	function readReceiptAction() {
		const messageId = store.selectedEmail?.id;
		const owner = workspace(true);
		const signal = store.workspaceSignal;
		const current = () => mountedLogin() && owner() && sharedCanMutate && !signal.aborted;
		return async (consent: boolean) => {
			if (!messageId || !current() || store.selectedEmail?.id !== messageId) return;
			try {
				await httpRequest('/auth/me/read-receipt', {
					method: 'POST', signal, stillCurrent: current,
					headers: { 'Content-Type': 'application/json' },
					body: JSON.stringify({ messageId, consent }),
				});
			} catch (e) {
				if (current()) logger.error('inbox: read-receipt send failed', e);
			}
		};
	}

	// ── View / tag selection ──
	function selectView(v: ViewId) {
		if (!listReady) return;
		// An explicit destination replaces the previous query (#947): keeping an old
		// `in:` scope would silently override the chosen view (and hide Trash's
		// /recover link). Searches typed while in All Mail still keep its scope
		// because they stay in the same view.
		leaveFilters();
		resetListSelection();
		store.selectView(v);
		if (v === 'inbox') loadBundles();
	}

	function selectTag(tagId: string) {
		if (!listReady) return;
		// Choosing a label is an explicit range choice; an old `in:` search must not
		// override it. Typing a label (or text/date) from the All Mail search box
		// keeps All Mail's scope.
		leaveFilters();
		resetListSelection();
		if (store.view === 'trash' || store.isScheduled) store.view = 'all';
		store.selectTag(tagId);
	}

	// ── Email selection + deep links ──
	// ── B5 Newsletter bundles ──
	// #13: bundles/Focused-Other are personal-only features — hidden in shared context.
	const unfiltered = $derived(!store.tagFilter && !store.rawSearch && !store.appliedSearch);
	const plainInbox = $derived(!inSharedContext && store.view === 'inbox' && unfiltered);
	let showBundles = $derived(!localInbox && plainInbox);

	// #13 nudges: personal Inbox only (no tag/search) — the same personal-context gate as bundles.
	let showNudges = $derived(!localInbox && plainInbox);

	// Focused/Other split tabs (V078): plain Inbox view only (no tag/search), and only
	// once the account actually has an Other tag (absent on e.g. journal mailboxes).
	let showFocusTabs = $derived(plainInbox && !!store.otherTagId);

	let newsletterSenders = $derived(
		store.bundles.map(
			(b): NewsletterSender => ({
				id: b.latestEmailId,
				fromName: b.listId,
				fromAddr: b.listId,
				subject: b.latestSubject ?? '',
				count: b.count,
			}),
		),
	);

	function loadBundles() {
		return store.loadBundles(true);
	}

	async function handleUnsubscribe(detail: { senderAddr: string }) {
		const bundle = store.bundles.find((b) => b.listId === detail.senderAddr);
		const owner = workspace();
		const signal = store.workspaceSignal;
		const current = () => mountedLogin() && owner() && !signal.aborted;
		if (!bundle || !showBundles || !current()) return;
		try {
			await httpRequest(`/api/messages/${bundle.latestEmailId}/unsubscribe`, {
				method: 'POST', signal, stillCurrent: current,
			});
			if (!current()) return;
			showToast(`Unsubscribed from ${detail.senderAddr}`);
			await loadBundles();
		} catch {
			if (current()) showToast('Failed to unsubscribe. Try again from the email detail.');
		}
	}

	let bundleEpoch = 0;

	async function handleBundleSelect(messageId: string) {
		const signal = store.workspaceSignal;
		const route = routeCurrent();
		const pane = paneEpoch;
		const request = ++bundleEpoch;
		const current = () => route() && !signal.aborted && showBundles && pane === paneEpoch && request === bundleEpoch;
		if (!current() || !accountIdVal) return;
		// Try the in-memory emails first (fast path).
		let email = store.emails.find((e) => e.id === messageId);
		if (!email) {
			// The bundle's latestEmailId may not be in the current page;
			// fetch it explicitly so the click does not silently fail.
			try {
				const fetched = await emailGet([messageId], undefined, signal, {
					accountId: accountIdVal, errorPolicy: 'throw', stillCurrent: current,
				});
				if (!current()) return;
				if (fetched.length === 1 && fetched[0]?.id === messageId) email = fetched[0];
			} catch {
				if (!current()) return;
			}
		}
		if (email) await openEmail(email);
		else showToast('Could not open this newsletter email.');
	}

	let detailRead: { epoch: number; read: Promise<void> } | undefined;

	function inTrash(email: Email) {
		return (!store.appliedSearch && store.view === 'trash') || store.mailboxes.some(
			(mailbox) => mailbox.role === 'trash' && isSystemLocation(mailbox) && email.mailboxIds?.[mailbox.id] === true,
		);
	}

	async function openEmail(email: Email) {
		if (cacheUnavailable || !mountedLogin() || store.accessRevoked || store.accountOverride !== mbxParam) return;
		bundleEpoch++;
		// A search or tag can override the sidebar view. Check the row itself.
		const isDraft = email.keywords?.['$draft'] === true || store.mailboxes.some(
			(mailbox) => mailbox.role === 'drafts' && isSystemLocation(mailbox) && email.mailboxIds?.[mailbox.id] === true,
		);
		if (isDraft && sharedCanMutate && !localInbox && !store.isScheduled && !inTrash(email)) {
			const source = composeSource(email.id, store) ?? email;
			if (!isCiphertext(source) && messagePolicy(source).kind === 'advisory') {
				// A minimized editor may have unsaved changes and a new ID after autosave.
				const existing = composeStore.collectSessionSnapshots().find(({ draft }) =>
					draft.accountId === store.accountOverride && draft.editingDraftId === email.id);
				if (existing) composeStore.restore(existing.id);
				else openComposeInContext({ draftId: email.id });
				return;
			}
		}
		const epoch = ++paneEpoch;
		const login = captureMailLogin();
		const current = () => login() && epoch === paneEpoch && !store.accessRevoked &&
			store.accountOverride === mbxParam && store.selectedEmail?.id === email.id;
		store.selectedEmail = email; // instant: list item carries metadata + preview
		store.threadEmails = []; // clear the previous conversation; pane falls back to [selectedEmail] until loadThread
		if (localInbox) return;
		try {
			const threadId = email.threadId || email.id;
			dismissPreviousLink(threadId);
			goto(inboxUrl(threadId), { replaceState: false, keepFocus: true, noScroll: true });
		} catch { /* navigation may not be available in test */ }
		// The list projection omits bodyHTML/bodyText/inlineImages, so fetch the full
		// message on open — otherwise the reading pane falls back to the 256-char preview
		// and HTML mail never renders. Merge so the pane doesn't flash empty.
		const read = store.loadSelectedEmail(email, current, accountIdVal);
		detailRead = { epoch, read };
		try {
			await read;
		} catch (error) {
			// Keep the row on an ordinary read failure. A denial retires it.
			if (current() && mbxParam && sharedWriteDenied(error)) store.revokeSharedMailbox(mbxParam);
		} finally {
			if (detailRead?.read === read) detailRead = undefined;
		}
		// Conversation-view depth: stack the whole thread as collapsible cards.
		if (current()) store.loadThread(email, accountIdVal);
	}

	// A push can still see the previous URL while navigation is pending.
	let dismissedLink: { url: URL; thread: string } | undefined;

	function dismissPreviousLink(nextThread?: string) {
		const thread = $page?.url?.searchParams?.get('t');
		dismissedLink = thread && thread !== nextThread ? { url: $page.url, thread } : undefined;
		return dismissedLink;
	}

	function dismissReadingPane() {
		paneEpoch++;
		store.selectedEmail = null;
		store.threadEmails = [];
		return dismissPreviousLink();
	}

	function closeReadingPane() {
		dismissReadingPane();
		try {
			goto(inboxUrl(), { replaceState: false, keepFocus: true, noScroll: true });
		} catch { /* navigation may not be available in test */ }
	}

	function resetListSelection() {
		const link = dismissReadingPane();
		if (!link) return;
		const url = new URL(link.url);
		url.searchParams.delete('t');
		replaceState(url, $page.state);
	}

	// Shallow replacement preserves the mailbox, thread, hash and router state.
	function consumeFolderParam(): ViewId | undefined {
		const view = VIEWS.find(item => item.id === folderParam)?.id;
		if (!view) return;
		const url = new URL($page.url);
		url.searchParams.delete('folder');
		replaceState(url, $page.state);
		if (inSharedContext && !SHARED_VIEW_IDS.includes(view)) return;
		// A missing role must not turn a scoped command into an unfiltered query.
		if (['inbox', 'sent', 'drafts', 'trash', 'snoozed'].includes(view) && !resolveViewMailbox(view, store.mailboxes)) return;
		return view;
	}

	function restoreDeepLink() {
		try {
			const t = $page?.url?.searchParams?.get('t');
			if (!t || (dismissedLink?.url === $page.url && dismissedLink.thread === t)) return;
			const selectedId = store.selectedEmail?.id;
			const member = store.threadList.find((th) => th.id === t)?.emails.find((email) => email.id === selectedId);
			const match = member ?? selectionFromUrl(
				store.threadList.map((th) => ({ id: th.id, emails: th.emails, expanded: th.expanded, muted: th.muted })),
				t,
			);
			if (match) {
				const found = store.emails.find((e) => e.id === match.id);
				if (found) {
					if (store.selectedEmail?.id !== found.id) {
						paneEpoch++;
						store.threadEmails = [];
					}
					store.selectedEmail = found;
					if (localInbox) return;
					store.loadThread(found, accountIdVal); // rebuild the conversation-view stack for the deep-linked thread

					// Push-action bridge (QoL #9): a native-shell "Archive" notification tap
					// stashed the intent (installPushActionHandler in +layout.svelte); apply
					// it now that the deep-linked message has actually loaded. Guarded by id
					// so an unrelated later deep link never replays a stale archive.
					const pushAction = consumePendingPushAction();
					if (pushAction?.actionId === 'archive' && pushAction.messageId === found.id) {
						void archiveEmail(found);
					}
				}
			}
		} catch { /* $page may not be available */ }
	}

	// ── Mutations (thin wrappers over the EmailActionStore + page toast/undo) ──
	// dispatch() performs the JMAP mutation and returns a Snapshot; the page owns
	// the toast copy and, on Undo, replays the inverse patch via actionStore.undo.
	function showUndoToast(message: string, snap: Snapshot) {
		const current = workspace();
		showToast(message, {
			actionLabel: 'Undo',
			onAction: async () => {
				if (!current()) return;
				const result = await actionStore.undo(snap, reportWriteFailure);
				if (result && current()) showToast(t('mail.write_queued'));
			},
		});
	}

	function silentWrite(error: unknown) {
		return error instanceof MailWriteIssue && (error.reason === 'stale' || error.reason === 'busy');
	}

	function reportWriteFailure(error: unknown) {
		if (store.accountOverride && sharedWriteDenied(error)) {
			store.accessRevoked = true;
			return;
		}
		if (error instanceof MailWriteIssue) {
			if (silentWrite(error)) return;
			if (error.reason === 'unknown') { store.error = t('mail.write_unknown'); return; }
			if (error.reason === 'unavailable') { store.error = t('mail.write_offline'); return; }
		}
		store.error = t('mail.write_failed');
	}
	function trashReviewMessage(reason: TrashReviewReason): string {
		if (reason === 'already_in_trash') return t('mail.trash_review.already_in_trash');
		if (reason === 'destination_missing') return t('mail.trash_review.destination_missing');
		if (reason === 'destination_ambiguous') return t('mail.trash_review.destination_ambiguous');
		return t('mail.trash_review.invalid_target');
	}

	async function mutate(action: EmailAction, accepted?: (result: DispatchResult) => void) {
		if (!guardMutate()) return;
		const current = workspace();
		if (!current()) return;
		try {
			const result = await actionStore.dispatch(action, current);
			if (!current()) return;
			if (result && 'pending' in result) {
				showToast(t('mail.write_queued'));
				return;
			}
			accepted?.(result);
		} catch (error) {
			if (!current() || silentWrite(error)) return;
			if (error instanceof TrashReviewError) {
				store.error = trashReviewMessage(error.reason);
				return;
			}
			if (action.type === 'recall') showToast(t('compose.recallFailed'));
			else reportWriteFailure(error);
		}
	}

	function undoable(message: string) {
		return (result: DispatchResult) => {
			if (result && 'emailId' in result) showUndoToast(message, result);
		};
	}

	async function archiveEmail(email?: Email) {
		const target = email ?? store.selectedEmail;
		if (target) await mutate({ type: 'archive', email: target }, undoable('Conversation archived'));
	}

	async function trashEmail(email?: Email) {
		const target = email ?? store.selectedEmail;
		if (!target) return;
		if (!guardMutate()) return;
		if (inTrash(target)) {
			store.error = trashReviewMessage('already_in_trash');
			return;
		}
		await mutate({ type: 'trash', email: target }, undoable(t('mail.trash_review.moved')));
	}

	async function starEmail(email?: Email) {
		const target = email ?? store.selectedEmail;
		if (target) await mutate({ type: 'star', email: target });
	}

	async function snoozeEmail(date: Date, email?: Email) {
		const target = email ?? store.selectedEmail;
		if (target) await mutate({ type: 'snooze', email: target, date }, undoable(`Snoozed until ${date.toLocaleString()}`));
	}

	async function muteEmail() {
		if (store.selectedEmail) await muteMessage(store.selectedEmail);
	}

	async function muteMessage(email: Email) {
		await mutate({ type: 'mute', email }, undoable('Conversation muted — replies skip your inbox'));
	}

	async function toggleTag(tagId: string) {
		if (store.selectedEmail) await mutate({ type: 'toggleTag', email: store.selectedEmail, tagId }, undoable('Tag removed'));
	}

	async function createTag(name: string, color?: string) {
		if (!name.trim()) return;
		const create: { name: string; color?: string } = { name: name.trim() };
		if (color) create.color = color;
		await mailboxSet({ create: { newTag: create } });
	}

	// Rename / recolor a user tag (Mailbox/set update); patch carries name and/or color.
	async function updateTag(id: string, patch: { name?: string; color?: string }) {
		await mailboxSet({ update: { [id]: patch } });
	}

	// Delete a user tag (Mailbox/set destroy). The reducer refuses system tags +
	// non-empty tags (mailboxHasEmail), so a live-labelled tag is left intact.
	async function deleteTag(id: string) {
		await mailboxSet({ destroy: [id] });
	}

	// User tags belong to the personal mailbox that supplied the folder list.
	async function mailboxSet(args: TagChange) {
		if (inSharedContext || !foldersReady || !guardMutate()) return;
		const accountId = accountIdVal;
		const owner = workspace();
		const signal = store.workspaceSignal;
		const current = () => mountedLogin() && owner() && !signal.aborted &&
			accountId === onlineMailPrimary($jmapSession);
		if (!accountId || !current()) return;
		try {
			const response = await typedFetch<unknown>('/jmap', {
				method: 'POST',
				signal, stillCurrent: current,
				headers: { 'Content-Type': 'application/json' },
				body: JSON.stringify({
					using: ['urn:ietf:params:jmap:mail'],
					methodCalls: [['Mailbox/set', { accountId, ...args }, 't1']],
				}),
			});
			if (!current()) return;
			if (!tagChangeConfirmed(response, accountId, args)) {
				store.error = t('mail.write_failed');
				return;
			}
			await store.refreshMailboxes();
		} catch (e) {
			if (current()) store.error = parseError(e).message;
		}
	}

	// ── Scheduled-send cancel (B2) ──
	async function cancelScheduledEmail(emailId: string) {
		if (!store.isScheduled || store.mutating.has(emailId)) return;
		await mutate({ type: 'cancelScheduled', emailId },
			() => showToast('Scheduled send cancelled'));
	}

	// ── Compose actions ──
	let pendingReply: Current | undefined;

	async function prepareReply(nudge?: EmailNudge) {
		const selected = store.selectedEmail;
		const id = nudge?.emailId ?? selected?.id;
		if (!id || sharedReadOnly || !mountedLogin() || pendingReply?.()) return;
		const owner = workspace(sharedCanSend);
		const epoch = paneEpoch;
		const signal = store.workspaceSignal;
		const accountId = store.accountOverride ?? accountIdVal;
		const revision = $discoveryRevision;
		const actor = $user;
		const self = actor?.email;
		const current = () => owner() && !signal.aborted && epoch === paneEpoch &&
			store.selectedEmail?.id === selected?.id && (!nudge || showNudges) &&
			revision === $discoveryRevision && !!memberMailbox && $user === actor && $user?.email === self &&
			onlineMailPrimary($jmapSession) === accountIdVal;
		if (!self || !accountId || !current()) return;
		const known = composeSource(id, store);
		if (known && isCiphertext(known)) {
			showToast(t('protection.reply'));
			return;
		}

		pendingReply = current;
		try {
			let full = store.replyProjection;
			if (!full || full.id !== id) {
				if (!store.online || offline.effectiveOffline || offline.needsUnlock) {
					showToast(t('compose.replyContextUnavailable'));
					return;
				}
				if (nudge) {
					const rows = await emailGet([id], FULL_EMAIL_PROPS, signal, { accountId, errorPolicy: 'throw', stillCurrent: current });
					if (rows.length === 1 && rows[0]?.threadId === nudge.threadId) full = rows[0];
				} else if (selected) {
					// A click can arrive before the ordinary pane read finishes.
					// Share that read, or hydrate a list-only deep link on demand.
					await (detailRead?.epoch === epoch ? detailRead.read : store.loadSelectedEmail(selected, current, accountIdVal));
					full = store.replyProjection;
				}
			}
			if (!current()) return;
			if (full?.id !== id || (nudge && nudge.threadId !== full.threadId)) {
				showToast(t('compose.replyContextUnavailable'));
				return;
			}
			const email = withKnownSensitivity(full, composeSource(id, store));
			if (isCiphertext(email)) {
				showToast(t('protection.reply'));
				return;
			}
			return { email, self, current, accountId };
		} catch (error) {
			if (!current()) return;
			if (mbxParam && sharedWriteDenied(error)) store.revokeSharedMailbox(mbxParam);
			else showToast(t('compose.replyContextUnavailable'));
		} finally {
			if (pendingReply === current) pendingReply = undefined;
		}
	}

	async function openReply(options: { all?: boolean; body?: string; voteResponse?: string; nudge?: EmailNudge } = {}) {
		const { all, body, voteResponse, nudge } = options;
		const reply = await prepareReply(nudge);
		if (!reply?.current()) return null;
		const { email, self } = reply;
		const aliases = currentShared ? [currentShared.name, ...currentShared.sendAsAliases] : [];
		// A follow-up to our own sent message goes to the nudge's counterpart.
		const destination = nudge?.kind === 'no_reply_sent' ? { ...email, replyTo: [{ email: nudge.counterpart }] } : email;
		const { to, cc } = (all ? replyAllRecipients : replyRecipients)(destination, self, aliases);
		if (!to.length) {
			showToast(t('compose.replyContextUnavailable'));
			return null;
		}
		return openComposeInContext({
			to: to.join(', '),
			...(all && { cc: cc.join(', ') }),
			subject: 'Re: ' + (email.subject || ''),
			replyTo: email.id,
			// Only the projection that supplied the local Email ID knows its mailbox.
			...(!inSharedContext && { replyAccountId: reply.accountId }),
			...(body !== undefined && { body, expanded: true }),
			...(voteResponse !== undefined && { voteResponse }),
		}, email);
	}

	function replyTo() {
		void openReply();
	}

	function forwardEmail() {
		if (!selectedSource || !selectedPolicy) return;
		if (isCiphertext(selectedSource)) {
			showToast(t('protection.reply'));
			return;
		}
		if (blocks(selectedPolicy, 'forward')) {
			showToast(t('sensitivity.noForward'));
			return;
		}
		openComposeInContext(forwardPrefill(selectedSource));
	}

	// Resend after NDR/bounce: a FRESH compose seeded with the original
	// recipients/subject/body (resendPrefill carries no id — brand-new submission,
	// never a reuse of the immutable bounced queue row / its Message-ID).
	function resendEmail(): boolean {
		if (!selectedSource || isCiphertext(selectedSource) || selectedPolicy?.kind !== 'advisory') return false;
		return openComposeInContext(resendPrefill(selectedSource)) !== null;
	}

	function replyAllTo() {
		void openReply({ all: true });
	}

	// The action store updates the reactive copies. Keep the selected object
	// so an overlapping read or flag edit can still roll back its own fields.
	async function setRead(read: boolean, email?: Email) {
		const target = email ?? store.selectedEmail;
		if (!target) return;
		await mutate({ type: 'setRead', email: target, read });
	}

	async function setFollowUp(sel: FollowUpSelection) {
		const target = store.selectedEmail;
		if (!target) return;
		await mutate({
			type: 'followUp', email: target, dueAt: sel.dueAt, reminderAt: sel.reminderAt,
		}, () => {
			showToast(t('triage.followup.flagged_due', { date: sel.dueAt.toLocaleString() }));
		});
	}

	// Email → task: create a task titled with the subject, linked back to the message.
	// The FK is MATCH SIMPLE, so BOTH the id AND its received-at partition key must be
	// passed or the link is unenforced.
	async function createTaskFromEmail() {
		const em = store.selectedEmail;
		if (!em || !guardMutate()) return;
		const task = taskFromEmail(em, inSharedContext);
		const current = workspace();
		if (!task || !current()) return;
		try {
			await createTask(task);
			if (current()) showToast(t('triage.task_created'));
		} catch (e) {
			if (!current()) return;
			if (isJmapMethodError(e, 'alreadyExists')) {
				showToast(t('triage.task_exists'));
				return;
			}
			store.error = parseError(e).message;
		}
	}

	// Apply a Quick Step macro to the selected message (A2). Plain confirmation
	// toast (no undo) — a macro runs multiple actions, so a partial revert misleads.
	async function applyQuickStepTo(id: string) {
		if (!guardMutate() || inSharedContext || !store.selectedEmail || !selectedSource || isCiphertext(selectedSource) || store.applyingQuickStep || selectedPolicy?.kind !== 'advisory') return;
		const current = workspace();
		if (!current()) return;
		store.applyingQuickStep = id;
		try {
			await mutate({ type: 'applyQuickStep', email: store.selectedEmail, id },
				() => showToast(t('triage.quick_step_applied')));
		} finally {
			if (current() && store.applyingQuickStep === id) store.applyingQuickStep = null;
		}
	}

	async function blockSender(email?: Email) {
		const target = email ?? store.selectedEmail;
		if (target) await mutate({ type: 'blockSender', email: target }, undoable(t('triage.sender_blocked')));
	}

	function nudgeReply(nudge: EmailNudge) {
		void openReply({ nudge });
	}

	// One-click "Create rule from this message" (#4): deep-link into the rules
	// editor with the sender + subject pre-filled.
	function createRuleFromMessage(email?: Email) {
		const target = email ?? store.selectedEmail;
		if (!target) return;
		const from = target.from?.[0]?.email ?? '';
		const subject = target.subject ?? '';
		const domain = from.includes('@') ? from.slice(from.indexOf('@') + 1) : '';
		const params = new URLSearchParams();
		if (from) params.set('prefillFrom', from);
		if (subject) params.set('prefillSubject', subject);
		if (domain) params.set('prefillDomain', domain);
		goto('/settings/rules?' + params.toString());
	}

	async function loadQuickSteps() {
		try {
			const steps = await listQuickSteps();
			if (mountedLogin()) store.quickSteps = steps;
		} catch {
			// Quick Steps are optional chrome; a load failure must not block the inbox.
			if (mountedLogin()) store.quickSteps = [];
		}
	}

	// Recall a sent message from local recipients' mailboxes (within the recall window).
	// Backed by the existing POST /messages/{id}/recall handler (5-minute window).
	async function recallEmail() {
		if (!store.selectedEmail) return;
		await mutate({ type: 'recall', email: store.selectedEmail }, (result) => {
			const r = result && 'recall' in result ? result.recall : null;
			if (r?.ok) showToast(t('compose.recallDone', { n: String(r.recalledCount) }));
			else if (r?.status === 410) showToast(t('compose.recallExpired'));
			else showToast(t('compose.recallFailed'));
		});
	}

	// ── Thread actions ──
	function toggleThread(threadId: string) {
		const t = store.threads.get(threadId);
		if (t) { t.expanded = !t.expanded; store.threads = new SvelteMap(store.threads); }
	}

	async function muteThread(threadId: string) {
		const first = store.threads.get(threadId)?.emails[0];
		if (first) await muteMessage(first);
	}

	async function archiveThread(threadId: string) {
		const email = store.threads.get(threadId)?.emails[0];
		if (!email) return;
		await mutate({ type: 'archive', email, threadId }, undoable('Conversation archived'));
	}

	async function sendReply(text: string): Promise<ReplyOutcome> {
		if (!text.trim() || inSharedContext) return 'failed';
		const owner = workspace(true);
		const prepared = await prepareReply();
		if (!prepared?.current()) return 'failed';
		const { email, self } = prepared;
		const paneCurrent = () => prepared.current() && !!selectedSource && !isCiphertext(selectedSource);
		const visible = () => owner() && paneCurrent();
		if (!visible()) return 'failed';
		if (!replyRecipients(email, self).to.length) {
			showToast(t('compose.replyContextUnavailable'));
			return 'failed';
		}
		try {
			const result = await actionStore.dispatch({
				type: 'sendReply', email, text, selfEmail: self, sourceAccount: prepared.accountId, paneCurrent,
			}, owner);
			if (!result || !('reply' in result)) return 'failed';
			const reply = result.reply;
			if (reply.queued === 'submission') {
				if (visible()) showToast(t('mail.submission_queued'));
				return 'queued';
			}
			if (reply.queued === 'create') {
				if (visible()) showToast(t('mail.draft_queued'));
				return 'draft';
			}
			if (reply.held) {
				if (visible()) showToast(t('compose.messageHeld'));
				return 'held';
			}
			if (!visible()) return 'accepted';
			const { submissionId, undoUntil } = reply;
			const now = Date.now();
			const deadline = Math.min(undoUntil ?? 0, now + 5000);
			const remaining = deadline - now;
			if (!submissionId || remaining <= 0) {
				showToast(t('compose.sent'));
				return 'accepted';
			}

			// The action belongs to this reply even after another row is selected.
			// Pausing the toast cannot extend the accepted deadline.
			const account = prepared.accountId;
			const current = () => owner() && onlineMailPrimary($jmapSession) === account;
			let used = false;
			showToast(t('compose.sendingIn', { n: String(Math.ceil(remaining / 1000)) }), {
				actionLabel: t('compose.cancel'),
				durationMs: remaining,
				onAction: async () => {
					if (used || !current()) return;
					used = true;
					const cancelled = Date.now() < deadline && await actionStore.cancelReply(submissionId, current, account);
					if (!cancelled && current()) showToast(t('mail.cancel_failed'), { variant: 'danger' });
				},
			});
			return 'accepted';
		} catch (error) {
			if (error instanceof MailWriteIssue && error.reason === 'unknown') {
				if (visible()) showToast(t('mail.write_unknown'));
				return 'unknown';
			}
			if (visible() && !silentWrite(error)) {
				showToast(error instanceof MailWriteIssue && error.reason === 'unavailable'
					? t('mail.write_offline') : t('mail.reply_failed'));
			}
			return 'failed';
		}
	}

	function scheduleReply(text: string) {
		return openReply({ body: text });
	}

	// Move a row between the Focused and Other piles (V078). Optimistic + reload lives
	// in the action store; the gateway also learns a per-sender override.
	async function moveFocus(email: Email, focused: boolean) {
		await mutate({ type: 'focus', email, focused },
			() => showToast(focused ? 'Moved to Focused' : 'Moved to Other'));
	}

	// Not-Spam (reading pane, Spam/Junk view): move the open message back to Inbox.
	async function notSpam() {
		if (store.selectedEmail) await mutate({ type: 'notSpam', email: store.selectedEmail });
	}

	// Cast a vote (X-Mailserver-Voting): a vote is just a reply to the sender carrying
	// the chosen option as the vote-response header. composeStore.opts.voteResponse →
	// ComposeScreen → send reducer's X-Mailserver-Vote-Response (CR/LF-sanitized Go-side).
	// The tally/results side is a deferred backend concern.
	function castVote(option: string) {
		// Shared-context mutate gate (S20): no Email/set without the mutate grant.
		if (!guardMutate()) return;

		void openReply({ voteResponse: option });
	}

	// ── MessageList action facade (candidate 7) ──
	// One object instead of the per-row / per-thread callbacks. Row mutations route
	// through the EmailActionStore wrappers; thread + list coordination stay page-local.
	let messageListActions = $derived<MessageListActions>({
		onOpen: openEmail,
		onArchive: archiveEmail,
		onStar: starEmail,
		onTrash: trashEmail,
		onToggleRead: (email, read) => setRead(read, email),
		onToggleThread: toggleThread,
		onMuteThread: muteThread,
		onArchiveThread: archiveThread,
		onLoadMore: () => loadEmails(false),
		onCancelScheduled: store.isScheduled ? cancelScheduledEmail : undefined,
		// Move-to-Focused/Other is an Inbox-view action (covers both tabs); other views
		// (sent/trash/archive/search) have no focus split, so it's omitted there.
		onMoveFocus: plainInbox ? moveFocus : undefined,
		// Swipe-tray Snooze (QoL #2) — same snoozeEmail the reading pane uses,
		// just given the swiped row's own email instead of the selected one.
		onSnooze: (email, date) => snoozeEmail(date, email),
	});

	// ── ReadingPane action facade (candidate 7) ──
	// One object instead of 23 callbacks. Each member dispatches through the
	// EmailActionStore (with the page's toast/undo glue) or hands off to compose.
	let readingActions = $derived<ReadingPaneActions>({
		onArchive: () => archiveEmail(),
		onSnooze: snoozeEmail,
		onTrash: () => trashEmail(),
		onMute: muteEmail,
		onStar: () => starEmail(),
		onReply: replyTo,
		onReplyAll: replyAllTo,
		onForward: forwardEmail,
		onResend: resendEmail,
		onToggleRead: (read) => setRead(read),
		onFollowUp: setFollowUp,
		onCreateTask: inSharedContext ? undefined : createTaskFromEmail,
		onBlockSender:
			readingRole !== 'spam' && readingRole !== 'junk'
				? () => blockSender()
				: undefined,
		onCreateRule: inSharedContext ? undefined : () => createRuleFromMessage(),
		onApplyQuickStep: applyQuickStepTo,
		onRemoveTag: (tagId) => toggleTag(tagId),
		onAddTag: (tagId) => toggleTag(tagId),
		onCreateTag: createTag,
		// Delegated replies require the full composer's explicit From mode.
		onSendReply: inSharedContext && !sharedReadOnly ? undefined : sendReply,
		onScheduleReply: scheduleReply,
		onRecall: recallEmail,
		onNotSpam: notSpam,
		onVoteResponse: castVote,
		onReadReceipt: readReceiptAction(),
		// Read-on-expand (WAVE-5 #6): the pane fires this for an UNREAD message
		// whose card becomes visible (auto-expanded newest on open, or a collapsed
		// card the user expands). Collapsed older messages stay unread.
		// A send-only delegate cannot mark a message as seen.
		onMarkSeen: !localInbox && sharedCanMutate ? (email) => setRead(true, email) : undefined,
		onSenderControlChanged: () => loadEmails(),
	});

	// ── Search ──
	function handleSearch() {
		if (store.isScheduled) return;
		resetListSelection();
		loadEmails();
	}

	let searchIntentState = $derived.by(() => {
		if (store.isScheduled || !store.rawSearch.trim()) return { preview: null, error: '' };
		try {
			return { preview: buildSearchIntentPreview(store.rawSearch, store.mailboxes, $locale), error: '' };
		} catch {
			return { preview: null, error: t('inbox.search_intent.invalid') };
		}
	});

	function applySearchIntent(raw: string) {
		store.rawSearch = raw;
		handleSearch();
	}

	function handleSearchEnter() {
		if (searchIntentState.preview) applySearchIntent(searchIntentState.preview.raw);
		else if (!store.rawSearch.trim() && store.appliedSearch) clearSearchFilter();
	}

	// ── Quick-filter chips (#15) ──
	// The parser can skip punctuation such as the apostrophe in O'Reilly.
	// Keep source offsets so toggling a chip only edits the matching operators.
	const searchTerms = $derived.by(() => {
		const query = store.rawSearch;
		let cursor = 0;
		return tokenizeSearch(query).map(raw => {
			const start = query.indexOf(raw, cursor);
			cursor = start + raw.length;
			const filter: SearchFilter = /^(?:is|has|to):/i.test(raw) ? parseSearch(raw, []) : {};
			return { start, end: cursor, filter };
		});
	});

	function quickChip(token: string, label: string, key: 'hasKeyword' | 'hasAttachment' | 'to') {
		const value = parseSearch(token, [])[key];
		const active = searchTerms.findLast(term => term.filter[key] !== undefined)?.filter[key] === value;
		function toggle() {
			const query = store.rawSearch;
			let cursor = 0;
			let next = '';
			for (const { start, end, filter } of searchTerms) {
				if (filter[key] !== value) continue;
				// Remove each equivalent spelling and just one adjacent separator.
				const preceding = start > cursor && /\s/.test(query[start - 1]);
				next += query.slice(cursor, preceding ? start - 1 : start);
				cursor = !preceding && /\s/.test(query[end] ?? '') ? end + 1 : end;
			}
			next += query.slice(cursor);
			if (!active) next += (next ? ' ' : '') + token;
			applySearchIntent(next);
		}
		return { token, label, active, toggle };
	}

	const quickChips = $derived([
		quickChip('is:unread', t('inbox.filter_chip.unread'), 'hasKeyword'),
		quickChip('is:flagged', t('inbox.filter_chip.flagged'), 'hasKeyword'),
		quickChip('has:attachment', t('inbox.filter_chip.attachments'), 'hasAttachment'),
		...($user?.email ? [quickChip(`to:${$user.email}`, t('inbox.filter_chip.to_me'), 'to')] : []),
	]);

	// ── VIP filter chip ──
	// ponytail: v1 composes a single `from:` search term (the parser AND-merges
	// fragments, no OR-of-senders support yet) — with >1 VIP this filters to the
	// first VIP sender only. Upgrade when the search grammar grows an OR-of-from
	// or the reducer takes a sender list directly.
	const vipQuery = $derived(vipSenders.senders.length ? `from:${vipSenders.senders[0]}` : '');
	const vipFilterActive = $derived(!!vipQuery && store.rawSearch.trim() === vipQuery);
	function toggleVipFilter() {
		store.rawSearch = vipFilterActive ? '' : vipQuery;
		handleSearch();
	}

	// ── Saved-search folders ──
	// Re-run a saved search: the store points the inbox at its raw query, then we
	// re-run the whole parseSearch→loadEmails pipeline via handleSearch().
	function selectSaved(s: SavedSearch) {
		closeFolderDrawer();
		selectedSearch = s.id;
		mailWorkFilter = 'all';
		store.selectSavedSearch(s);
		handleSearch();
	}

	// A named search belongs to the query and personal mailbox that opened it.
	let saveSearchDraft = $state.raw<{ query: string; current: () => boolean } | null>(null);
	let saveSearchName = $state('');
	let saveSearchPending = $state(false);
	let saveSearchError = $state('');

	function resetSearchDraft() {
		saveSearchDraft = null;
		saveSearchName = '';
		saveSearchError = '';
		saveSearchPending = false;
	}

	function nameSearch() {
		if (store.isScheduled || inSharedContext || !store.rawSearch.trim()) return;
		const current = workspace();
		if (current()) saveSearchDraft = { query: store.rawSearch, current };
	}

	async function saveCurrentSearch() {
		const draft = saveSearchDraft;
		const name = saveSearchName.trim();
		if (!draft || !name || saveSearchPending || !draft.current()) return;
		const active = () => saveSearchDraft === draft && draft.current();
		saveSearchPending = true;
		saveSearchError = '';
		try {
			await store.saveSearch(name, draft.query, active);
			if (active()) resetSearchDraft();
		} catch (e) {
			if (active()) saveSearchError = parseError(e).message || t('inbox.search_not_saved');
		} finally {
			if (active()) saveSearchPending = false;
		}
	}

	const pendingSavedDeletes = new SvelteMap<string, () => boolean>();

	function isDeletingSaved(id: string): boolean {
		return pendingSavedDeletes.get(id)?.() ?? false;
	}

	async function deleteSaved(id: string) {
		if (inSharedContext || isDeletingSaved(id)) return;
		const row = store.savedSearches.find((search) => search.id === id);
		const owner = workspace();
		if (!row || !owner()) return;
		const current = () => pendingSavedDeletes.get(id) === owner && owner();
		pendingSavedDeletes.set(id, owner);
		try {
			await store.deleteSavedSearch(row.id, current);
			if (current() && selectedSearch === id) selectedSearch = null;
		} catch (error) {
			if (current()) store.error = parseError(error).message;
		} finally {
			if (pendingSavedDeletes.get(id) === owner) pendingSavedDeletes.delete(id);
		}
	}

	onMount(() => {
		let initial = true;
		return mailLoginGeneration.subscribe(() => {
			if (initial) { initial = false; return; }
			workspaceEpoch++;
			paneEpoch++;
			mailWorkLoadEpoch++;
			mailWorkByThread = {};
			sharedAccounts = [];
			accountIdVal = '';
			mbxInitialized = false;
			pendingSavedDeletes.clear();
			store.resetSavedSearches();
			selectedSearch = null;
			resetSearchDraft();
		});
	});

	// JMAP account id for attachment download URLs (loaded once; reading pane uses it).
	let accountIdVal = $state('');

	// ── Lifecycle ──
	onMount(() => {
		const compact = window.matchMedia?.('(max-width: 1279px)');
		const update = () => {
			compactInbox = compact?.matches ?? false;
			compactViews = compact?.matches ?? false;
			if (!compactInbox) folderDrawerOpen = false;
		};
		update();
		compact?.addEventListener?.('change', update);
		store.online = isOnline();
		const stopNetwork = onNetworkChange(status => { store.online = status; });
		return () => {
			compact?.removeEventListener?.('change', update);
			stopNetwork?.();
		};
	});

	$effect(() => {
		const lease = $personalLease;
		const folders = store.primaryFolders;
		if (lease && folders && mountedLogin()) {
			void rememberInbox(lease, folders).catch(() => {
				logger.warn('inbox: could not cache Inbox membership');
			});
		}
	});

	let readEpoch = 0;
	let previousMode: 'blocked' | 'local' | 'online' | undefined;
	$effect.pre(() => {
		const mode = cacheUnavailable ? 'blocked' : localInbox ? 'local' : 'online';
		untrack(() => {
			if (!mountedLogin() || previousMode === mode) return;
			const initial = previousMode === undefined;
			previousMode = mode;
			// Before discovery, a shared URL must retire the local page and start discovery itself.
			if (!initial && ((inSharedContext && mbxInitialized) || store.accountOverride || store.view !== 'inbox' || store.tagFilter)) return;
			readEpoch++;
			if (!initial || mode !== 'online') {
				paneEpoch++;
				store.withdrawInbox();
			}
			if (mode === 'blocked') return;
			if (!mbxInitialized) {
				void startInbox();
				return;
			}
			// A transition may have interrupted the very first folder request.
			initialLoad = false;
			if (mode === 'online' && (!store.primaryFolders || !foldersReady)) void switchContext(null);
			else void loadEmails();
		});
	});

	async function startInbox() {
		const attempt = readEpoch;
		const login = captureMailLogin();
		if (!memberMailbox) {
			logger.log('inbox: no mailbox, redirecting to /apps');
			goto('/apps');
			return;
		}
		initialLoad = true;
		store.listIssue = null;
		try {
			if (localInbox) {
				await loadEmails();
				return;
			}
			vipSenders.load().catch(() => {});

			const discovery = await loadSession({ signal: store.workspaceSignal });
			if (!login() || workspaceEpoch !== 0 || attempt !== readEpoch || localInbox) return;
			accountIdVal = discovery.primaryAccounts?.['urn:ietf:params:jmap:mail'] ?? '';
			void loadSharedAccounts(discovery);
			mbxInitialized = true;
			const initial = switchContext(mbxParam);
			// SyncCoordinator drives Email/Mailbox wakeups + reconnect resync; the
			// deep-link hook must exist even when the first read fails, so a later
			// retry or WS reload can still restore ?t=.
			store.onAfterPushReload = restoreDeepLink;
			loadQuarantineCount();
			loadReadReceiptPolicy();
			loadQuickSteps();

			await initial;
		} catch {
			// Discovery must finish before Retry can select a mailbox or query its list.
			if (login() && workspaceEpoch === 0 && attempt === readEpoch) store.listIssue = 'folders';
		} finally {
			if (attempt === readEpoch) initialLoad = false;
		}
	}

	onDestroy(() => {
		workspaceEpoch++;
		mailWorkLoadEpoch++;
		store.onAfterPushReload = null;
		pendingSavedDeletes.clear();
		store.resetSavedSearches();
		tourHost?.setInboxReadiness('inactive');
		store.teardown();
	});

	// ── Offline: idle re-lock (T19) ──
	// Installs a 15-minute idle re-lock while offline controls are active.
	// ponytail: $effect + disposer; no external cleanup boilerplate needed.
	$effect(() => {
		if (!offline.controlsActive) return;
		const dispose = installIdleRelock(15, () => {
			lockMail();
			offline.setLockState('locked');
			offline.announce('offline.live.relocked');
		});
		return dispose;
	});

	// ── Keyboard shortcuts ──
	function openAdjacentConversation(step: 1 | -1) {
		// A refresh or work filter can leave the open message outside the grid.
		// Treat that as no selection so j starts at the first visible conversation.
		const id = store.selectedEmail?.id;
		const index = id
			? visibleThreadList.findIndex(thread => thread.emails.some(email => email.id === id))
			: -1;
		const target = visibleThreadList[index + step]?.emails[0];
		if (target) void openEmail(target);
	}

	onMount(() => {
		const cleanups: Array<() => void> = [];
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.nextMessage, () => openAdjacentConversation(1)));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.prevMessage, () => openAdjacentConversation(-1)));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.reply, () => { if (store.selectedEmail) replyTo(); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.replyAll, () => { if (store.selectedEmail) replyAllTo(); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.forward, () => { if (store.selectedEmail) forwardEmail(); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.archive, () => { if (store.selectedEmail) archiveEmail(); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.delete, () => { if (store.selectedEmail) trashEmail(); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.markRead, () => { if (store.selectedEmail) setRead(true); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.markUnread, () => { if (store.selectedEmail) setRead(false); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.compose, () => { openComposeInContext(); }));
		// Previously defined-but-unregistered (the shortcut help advertised them):
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.star, () => { if (store.selectedEmail) starEmail(); }));
		cleanups.push(registerShortcut(EMAIL_SHORTCUTS.snooze, () => {
			if (!store.selectedEmail) return;
			snoozeEmail(tomorrowMorning());
		}));
		return () => cleanups.forEach((c) => c());
	});

	$effect(() => {
		if (store.isScheduled) return;
		return registerShortcut(EMAIL_SHORTCUTS.search, () => {
			const el = searchInputWrap?.querySelector('input');
			if (el) { el.focus(); el.select(); }
		});
	});
</script>

{#if !store.selectedEmail}
	<h1 class="sr-only">{t('app.mail')}</h1>
{/if}

{#snippet inboxError()}
	{#if store.error && !store.accessRevoked}
		<div class="sj-inbox-error" role="alert">
			<span class="sj-inbox-error__icon" aria-hidden="true">
				<Icon name="AlertTriangle" size={16} strokeWidth={1.75} />
			</span>
			<span class="sj-inbox-error__msg">{store.error}</span>
			<Button variant="ghost" size="sm" onclick={() => retryList()}>{t('common.retry')}</Button>
			<IconButton label={t('common.dismiss')} size="sm" onclick={() => (store.error = '')}>
				<Icon name="X" size={14} strokeWidth={1.75} />
			</IconButton>
		</div>
	{/if}
{/snippet}

{#if saveSearchDraft && !store.accessRevoked && !inSharedContext && !store.isScheduled}
	<Dialog open title={t('inbox.save_search')} onClose={saveSearchPending ? undefined : resetSearchDraft}>
		<p class="sj-inbox__saved-query">{saveSearchDraft.query}</p>
		<Input
			label={t('inbox.saved_search_name')}
			bind:value={saveSearchName}
			disabled={saveSearchPending}
			oninput={() => (saveSearchError = '')}
			onkeydown={(event: KeyboardEvent) => {
				if (event.key === 'Enter' && !event.isComposing) {
					event.preventDefault();
					void saveCurrentSearch();
				}
			}}
		/>
		{#if saveSearchError}
			<p role="alert" class="sj-inbox__save-failed">{saveSearchError}</p>
		{/if}
		{#snippet footer()}
			<Button variant="secondary" onclick={resetSearchDraft} disabled={saveSearchPending}>{t('common.cancel')}</Button>
			<Button variant="primary" onclick={saveCurrentSearch} disabled={!saveSearchName.trim() || saveSearchPending}>
				{saveSearchPending ? t('inbox.saving_search') : saveSearchError ? t('common.retry') : t('common.save')}
			</Button>
		{/snippet}
	</Dialog>
{/if}

{#snippet mailSidebar(inDrawer: boolean)}
	<MailSidebar
		view={store.view}
		tagFilter={store.tagFilter}
		mailboxes={store.mailboxes}
		counts={store.counts}
		onCompose={() => openComposeInContext()}
		onSelectView={selectView}
		onSelectTag={selectTag}
		onNewTag={createTag}
		onUpdateTag={updateTag}
		onDeleteTag={deleteTag}
		savedSearches={store.savedSearches}
		activeSavedId={activeSaved?.id}
		onSelectSaved={selectSaved}
		onDeleteSaved={deleteSaved}
		isDeletingSaved={isDeletingSaved}
		primaryId={accountIdVal}
		primaryEmail={$user?.email ?? ''}
		sharedMailboxes={sharedAccounts}
		onSelectShared={selectShared}
		sharedContext={inSharedContext}
		activeSharedId={mbxParam}
		sharedName={currentShared?.name ?? ''}
		sharedPermissionLabel={sharedPermissionLabel}
		onBackToMyMail={backToMyMail}
		composeDisabled={sharedReadOnly}
		composeDisabledReason={t('inbox.shared.read_only_tooltip')}
		{inDrawer}
	/>
{/snippet}
<div class="sj-inbox" data-mail-scheduled={store.isScheduled ? '' : undefined}>
	{#if !store.selectedEmail}
		{@render inboxError()}
	{/if}
	<div class="sr-only" role="status" aria-live="polite" aria-atomic="true">
		{inSharedContext ? sharedScope.label : mailIdentity('primary', accountIdVal, $user?.email ?? '').label}
	</div>
	<!-- Mail navigation, search and list options -->
	<div class="sj-inbox__topbar">
		{#if compactInbox && !offline.needsUnlock && !store.accessRevoked}
			<Button
				class="sj-inbox__folders"
				variant="secondary"
				aria-haspopup="dialog"
				aria-expanded={folderDrawerOpen}
				aria-label={t('inbox.folder_location', { location: currentFolderName })}
				onclick={() => (folderDrawerOpen = true)}
			>
				<Icon name="Folder" size={16} strokeWidth={1.75} />
				<span class="sj-inbox__folder-name">{currentFolderName}</span>
			</Button>
		{/if}
		<ResponsiveComposeAction
			onCompose={() => openComposeInContext()}
			disabled={sharedReadOnly}
			disabledReason={t('inbox.shared.read_only_tooltip')}
		/>
		{#if !store.isScheduled}
			<div class="sj-inbox__search-row">
				<div class="sj-inbox__search-wrap" data-tour="search" bind:this={searchInputWrap}>
					<div class="sj-inbox__search-caption">
						<label for={searchId}>{t('inbox.search_label')}</label>
						<span id={searchId + '-hint'} class="sj-inbox__search-hint">{t('inbox.search_examples')}</span>
					</div>
					<div class="sj-inbox__search-field">
						<span class="sj-inbox__search-icon" aria-hidden="true">
							<Icon name="Search" size={15} strokeWidth={1.75} />
						</span>
						<Input
							id={searchId}
							aria-describedby={searchId + '-hint'}
							class="sj-inbox__search-input"
							data-mail-search=""
							placeholder={t('inbox.search_placeholder')}
							bind:value={store.rawSearch}
							onkeydown={(e: KeyboardEvent) => { if (e.key === 'Enter' && !e.isComposing) handleSearchEnter(); }}
						/>
					</div>
				</div>
				{#if store.rawSearch.trim() && !inSharedContext}
					<IconButton label={t('inbox.save_search')} size="md" onclick={nameSearch}>
						<Icon name="FileSearch" size={16} strokeWidth={1.75} />
					</IconButton>
				{/if}
			</div>
			{#if vipSenders.senders.length > 0}
				<button
					type="button"
					class="sj-inbox__vip-chip"
					class:sj-inbox__vip-chip--active={vipFilterActive}
					aria-pressed={vipFilterActive}
					onclick={toggleVipFilter}
				>
					{t('inbox.vip_filter')}
				</button>
			{/if}
		{/if}
		<div class="sj-inbox__topbar-actions">
			{#if !store.isScheduled}
				<Select
					class="sj-inbox__sort"
					aria-label={t('inbox.sort_by')}
					disabled={!listReady}
					value={store.sortProperty}
					options={[
						{ value: 'receivedAt', label: t('inbox.sort_date_received') },
						{ value: 'sentAt', label: t('inbox.sort_date_sent') },
						{ value: 'size', label: t('inbox.sort_size') },
						{ value: 'subject', label: t('inbox.sort_subject') },
						{ value: 'from', label: t('inbox.sort_from') },
					]}
					onchange={(e: Event & { currentTarget: HTMLSelectElement }) =>
						store.setSort(e.currentTarget.value, store.sortAsc)}
				/>
				<IconButton
					class="sj-inbox__sort-direction"
					disabled={!listReady}
					label={store.sortAsc ? t('inbox.sort_ascending') : t('inbox.sort_descending')}
					size="md"
					onclick={() => store.setSort(store.sortProperty, !store.sortAsc)}
				>
					<Icon name={store.sortAsc ? 'ChevronUp' : 'ChevronDown'} size={16} strokeWidth={1.75} />
				</IconButton>
			{/if}
			<div class="sj-inbox__view-tabs">
				<Tabs
					items={[
						{ id: 'flat', label: t('inbox.view.flat') },
						{ id: 'threaded', label: t('inbox.view.threaded') },
					]}
					active={store.effectiveViewMode}
					disabled={store.flatForView}
					onChange={(id: string) => {
						store.viewMode = id === 'flat' ? 'flat' : 'threaded';
						resetListSelection();
					}}
				/>
			</div>
			{#if !store.online}
				<Badge variant="warning" label={t('inbox.view.offline')} />
			{/if}
			<OfflineStatus />
		</div>
	</div>

	{#if searchIntentState.preview}
		<SearchIntentRail
			intent={searchIntentState.preview.intent}
			mailboxes={store.mailboxes}
			zeroResults={!localInbox && store.listConfirmed && !initialLoad && !store.loading && !store.listIssue &&
				store.totalEmails === 0 && store.currentPosition === 0 && store.rawSearch.trim() === store.appliedSearch}
			onEdit={(raw) => (store.rawSearch = raw)}
			onApply={applySearchIntent}
		/>
	{:else if searchIntentState.error}
		<div class="sj-search-intent-error" role="alert">{searchIntentState.error}</div>
	{/if}

	<!-- Quick-filter chips (#15): persistent no-typing filter toggles. Personal
	     context only (to:me resolves the caller's own address). -->
	{#if !inSharedContext && !store.isScheduled}
		<div class="sj-inbox__chips" role="group" aria-label={t('inbox.filter_chip.group')}>
			{#each quickChips as chip (chip.token)}
				<button
					type="button"
					class="sj-inbox__chip"
					class:is-active={chip.active}
					aria-pressed={chip.active}
					onclick={chip.toggle}
				>
					{chip.label}
				</button>
			{/each}
		</div>
	{/if}

	<!-- Body: sidebar + list + reading pane (or locked-inbox gate, or the
	     #13 shared-mailbox "access removed" danger state) -->
	<div class="sj-inbox__body">
		{#if offline.needsUnlock}
			<div class="sj-inbox__locked">
				<BiometricUnlock />
			</div>
		{:else if cacheUnavailable}
			<div class="sj-inbox__access-removed" role="alert">
				<EmptyState title={t('inbox.list.cache_unavailable')} />
			</div>
		{:else if store.accessRevoked}
			<!-- #13 DANGER STATE: any denied call in shared context (grant revoked
			     mid-session, or never granted) renders this full-pane state instead
			     of a toast loop. Back returns to the caller's own mail. -->
			<div class="sj-inbox__access-removed">
				<EmptyState title={t('inbox.shared.access_removed')}>
					{#snippet action()}
						<Button variant="primary" onclick={backToMyMail}>{t('inbox.shared.back_to_mail')}</Button>
					{/snippet}
				</EmptyState>
			</div>
		{:else if memberMailbox}
		{#if compactInbox && folderDrawerOpen}
			<Drawer open mode="overlay" title={t('inbox.folders')} onClose={closeFolderDrawer}>
				{@render mailSidebar(true)}
			</Drawer>
		{:else if !compactInbox}
			{@render mailSidebar(false)}
		{/if}

		<section class="sj-inbox__list">
			{#if compactViews && !inSharedContext}
				<div class="sj-inbox__views">
					<Select
						label={t('inbox.view.choose')}
						value={store.view}
						options={VIEWS.map(view => ({ value: view.id, label: viewLabel(view) }))}
						onchange={(event: Event & { currentTarget: HTMLSelectElement }) => {
							const target = VIEWS.find(view => view.id === event.currentTarget.value);
							if (target) selectView(target.id);
						}}
					/>
				</div>
			{/if}
			{#if localInbox}
				<div class="sj-inbox__range" role="status">{t('inbox.list.local_scope')}</div>
			{/if}
			{#if store.listIssue}
				<div class="sj-inbox__read-error" role="alert">
					<span>{store.listIssue === 'offline' ? t('inbox.list.offline')
						: store.listIssue === 'more' ? t('inbox.list.more_failed') : t('inbox.list.failed')}</span>
					<Button variant="ghost" onclick={() => retryList(store.listIssue !== 'more')}>
						{t('common.retry')}
					</Button>
				</div>
			{:else if store.view === 'all' && store.listConfirmed && store.totalEmails > 0}
				<div class="sj-inbox__range" role="status">
					{#if store.emails.length === store.currentPosition}
						{t('inbox.list.range', {
							first: formatNumber(1), last: formatNumber(store.currentPosition), total: formatNumber(store.totalEmails),
						})}
					{:else}
						{t('inbox.list.shown', { shown: formatNumber(store.emails.length), total: formatNumber(store.totalEmails) })}
					{/if}
				</div>
			{/if}
			{#if !inSharedContext && store.view === 'trash' && unfiltered && $user?.hasMailbox && $user.accountType !== 'guest'}
				<a class="sj-inbox__recover" href="/recover">{t('deletedMail.title')}</a>
			{/if}
			{#if inSharedContext}
				<!-- #13 context-guard SIGNAL 2: persistent info strip naming the
				     mailbox AND the permission level + the manual-refresh control
				     (shared mail changes refresh manually; revocation arrives live). -->
				<div class="sj-inbox__shared-strip" role="status">
					<Icon name="Users" size={14} strokeWidth={1.75} />
					<span class="sj-inbox__shared-strip-text">
						{t('inbox.shared.strip', { name: sharedScope.label, level: sharedPermissionLabel })}
					</span>
					<IconButton label={t('inbox.shared.refresh')} size="sm" disabled={!listReady} onclick={() => loadEmails()}>
						<Icon name="RefreshCw" size={14} strokeWidth={1.75} />
					</IconButton>
				</div>
				<div class="sj-inbox__work-filter-bar">
					<div class="sj-inbox__work-filters" bind:this={workFiltersRow} role="group" aria-label={t('inbox.work.filter')}>
						{#each (['all', 'unassigned', 'mine', 'owned', 'waiting', 'due_soon', 'breached', 'done'] as MailWorkFilter[]) as filter (filter)}
							<button type="button" class:active={mailWorkFilter === filter} aria-pressed={mailWorkFilter === filter}
								onclick={() => (mailWorkFilter = filter)}>{t(`inbox.work.filter_${filter}`)}</button>
						{/each}
					</div>
					<span class="sj-inbox__work-summary">{t('inbox.work.filter_' + mailWorkFilter)}</span>
				</div>
			{/if}
			{#if showBundles && newsletterSenders.length > 0}
				<NewsletterBundle
					senders={newsletterSenders}
					onselect={(d) => handleBundleSelect(d.messageId)}
					onunsubscribe={handleUnsubscribe}
				/>
			{/if}
			{#if showNudges}
				<NudgeBanner onreply={nudgeReply} />
			{/if}
			{#if !store.listIssue || store.listIssue === 'more'}
			<MessageList
				threads={visibleThreadList}
				viewMode={store.effectiveViewMode}
				selectedId={store.selectedEmail?.id ?? null}
				tags={store.mailboxes}
				loading={initialLoad || store.loading}
				loadingMore={store.loadingMore}
				hasMore={store.hasMore && !store.listIssue}
				remaining={store.totalEmails - store.currentPosition}
				scheduledTimes={store.isScheduled ? store.scheduledMap : undefined}
				otherTagId={store.otherTagId}
				focusTab={store.focusTab}
				otherUnread={store.otherUnread}
				onFocusTab={showFocusTabs ? (tab) => {
					if (tab !== store.focusTab) resetListSelection();
					store.setFocusTab(tab);
				} : undefined}
				actions={messageListActions}
				workByThread={inSharedContext ? mailWorkByThread : undefined}
				emptyTitle={emptyList.title}
				clearFilter={emptyList.action}
			/>
			{/if}
		</section>

		<section class="sj-inbox__reading" class:sj-inbox__reading--active={!!store.selectedEmail && store.accountOverride === mbxParam}>
			{#if store.selectedEmail && store.accountOverride === mbxParam}
				{@render inboxError()}
				{#key JSON.stringify([mbxParam ?? accountIdVal, store.selectedEmail.id])}
					<svelte:boundary>
						<ReadingPane
							email={selectedSource ?? store.selectedEmail}
							emails={threadWithListSensitivity(store.threadEmails, store.emails)}
							mailboxes={store.mailboxes}
							currentRole={readingRole}
							quickSteps={inSharedContext ? [] : store.quickSteps}
							applyingQuickStep={store.applyingQuickStep}
							readReceiptPolicy={sharedCanSend && sharedCanMutate ? store.readReceiptPolicy : 'never'}
							onBack={closeReadingPane}
							actions={readingActions}
							accountId={mbxParam ?? accountIdVal}
							senderControlEnabled={!inSharedContext}
							mailWorkEnabled={inSharedContext}
							mailWorkCanCollaborate={!sharedReadOnly}
							composeDisabled={sharedReadOnly}
							composeDisabledReason={t('inbox.shared.read_only_tooltip')}
						/>
						{#snippet failed(error, reset)}
							<ErrorFallback
								{error}
								onRetry={reset}
								title={t('errors.reading_pane.title')}
								description={t('errors.reading_pane.body')}
							/>
						{/snippet}
					</svelte:boundary>
				{/key}
			{:else}
				<div class="sj-inbox__empty-reading">
					<EmptyState title={t('inbox.empty')} watermark={true} />
				</div>
			{/if}
		</section>
		{/if}
	</div>
</div>

<!-- Toast stack -->
<Toast />

<style>
	.sj-inbox {
		height: 100%;
		display: flex;
		flex-direction: column;
		background: var(--surface-card);
		position: relative;
		overflow: hidden;
	}

	.sj-inbox-error {
		display: flex;
		flex: none;
		align-items: center;
		gap: 8px;
		color: var(--danger-fg);
		padding: 8px 16px;
		font-size: var(--text-sm);
		background: var(--danger-bg);
		border-bottom: 1px solid var(--danger-solid);
	}
	.sj-inbox-error__icon {
		display: inline-flex;
		align-items: center;
		flex: none;
	}
	.sj-inbox-error__msg {
		flex: 1;
		min-width: 0;
	}

	/* ── Topbar ── */
	.sj-inbox__topbar {
		min-height: var(--topbar-height);
		height: auto;
		flex: none;
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-0-5) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		background: var(--surface-card);
		color: var(--text-primary);
	}

	.sj-inbox__topbar :global(.sj-inbox__folders) {
		min-width: 0;
		max-width: 46%;
	}
	.sj-inbox__folder-name {
		overflow: hidden;
		text-overflow: ellipsis;
	}

	.sj-inbox__search-row {
		display: flex;
		align-items: flex-end;
		gap: var(--space-1);
		flex: 1 1 34ch;
		min-width: 0;
	}

	.sj-inbox__search-wrap {
		flex: 1;
		min-width: 0;
		max-width: var(--drawer-width-wide);
		display: flex;
		flex-direction: column;
		gap: var(--space-0-5);
		color: var(--text-primary);
	}

	.sj-inbox__search-caption {
		display: flex;
		align-items: baseline;
		flex-wrap: wrap;
		gap: 0 var(--space-2);
		min-width: 0;
		color: var(--text-primary);
		font-size: var(--text-sm);
		font-weight: 600;
		line-height: 1.2;
	}

	.sj-inbox__search-caption label {
		flex: none;
		white-space: nowrap;
	}

	.sj-inbox__search-hint {
		color: var(--text-caption);
		font-weight: 400;
		overflow-wrap: anywhere;
		user-select: text;
	}

	.sj-inbox__search-wrap :global(input::placeholder) {
		color: var(--text-caption);
		opacity: 1;
	}

	.sj-inbox__search-field {
		position: relative;
		min-width: 0;
	}

	.sj-inbox__search-icon {
		position: absolute;
		left: var(--space-2);
		top: 50%;
		transform: translateY(-50%);
		display: inline-flex;
		align-items: center;
		color: var(--text-caption);
		pointer-events: none;
		z-index: 1;
	}

	.sj-inbox__search-wrap :global(input.sj-inbox__search-input) {
		width: 100%;
		height: var(--control-height);
		padding-inline-start: var(--space-8);
		color: var(--text-primary);
		background: var(--surface-card);
	}

	.sj-inbox__vip-chip {
		flex: none;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		padding: 0 var(--space-3);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-full);
		background: var(--surface-card);
		color: var(--text-secondary);
		font-size: var(--text-sm);
		font-weight: 600;
		cursor: pointer;
	}

	.sj-inbox__vip-chip:hover {
		background: var(--surface-hover);
	}

	.sj-inbox__vip-chip--active {
		background: var(--accent-subtle);
		border-color: var(--border-accent);
		color: var(--accent-fg-on-subtle);
	}

	.sj-inbox__topbar-actions {
		display: flex;
		align-items: center;
		justify-content: flex-end;
		flex-wrap: wrap;
		gap: var(--space-2);
		flex: 1 1 auto;
		min-width: 0;
	}

	.sj-inbox__topbar :global(.sj-select-wrap) {
		flex: 1 1 16ch;
		min-width: 0;
		max-width: var(--menu-min-width);
		color: var(--text-primary);
	}

	.sj-inbox__topbar :global(.sj-select-wrap select) {
		color: var(--text-primary);
		background: var(--surface-card);
		border-color: var(--border-default);
	}

	.sj-inbox__topbar :global(.sj-select-wrap .sj-select-caret) {
		top: 50%;
		bottom: auto;
		transform: translateY(-50%);
		color: var(--text-secondary);
	}

	.sj-inbox__saved-query, .sj-inbox__save-failed {
		margin: 0 0 var(--space-3);
		overflow-wrap: anywhere;
	}
	.sj-inbox__saved-query { font-family: var(--font-mono); }
	.sj-inbox__save-failed {
		margin: var(--space-3) 0 0;
		color: var(--danger-fg);
	}

	/* ── Quick-filter chips (#15) ── */
	.sj-search-intent-error {
		padding: var(--space-2) var(--space-3);
		color: var(--danger-fg);
		background: var(--danger-bg);
		border-bottom: 1px solid var(--border-default);
		font-size: var(--text-sm);
	}
	.sj-inbox__chips {
		flex: none;
		display: flex;
		align-items: center;
		gap: var(--space-1);
		padding: var(--space-1) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		background: var(--surface-card);
		overflow: auto hidden;
		flex-wrap: nowrap;
		overscroll-behavior-inline: contain;
	}

	.sj-inbox__chip {
		flex: none;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		font: inherit;
		font-size: var(--text-sm);
		line-height: 1.4;
		padding: 0 var(--space-3);
		border-radius: var(--radius-full);
		border: 1px solid var(--border-default);
		background: var(--surface-card);
		color: var(--text-secondary);
		cursor: pointer;
		white-space: nowrap;
	}

	.sj-inbox__chip:hover {
		background: var(--surface-hover);
	}

	.sj-inbox__chip.is-active {
		background: var(--accent-subtle);
		border-color: var(--border-accent);
		color: var(--accent-fg-on-subtle);
	}

	.sj-inbox__chip:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	/* ── Body ── */
	.sj-inbox__body {
		flex: 1;
		display: flex;
		overflow: hidden;
	}

	/* Locked-inbox full-body placeholder: BiometricUnlock fills the whole body. */
	.sj-inbox__locked {
		flex: 1;
		position: relative;
		overflow: hidden;
	}

	/* #13 shared-mailbox DANGER STATE: full-pane "access removed" (revoked grant
	   or a never-granted mbx id) — replaces the whole sidebar+list+reading body. */
	.sj-inbox__access-removed {
		flex: 1;
		display: flex;
		align-items: center;
		justify-content: center;
	}

	/* #13 context-guard SIGNAL 2: persistent info strip above the message list. */
	.sj-inbox__shared-strip {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-1) var(--space-3);
		border-bottom: 1px solid var(--border-default);
		background: var(--surface-sunken);
		color: var(--text-caption);
		font-size: var(--text-sm);
		flex: none;
	}
	.sj-inbox__shared-strip-text {
		flex: 1;
		min-width: 0;
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.sj-inbox__work-filter-bar {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		min-width: 0;
		padding: var(--space-1) var(--space-2);
		border-bottom: 1px solid var(--border-subtle);
		background: var(--surface-card);
		flex: none;
	}
	.sj-inbox__work-filters {
		display: flex;
		align-items: center;
		gap: var(--space-1);
		overflow: auto hidden;
		flex: 1 1 auto;
		flex-wrap: nowrap;
		min-width: 0;
		overscroll-behavior-inline: contain;
	}
	.sj-inbox__work-summary {
		flex: 0 0 auto;
		max-width: 40%;
		padding-inline-start: var(--space-2);
		border-inline-start: 1px solid var(--border-default);
		color: var(--text-caption);
		font-size: var(--text-sm);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.sj-inbox__work-filters button {
		flex: none;
		display: inline-flex;
		align-items: center;
		justify-content: center;
		min-width: var(--touch-target-min);
		min-height: var(--touch-target-min);
		padding: 0 var(--space-2);
		border: 1px solid var(--border-default);
		border-radius: var(--radius-sm);
		background: var(--surface-card);
		color: var(--text-secondary);
		font: inherit;
		font-size: var(--text-sm);
		white-space: nowrap;
		cursor: pointer;
	}
	.sj-inbox__work-filters button.active {
		border-color: var(--border-accent);
		background: var(--accent-subtle);
		color: var(--accent-fg-on-subtle);
	}
	.sj-inbox__work-filters button:focus-visible {
		outline: none;
		box-shadow: var(--focus-ring);
	}

	.sj-inbox__topbar :global(button:focus-visible),
	.sj-inbox__search-wrap :global(input.sj-inbox__search-input:focus-visible) {
		outline: none;
		box-shadow: var(--focus-ring);
		border-color: var(--border-accent);
	}

	/* ── List pane ── */
	.sj-inbox__recover {
		display: flex;
		align-items: center;
		flex: none;
		min-height: var(--row-height);
		padding: var(--space-2) var(--space-4);
		color: var(--text-accent);
		font-size: var(--text-sm);
		overflow-wrap: anywhere;
		text-underline-offset: var(--space-1);
	}
	.sj-inbox__recover:hover { background: var(--surface-hover); }
	.sj-inbox__recover:focus-visible { outline: var(--space-0-5) solid var(--text-accent); outline-offset: calc(-1 * var(--space-1)); }

	.sj-inbox__list {
		flex: 0 0 auto;
		width: clamp(280px, 40vw, 390px);
		border-right: 1px solid var(--border-default);
		overflow: hidden;
		display: flex;
		flex-direction: column;
	}

	.sj-inbox__views,
	.sj-inbox__range,
	.sj-inbox__read-error {
		padding: var(--space-2) var(--space-3);
		border-bottom: 1px solid var(--border-subtle);
	}

	.sj-inbox__views :global(.sj-select) {
		inline-size: 100%;
	}

	.sj-inbox__range {
		color: var(--text-caption);
		font-size: var(--text-xs);
		font-variant-numeric: tabular-nums;
	}

	.sj-inbox__read-error {
		display: flex;
		align-items: center;
		flex-wrap: wrap;
		gap: var(--space-2);
		color: var(--text-primary);
		font-size: var(--text-sm);
	}

	.sj-inbox__read-error span {
		flex: 1 1 12rem;
		overflow-wrap: anywhere;
	}

	/* ── Reading pane ── */
	.sj-inbox__reading {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		overflow: hidden;
	}

	.sj-inbox__empty-reading {
		flex: 1;
		display: flex;
		align-items: center;
		justify-content: center;
	}

	/* ── Responsive ── */
	@media (max-width: 767px), (pointer: coarse) {
		.sj-inbox__topbar :global(button),
		.sj-inbox__topbar :global(select) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
		}
		.sj-inbox__shared-strip :global(.sj-iconbtn) {
			min-width: var(--touch-target-min);
			min-height: var(--touch-target-min);
			flex-shrink: 0;
		}
	}

	@media (max-width: 767px) {
		.sj-inbox__topbar {
			padding: var(--space-1) var(--space-2);
			gap: var(--space-1);
		}
		.sj-inbox__topbar :global(.sj-inbox__folders) {
			margin-inline-end: auto;
		}
		.sj-inbox__search-row {
			flex-basis: 100%;
			max-width: none;
		}
		.sj-inbox__topbar-actions {
			flex-basis: 100%;
			gap: var(--space-1);
		}
		.sj-inbox__topbar-actions :global(.sj-select-wrap) {
			flex-basis: 15ch;
			max-width: none;
		}
		.sj-inbox__view-tabs :global(.tab) {
			padding-inline: var(--space-1);
		}
		.sj-inbox__list {
			width: 100%;
			border-right: none;
		}
		.sj-inbox__reading {
			display: none;
		}
		.sj-inbox__reading--active {
			display: flex;
			position: fixed;
			inset: 0;
			z-index: 20;
			background: var(--surface-card);
		}
	}

	@media (forced-colors: active) {
		.sj-inbox__topbar,
		.sj-inbox__chips,
		.sj-inbox__work-filter-bar,
		.sj-inbox__shared-strip {
			border-color: CanvasText;
		}
		.sj-inbox__chip,
		.sj-inbox__vip-chip,
		.sj-inbox__work-filters button,
		.sj-inbox__topbar :global(.sj-inbox__folders) {
			border-color: ButtonText;
			color: ButtonText;
		}
		.sj-inbox__chip.is-active,
		.sj-inbox__vip-chip--active,
		.sj-inbox__work-filters button.active {
			border-color: Highlight;
			color: Highlight;
		}
		.sj-inbox__search-caption,
		.sj-inbox__search-icon,
		.sj-inbox__work-summary {
			color: CanvasText;
		}
		.sj-inbox__chip:focus-visible,
		.sj-inbox__vip-chip:focus-visible,
		.sj-inbox__work-filters button:focus-visible,
		.sj-inbox__topbar :global(button:focus-visible),
		.sj-inbox__search-wrap :global(input.sj-inbox__search-input:focus-visible) {
			outline: var(--space-0-5) solid Highlight;
			outline-offset: var(--space-0-5);
			box-shadow: none;
		}
	}
</style>
