<svelte:options runes={true} />

<script lang="ts">
	// ChatApp — Task 13 shell + layout + ChannelList; Task 15 wires
	// MessageList/Composer/ThreadPane into the main pane (SplitPane's 3rd
	// region — ThreadPane slides in beside the main pane exactly like the
	// main pane slides in beside ChannelList; mobile push-view CSS lives here
	// too, matching MessageList's own mobile treatment convention).
	import { goto } from '$app/navigation';
	import { chatStore, retentionNotice } from '$lib/chat/store.svelte';
	import * as chatApi from '$lib/chat/api';
	import type { BrowseChannel, ChatWireEvent, RosterMember } from '$lib/chat/api';
	import * as meetApi from '$lib/meet/api';
	import { SvelteSet } from 'svelte/reactivity';
	import { onDestroy, onMount } from 'svelte';
	import { derived, get } from 'svelte/store';
	import { authGeneration, impersonating, registerAuthSessionTeardown, user } from '$lib/stores/auth';
	import { effectiveCaps, isGuestSession, jmapSession } from '$lib/stores/session';
	import { personalPrimary } from '$lib/offline/personalSession';
	import { visibleRoster } from '$lib/chat/visibleRoster';
	import type { Participant } from '$lib/chat/participants';
	import ChatParticipants from './ChatParticipants.svelte';
	import { subscribeEvent } from '$lib/jmap/websocket';
	import { subscribeGuestChatEvents } from '$lib/chat/guestEventSource';
	import { getWebmailSyncCoordinator } from '$lib/sync/webmail/runtime.svelte';
	import { Button, Dialog, Input, Select, EmptyState, Spinner, IconButton, Badge, Tooltip, showToast, type LocalPresence } from '$lib/components/ui';
	import Icon from '$lib/components/Icon.svelte';
	import { formatNumber, t } from '$lib/i18n';
	import ChannelList from './ChannelList.svelte';
	import MessageList from './MessageList.svelte';
	import Composer from './Composer.svelte';
	import ThreadPane from './ThreadPane.svelte';
	import PinsPanel from './PinsPanel.svelte';
	import SavedView from './SavedView.svelte';
	import MyThreadsView from './MyThreadsView.svelte';
	import SearchView from './SearchView.svelte';
	import ChannelSettingsSheet from './ChannelSettingsSheet.svelte';
	import FederationRosterSheet from './FederationRosterSheet.svelte';

	// A3.5 Task 4: deep-link target resolved by the route (src/routes/chat/
	// +page.svelte) from a chat push notification's click-through
	// (`?channel=&seq=`, service-worker.ts's chatNotificationUrl). Both null
	// on a plain mount — the effect below is then a no-op.
	let { deepLinkChannel = null, deepLinkSeq = null }: { deepLinkChannel?: number | null; deepLinkSeq?: number | null } = $props();

	let loading = $state(true);
	let bannerError = $state('');
	let presenceByUserId = $state<Record<number, LocalPresence>>({});

	function errorMessage(e: unknown): string {
		if (e instanceof chatApi.ChatError && e.detail) return e.detail;
		return t('common.error');
	}

	let sessionRevision = 0;
	let navigationRevision = 0;
	function captureSession() {
		const revision = sessionRevision;
		const generation = get(authGeneration);
		return () => revision === sessionRevision && generation === get(authGeneration);
	}

	let listRead: AbortController | null = null;
	async function loadConversations(background = false) {
		const session = captureSession();
		listRead?.abort();
		const read = new AbortController();
		listRead = read;
		const current = () => !read.signal.aborted && session();
		const navigation = navigationRevision;
		if (!background) loading = true;
		try {
			await chatStore.loadConversations({ signal: read.signal, stillCurrent: current });
			if (current() && navigation === navigationRevision) bannerError = '';
		} catch (e) {
			if (current()) bannerError = errorMessage(e);
		} finally {
			if (current()) loading = false;
			if (listRead === read) listRead = null;
		}
	}

	// [UX #17, whole-pipeline review] /auth/me now exposes the caller's own
	// numeric user id (`user_id`, straight from the validated JWT claims —
	// see authserver's session.go:Me) — chat's reducers always took p_user_id
	// from the AUTHENTICATED SESSION regardless, so server-side truth was
	// never affected by the old resolution method, but the CLIENT needs a
	// numeric id to filter itself out of a DM's roster-resolved title /
	// typing list / optimistic authorId (Task 12/15). Root fix: read it
	// straight off the session. The displayName-matching fallback below is
	// kept ONLY for an old gateway that hasn't shipped the `user_id` field
	// yet, and only for a unique match in the current session.
	async function resolveSelfUserId(current: () => boolean) {
		if ($user?.userId != null) {
			chatStore.selfUserId = $user.userId;
			return;
		}
		const actor = $user;
		if (chatStore.selfUserId != null || !actor?.displayName?.trim()) return;
		const generation = $authGeneration;
		const dm = chatStore.conversations.find((c) => c.kind !== 'channel' && c.memberIds.length > 0);
		if (!dm) return;
		try {
			const roster = await chatApi.listMembers(dm.channelId);
			if (!current() || generation !== $authGeneration || actor !== $user || chatStore.selfUserId != null) return;
			const matches = roster.filter((m) => m.displayName === actor.displayName);
			if (matches.length === 1 && !matches[0].removed && dm.memberIds.includes(matches[0].userId)) {
				chatStore.selfUserId = matches[0].userId;
			}
		} catch {
			// best-effort — leave null, retried next time conversations change
		}
	}

	function handleChatEvent(evt: ChatWireEvent) {
		if (evt.channelId === chatStore.activeChannelId &&
			['member_added', 'member_removed', 'channel_updated', 'federation_removed'].includes(evt.event)) {
			rosterRevision++;
		}
		void chatStore.applyEvent(evt).then((outcome) => {
			if (outcome?.refreshFederationRosterChannelId === chatStore.activeChannelId) refreshFedRoom();
		});
	}

	const actorKey = $derived(JSON.stringify([$authGeneration, $user?.userId, $user?.email, $user?.accountType, $user?.hasMailbox, $impersonating]));
	let guestSession = $derived($user?.accountType === 'guest' || $isGuestSession);
	$effect(() => {
		actorKey;
		void loadConversations();
		// Guests use the read-only named-event SSE rail. Members retain the
		// established JMAP WebSocket hub, including its Request-frame protocol.
		// Never open that bidirectional socket for a mailbox-less guest.
		if (guestSession) {
			let initial = true;
			return subscribeGuestChatEvents<ChatWireEvent>(handleChatEvent, () => {
				const cid = chatStore.activeChannelId;
				if (cid === null) void loadConversations();
				else if (initial) getWebmailSyncCoordinator('guest').trigger(
					{ kind: 'channel', id: String(cid) }, { consumerId: `chat:channel:${cid}` },
				);
				// Later opens arrive through the coordinator's reconnect subscription.
				initial = false;
			});
		}
		return subscribeEvent<ChatWireEvent>('ChatEvent', handleChatEvent);
	});

	// Wave 2.8 (#555): register active Chat channel on SyncCoordinator for
	// ScopeAttach/ScopeDetach, sync_wakeup, member+guest reconnect catch-up,
	// #553 non-additive resync, and scope_revoked (revokeChannelScope).
	$effect(() => {
		const cid = chatStore.activeChannelId;
		if (cid === null) return;
		actorKey;
		const coord = getWebmailSyncCoordinator(guestSession ? 'guest' : 'member');
		return chatStore.replayScopes.register(coord, cid);
	});

	$effect(() => {
		chatStore.conversations;
		let current = true;
		void resolveSelfUserId(() => current);
		return () => { current = false; };
	});

	function beginChannelNavigation() {
		const current = captureSession();
		const navigation = ++navigationRevision;
		mainView = 'conversation';
		showPinsPanel = false;
		return () => navigation === navigationRevision && current();
	}

	function selectChannel(channelId: number) {
		const current = beginChannelNavigation();
		chatStore.openChannel(channelId).catch((e) => {
			if (current()) bannerError = errorMessage(e);
		});
	}

	// ── active-channel roster (Task 15: author names/avatars, edit/delete
	// role gating, @channel/@all gating) — fetched ONCE per channel-open here
	// and threaded down to MessageList/Composer/ThreadPane, rather than each
	// of those re-fetching its own copy. ─────────────────────────────────────
	let activeRoster = $state<RosterMember[]>([]);
	let openThreadId = $state<number | null>(null);

	// ── Pillar C2 Task 7: room-federation roster, fetched the SAME way
	// activeRoster is above (once per channel-open, threaded to the header
	// badge + roster sheet) — never on every render, only when the active
	// channel is actually room-bound (federatedRoomId set). ───────────────
	let fedRoom = $state<chatApi.FederationRoomRoster | null>(null);
	let fedRequest = 0;
	let showFederationSheet = $state(false);

	/** Stale-response-guarded (Pillar C2 Task 7 review, MINOR): the channelId
	 *  is captured before the await and the response is discarded if the
	 *  active channel has since changed — a slow roster fetch for a channel
	 *  the user has already navigated away from must never clobber the NEW
	 *  active channel's fedRoom. */
	function refreshFedRoom(): void {
		const request = ++fedRequest;
		const cid = chatStore.activeChannelId;
		const conv = chatStore.conversations.find((c) => c.channelId === cid);
		if (!conv?.federatedRoomId) {
			fedRoom = null;
			return;
		}
		chatApi
			.getFederationRoomRoster(conv.channelId)
			.then((r) => {
				if (request === fedRequest && chatStore.activeChannelId === cid) {
					fedRoom = r.roomId === conv.federatedRoomId ? r : null;
				}
			})
			.catch(() => {
				if (request === fedRequest && chatStore.activeChannelId === cid) fedRoom = null;
			});
	}
	// Pillar C2 Task 7 review (MINOR): narrowed to a (channelId, roomId) key,
	// reseed-guarded the SAME way ChannelSettingsSheet's fedKey/lastKey and
	// FederationRosterSheet's lastKey already are in this codebase — a plain
	// (non-reactive) lastFedKey compared inline, NOT a bare $derived read
	// (Svelte's effect-rerun-on-dependency-change does not itself dedupe on
	// the derived's output value here — measured, not assumed): this effect
	// still reacts to every chatStore.conversations mutation (it must, to
	// notice a genuine binding change), but refreshFedRoom() itself only
	// runs when the (channelId, roomId) pair actually differs from the last
	// run — an unrelated reload (e.g. a message send bumping unreadCount)
	// that leaves this pair unchanged is a no-op.
	let lastFedKey: string | null = null;
	$effect(() => {
		const conv = chatStore.conversations.find((c) => c.channelId === chatStore.activeChannelId);
		const key = `${$authGeneration}:${chatStore.activeChannelId}:${conv?.federatedRoomId ?? ''}`;
		if (key === lastFedKey) return;
		lastFedKey = key;
		fedRoom = null;
		refreshFedRoom();
	});
	let fedActiveOrgCount = $derived(
		fedRoom?.members.filter((m) => m.state === 'active' || m.state === 'parked').length ?? 0,
	);

	// ── panels/views/settings — A3 QoL Task 16 ──────────────────────────────
	// mainView drives what the main pane renders BESIDE the ChannelList: a
	// real conversation (default) or one of the three fixed-entry/search
	// pseudo-views. Selecting a real channel always resets it to
	// 'conversation' (selectChannel below); the pins panel is a separate,
	// mutually-exclusive-with-ThreadPane SIDE panel (not a main-view swap —
	// it reuses the SAME `.chat-app__thread-region` slide-in ThreadPane uses).
	type MainView = 'conversation' | 'saved' | 'threads' | 'search';
	let mainView = $state<MainView>('conversation');
	let searchRequest = $state.raw<{ query: string; channelId: number | null }>({ query: '', channelId: null });
	let showPinsPanel = $state(false);
	let showSettingsSheet = $state(false);

	function openSaved(): void {
		navigationRevision++;
		mainView = 'saved';
		showPinsPanel = false;
		openThreadId = null;
		chatStore.activeChannelId = null;
	}
	function openThreads(): void {
		navigationRevision++;
		mainView = 'threads';
		showPinsPanel = false;
		openThreadId = null;
		chatStore.activeChannelId = null;
	}
	function openSearch(scopeChannelId: number | null, query = ''): void {
		navigationRevision++;
		mainView = 'search';
		searchRequest = { query, channelId: scopeChannelId };
		showPinsPanel = false;
		openThreadId = null;
		chatStore.activeChannelId = null;
	}
	/** The click-through every pin/save/thread/search-hit row shares (plan's
	 *  "all click-throughs → openChannelAt"): returns to the conversation view
	 *  and jumps to the target message. */
	function jumpTo(channelId: number, seq: number): void {
		const current = beginChannelNavigation();
		chatStore.openChannelAt(channelId, seq).catch((e) => {
			if (current()) bannerError = errorMessage(e);
		});
	}
	function togglePinsPanel(): void {
		showPinsPanel = !showPinsPanel;
		if (showPinsPanel) openThreadId = null;
	}

	// [UX #3, pipeline review] the chat→meet huddle bridge (spec §3.3's
	// "no-ring launch") had no SENDER anywhere in webmail — meeting_create
	// accepts chatChannelId and MessageRow already renders the receiver-side
	// call card, but nothing ever posted one. Same enabledApps gate MeetApp
	// itself reads; createMeeting's own narrower CreateMeetingResult carries
	// `slug`, so navigation reuses design #14's ONE canonical deep-link shape
	// (`/meet?slug=…`) rather than duplicating MeetApp's in-room state here.
	let meetEnabled = $derived($effectiveCaps.enabledApps.includes('meet'));
	let startingCall = $state(false);
	let callRevision = 0;
	let lastCallKey: string | undefined;
	$effect.pre(() => {
		const key = `${$authGeneration}:${chatStore.activeChannelId}:${guestSession}:${meetEnabled}:${mainView}`;
		if (key === lastCallKey) return;
		lastCallKey = key;
		callRevision++;
		startingCall = false;
	});
	onDestroy(() => { callRevision++; });
	async function startCall(channelId: number, title: string): Promise<void> {
		if (startingCall || !meetEnabled || guestSession || channelId !== chatStore.activeChannelId) return;
		const owner = callRevision;
		startingCall = true;
		try {
			const created = await meetApi.createMeeting({ title, chatChannelId: channelId });
			if (owner !== callRevision) return;
			await goto(`/meet?slug=${encodeURIComponent(created.slug)}`);
		} catch (e) {
			if (owner === callRevision) showToast(e instanceof meetApi.MeetError ? e.detail : t('common.error'));
		} finally {
			if (owner === callRevision) startingCall = false;
		}
	}

	// A3.5 Task 4: consume the route's deep-link props exactly once — reuses
	// the SAME jumpTo() every pin/save/thread/search-hit click-through already
	// uses, no separate code path. Self-limiting: the route strips the URL
	// params after resolving them, so these props never flip back to
	// non-null on their own (a real re-navigation to a fresh /chat?channel=…
	// remounts this component with new prop values, which is the intended
	// re-fire).
	let lastDeepLink: string | null = null;
	$effect(() => {
		if (deepLinkChannel == null || deepLinkSeq == null) {
			lastDeepLink = null;
			return;
		}
		const key = `${deepLinkChannel}:${deepLinkSeq}`;
		if (lastDeepLink === key) return;
		lastDeepLink = key;
		jumpTo(deepLinkChannel, deepLinkSeq);
	});
	/** Mobile back button: a Saved/Threads/Search view returns to the plain
	 *  conversation-selection state (matching the fixed rows' own "not a real
	 *  channel" semantics); a real open conversation deselects as before. */
	function handleBack(): void {
		navigationRevision++;
		if (mainView !== 'conversation') {
			mainView = 'conversation';
			return;
		}
		chatStore.activeChannelId = null;
	}

	// ── whole-pane drag-drop (Chat A2 Task 8 fix) ───────────────────────────
	// The composer strip alone used to be the only drop target: a file dropped
	// over MessageList hit no preventDefault and the browser navigated away to
	// the file, destroying draft/app state. The main pane (MessageList +
	// Composer) is now the drop target; a drop routes into the active
	// composer's own intake via bind:this — cap/accept logic stays
	// single-homed in Composer.acceptDroppedFiles, not duplicated here.
	let composerRef = $state<Composer | null>(null);
	let paneDragCounter = $state(0);

	function hasFileDrag(e: DragEvent): boolean {
		return !!e.dataTransfer?.types.includes('Files');
	}
	function handlePaneDragEnter(e: DragEvent): void {
		if (!chatStore.attachmentsEnabled || !hasFileDrag(e)) return;
		e.preventDefault();
		paneDragCounter++;
	}
	function handlePaneDragOver(e: DragEvent): void {
		if (!chatStore.attachmentsEnabled || !hasFileDrag(e)) return;
		e.preventDefault(); // required for drop to fire
	}
	function handlePaneDragLeave(e: DragEvent): void {
		if (!chatStore.attachmentsEnabled || !hasFileDrag(e)) return;
		paneDragCounter = Math.max(0, paneDragCounter - 1);
	}
	function handlePaneDrop(e: DragEvent): void {
		if (!chatStore.attachmentsEnabled) return;
		e.preventDefault();
		paneDragCounter = 0;
		composerRef?.acceptDroppedFiles(Array.from(e.dataTransfer?.files ?? []));
	}

	let activeConversation = $derived(
		chatStore.conversations.find((c) => c.channelId === chatStore.activeChannelId) ?? null,
	);

	// A session includes the login lifetime and the current grants. Subscribe
	// synchronously so a lost grant followed immediately by its return still
	// retires old dialogs and callbacks before the next paint.
	type Member = { key: string; self: number; directory: string | null };
	let member = $state.raw<Member | null>(null);
	let rosterRevision = $state(0);
	let rosterOwner = $state('');
	const rosterKey = $derived(JSON.stringify([
		member?.key, chatStore.activeChannelId, activeConversation?.memberIds, activeConversation?.kind,
		activeConversation?.federatedRemoteId, activeConversation?.federatedPeerDomain,
		activeConversation?.federatedRoomId, activeConversation?.federatedRoomRemoved,
		activeConversation?.isFederatedRoomHub, activeConversation?.hasExternalMembers,
		activeConversation != null && 'archived' in activeConversation && activeConversation.archived,
		activeConversation != null && 'removed' in activeConversation && activeConversation.removed,
		rosterRevision,
	]));
	const known = $derived(member && rosterOwner === rosterKey
		? visibleRoster(activeConversation, activeRoster, member.self) : []);
	const canEnlarge = $derived(activeConversation != null && activeConversation.kind !== 'channel' && known.length > 1);

	function retireActions() {
		member = null;
		closeDialog();
		busy = false;
		recheck = null;
		receiptRead?.abort();
		receiptRead = null;
		closeBrowse();
		joins = {};
		conversationsRead?.abort();
		conversationsRead = null;
		refreshFailed = false;
		activeRoster = [];
		rosterOwner = '';
	}
	onMount(() => {
		const unsubscribe = derived([authGeneration, user, jmapSession, impersonating],
			([generation, actor, session, acting]): Member | null => {
				const self = actor?.userId;
				const apps = session?.effectiveCapabilities?.apps;
				if (!actor || !actor.email || actor.accountType !== 'member' || !self || !Number.isSafeInteger(self) ||
					self < 1 || session?.username !== actor.email || (session.isGuest !== undefined && session.isGuest !== false) ||
					apps?.chat !== true) return null;
				const primary = personalPrimary(session);
				const directory = actor.hasMailbox && apps.contacts === true ? primary : null;
				return { key: JSON.stringify([generation, self, actor.email, acting, primary, directory]), self, directory };
			}).subscribe((next) => {
				if (member?.key === next?.key) return;
				retireActions();
				member = next;
			});
		const teardown = registerAuthSessionTeardown(retireSession);
		return () => {
			sessionRevision++;
			listRead?.abort();
			unsubscribe();
			teardown();
			retireActions();
		};
	});

	$effect(() => {
		const cid = chatStore.activeChannelId;
		const key = rosterKey;
		activeRoster = [];
		rosterOwner = '';
		if (cid == null) return;
		const controller = new AbortController();
		const current = () => !controller.signal.aborted && key === rosterKey;
		chatApi.listMembers(cid, { signal: controller.signal, stillCurrent: current }).then((roster) => {
			if (!current() || !Array.isArray(roster)) return;
			activeRoster = roster;
			rosterOwner = key;
		}).catch(() => {
			if (current()) activeRoster = [];
		});
		return () => controller.abort();
	});
	$effect(() => {
		chatStore.activeChannelId;
		openThreadId = null;
	});

	let selfRole = $derived(activeRoster.find((m) => m.userId === chatStore.selfUserId && m.removed === false)?.role);
	let canBroadcast = $derived(selfRole === 'owner' || selfRole === 'admin');
	// Task 16 makes this live: chat_conversation_list has carried postPermission
	// since Task 7/8 (api.ts's Conversation type only gained it in this task) —
	// a channel gated to admins-only posting disables the composer for anyone
	// who isn't owner/admin (BZ164 is the server-side gate this only avoids
	// bait-clicking). DMs/group_dm never carry 'admins' in practice (no route
	// ever sets post_permission there), so this is a no-op for them either way.
	let composerDisabled = $derived.by(() => {
		if (!activeConversation) return false;
		// Pillar C2 Task 7 — a kicked/scope-revoked room mirror is archive-
		// read-only (BZ213 remains the send-time enforcement; this is the
		// same honesty-affordance posture the attach-disable below uses).
		if (activeConversation.federatedRoomRemoved) return true;
		if (activeConversation.kind !== 'channel') return false;
		return (activeConversation.postPermission ?? 'all') === 'admins' && !canBroadcast;
	});

	let activeTitle = $derived.by(() => {
		if (!activeConversation) return '';
		if (activeConversation.name) return activeConversation.name;
		// Pillar C1 Task 3: a federated DM's roster has ONLY the local user
		// (the remote party is metadata, never a member row) — the normal
		// memberIds/roster resolution below would always find zero
		// counterpart names and fall back to "Direct message". Special-case
		// it BEFORE that resolution, straight off federatedRemoteId.
		if (activeConversation.federatedRemoteId) return activeConversation.federatedRemoteId;
		const names = activeConversation.memberIds
			.filter((id) => id !== chatStore.selfUserId)
			.map((id) => activeRoster.find((m) => m.userId === id)?.displayName)
			.filter((n): n is string => !!n);
		return names.length > 0 ? names.join(', ') : t('chat.list.unknownDm');
	});

	// A dismissed dialog retires its local state, while its request retains
	// the single-flight lock until the receipt and associated read settle.
	type Intent = { member: Member; roster: string; mode: 'local' | 'add' | 'external' | 'create' };
	type Outcome = 'failed' | 'denied' | 'unavailable' | 'unknown';
	let dialog = $state.raw<Intent | null>(null);
	let busy = $state(false);
	let problem = $state<Outcome | null>(null);
	let recheck = $state.raw<{ intent: Intent; channelId?: number } | null>(null);
	let receiptRead: AbortController | null = null;
	let federatedAddr = $state('');
	let createName = $state('');
	let createTopic = $state('');
	let createVisibility = $state<'public' | 'private'>('public');
	const validRemote = $derived(/^[^\s@,;<>]+@[^\s@,;<>]+$/.test(federatedAddr.trim()));

	function closeDialog() {
		dialog = null;
		federatedAddr = '';
		createName = '';
		createTopic = '';
		createVisibility = 'public';
		problem = null;
	}

	function setMode(mode: Intent['mode']) {
		if (!member || busy || recheck || (mode === 'add' && !canEnlarge)) return;
		closeDialog();
		dialog = { member, roster: rosterKey, mode };
	}
	function openAddPeopleDialog() { setMode('add'); }
	function openDmDialog() { setMode('local'); }
	function openCreate() { setMode('create'); }
	function currentDialog(intent: Intent) {
		return dialog === intent && member === intent.member &&
			((intent.mode === 'create' || intent.mode === 'external') ||
				(intent.roster === rosterKey && (intent.mode !== 'add' || canEnlarge)));
	}
	$effect(() => {
		if (dialog && !currentDialog(dialog)) closeDialog();
	});

	function statusOf(error: unknown) {
		return error && typeof error === 'object' && 'status' in error && typeof error.status === 'number' ? error.status : 0;
	}
	function outcome(status: number, external = false): Outcome {
		if (external && (status === 404 || status === 403)) return 'unavailable';
		if (status === 403) return 'denied';
		return status >= 400 && status < 500 && status !== 408 ? 'failed' : 'unknown';
	}

	function submitDm(intent: Intent, selected: Participant[] = []) {
		if (intent.mode === 'external') {
			const target = federatedAddr.trim();
			if (validRemote && !selected.length) void send(intent, (stillCurrent) => chatApi.openFederatedDM(target, stillCurrent));
			return;
		}
		if (intent.mode !== 'add' && intent.mode !== 'local') return;
		// Enlargement opens a new DM. The original members are visible but
		// immutable, and channel or federated members never become DM targets.
		const original = intent.mode === 'add' ? known.map((person) => person.id) : [];
		const fresh = selected.map((person) => person.id);
		if (!fresh.length || fresh.some((id, i) => fresh.indexOf(id) !== i || id === intent.member.self || original.includes(id))) return;
		void send(intent, (stillCurrent) => chatApi.openDM([...original, ...fresh], stillCurrent));
	}

	function submitCreate(intent: Intent) {
		const name = createName.trim();
		if (intent.mode !== 'create' || !name) return;
		void send(intent, (stillCurrent) => chatApi.createChannel({ name, topic: createTopic.trim(), visibility: createVisibility }, stillCurrent));
	}

	async function send(intent: Intent, operation: (stillCurrent: () => boolean) => Promise<{ channelId: number }>) {
		if (!currentDialog(intent) || busy || recheck) return;
		busy = true;
		problem = null;
		try {
			const { channelId } = await operation(() => member === intent.member && busy);
			if (intent.member !== member) return;
			recheck = { intent, channelId };
			await refreshReceipt(intent);
		} catch (error) {
			if (intent.member !== member) return;
			const status = statusOf(error);
			if (status === 401) return expireSession();
			const result = outcome(status, intent.mode === 'external');
			if (result === 'unknown') recheck = { intent };
			else if (currentDialog(intent)) problem = result;
		} finally {
			if (intent.member === member) busy = false;
		}
	}

	async function refreshReceipt(intent: Intent) {
		if (intent.member !== member || !recheck || receiptRead) return;
		const { channelId } = recheck;
		const read = new AbortController();
		receiptRead = read;
		problem = null;
		const live = () => !read.signal.aborted && member === intent.member;
		busy = true;
		try {
			await chatStore.loadConversations({ signal: read.signal, stillCurrent: live });
			if (!live()) return;
			// Never guess a channel from its display name after an uncertain POST.
			if (channelId && !chatStore.conversations.some((c) => c.channelId === channelId)) return;
			recheck = null;
			if (!currentDialog(intent)) return;
			closeDialog();
			if (channelId) selectChannel(channelId);
		} catch (error) {
			if (!live()) return;
			if (withdrawDeniedRead(error)) return;
			if (currentDialog(intent)) problem = 'failed';
		} finally {
			if (receiptRead === read) receiptRead = null;
			if (live()) busy = false;
		}
	}

	// Keep joins outside the read lifetime. A retry or reopen clears the
	// rows immediately without admitting another command for a pending ID.
	type JoinState = { phase: 'pending' | 'confirmed' | 'failed' | 'unknown'; revision: number };
	let showBrowse = $state(false);
	let browseList = $state<BrowseChannel[]>([]);
	let browseLoading = $state(false);
	let browseError = $state(false);
	let browseRead: AbortController | null = null;
	let joins = $state<Record<number, JoinState>>({});
	let revision = 0;
	let conversationsRead: AbortController | null = null;
	let refreshFailed = $state(false);

	function retireSession() {
		sessionRevision++;
		listRead?.abort();
		bannerError = '';
		loading = false;
		retireActions();
		mainView = 'conversation';
		searchRequest = { query: '', channelId: null };
		presenceByUserId = {};
		openThreadId = null;
		showPinsPanel = false;
		showSettingsSheet = false;
		showFederationSheet = false;
	}

	function expireSession() {
		retireSession();
		chatStore.reset();
	}

	function withdrawDeniedRead(error: unknown) {
		const status = statusOf(error);
		if (status !== 401 && status !== 403) return false;
		expireSession();
		return true;
	}

	function closeBrowse() {
		browseRead?.abort();
		browseRead = null;
		showBrowse = false;
		browseList = [];
		browseLoading = false;
		browseError = false;
	}

	function validChannels(rows: BrowseChannel[]) {
		if (!Array.isArray(rows)) return false;
		const seen = new SvelteSet<number>();
		for (const row of rows) {
			if (!row || !Number.isSafeInteger(row.channelId) || row.channelId <= 0 || seen.has(row.channelId) ||
				typeof row.name !== 'string' || !row.name.trim() || typeof row.joined !== 'boolean' ||
				!(row.topic === null || typeof row.topic === 'string') || !Number.isSafeInteger(row.memberCount) ||
				row.memberCount < 0 || ('archived' in row && row.archived) || ('removed' in row && row.removed)) return false;
			seen.add(row.channelId);
		}
		return true;
	}

	function openBrowse() {
		if (!member) return;
		showBrowse = true;
		void loadBrowse();
	}

	async function loadBrowse() {
		const owner = member;
		if (!owner || !showBrowse || browseLoading) return;
		const started = revision;
		const read = new AbortController();
		browseRead = read;
		const current = () => showBrowse && !read.signal.aborted && browseRead === read && owner === member;
		browseList = [];
		browseLoading = true;
		browseError = false;
		try {
			const rows = await chatApi.browseChannels({ signal: read.signal, stillCurrent: current });
			if (!current()) return;
			if (!validChannels(rows)) {
				browseError = true;
				return;
			}
			for (const [id, join] of Object.entries(joins)) {
				if (join.phase !== 'pending' && join.revision <= started &&
					!(join.phase === 'confirmed' && refreshFailed)) delete joins[Number(id)];
			}
			browseList = rows;
		} catch (error) {
			if (!current()) return;
			if (statusOf(error) === 401) return expireSession();
			// A refused browse hides the rows but cannot settle a pending join.
			browseError = true;
		} finally {
			if (current()) browseLoading = false;
			if (browseRead === read) browseRead = null;
		}
	}

	function joined(channel: BrowseChannel) {
		return channel.joined || joins[channel.channelId]?.phase === 'confirmed' ||
			chatStore.conversations.some((c) => c.channelId === channel.channelId);
	}

	async function refreshJoined() {
		const owner = member;
		if (!owner) return;
		conversationsRead?.abort();
		const read = new AbortController();
		conversationsRead = read;
		const current = () => !read.signal.aborted && member === owner;
		refreshFailed = false;
		try {
			await chatStore.loadConversations({ signal: read.signal, stillCurrent: current });
		} catch (error) {
			if (current() && !withdrawDeniedRead(error)) refreshFailed = true;
		} finally {
			if (conversationsRead === read) conversationsRead = null;
		}
	}

	async function joinBrowsed(channel: BrowseChannel) {
		const owner = member;
		const id = channel.channelId;
		if (!owner || !showBrowse || !browseList.includes(channel) || joined(channel) ||
			(joins[id] && joins[id].phase !== 'failed')) return;
		const request = ++revision;
		joins[id] = { phase: 'pending', revision: request };
		const current = () => owner === member && joins[id]?.revision === request;
		try {
			await chatApi.joinChannel(id, current);
		} catch (error) {
			if (!current()) return;
			const status = statusOf(error);
			if (status === 401) return expireSession();
			joins[id] = { phase: outcome(status) === 'unknown' ? 'unknown' : 'failed', revision: ++revision };
			return;
		}
		if (!current()) return;
		joins[id] = { phase: 'confirmed', revision: ++revision };
		await refreshJoined();
	}

	// Task 16: the mobile "push a full-screen main pane over the list" rule
	// (Global Constraints: "mobile = the existing push-view stack") now covers
	// the three fixed/search views too, not just a real open conversation.
	let mainPaneOpen = $derived(activeConversation != null || mainView !== 'conversation');
</script>

<div class="chat-app">
	<h1 class="sr-only">{t('app.chat')}</h1>
	{#if !dialog && busy}
		<div class="chat-app__banner" role="status">{t('common.loading')}</div>
	{:else if !dialog && recheck}
		{@const receipt = recheck}
		<div class="chat-app__banner" role="alert">
			<span>{receipt.channelId ? t('chat.action.confirmed') : t('chat.action.unknown')}</span>
			<Button variant="secondary" onclick={() => refreshReceipt(receipt.intent)}>{t('chat.action.recheck')}</Button>
		</div>
	{/if}
	{#if bannerError}
		<div class="chat-app__banner" role="alert">
			<Icon name="AlertTriangle" size={14} />
			<span>{bannerError}</span>
			<Button variant="ghost" size="sm" onclick={() => (bannerError = '')}>{t('common.close')}</Button>
		</div>
	{/if}

	{#if loading}
		<div class="chat-app__loading"><Spinner /></div>
	{:else if chatStore.conversations.length === 0}
		<div class="chat-app__empty">
			{#if guestSession}
				<EmptyState title={t('chat.empty.waiting')} />
			{:else}
				<EmptyState title={t('chat.empty.title')}>
					{#snippet action()}
						{#if member}
							<div class="chat-app__empty-actions">
							<Button variant="primary" onclick={openCreate}>{t('chat.empty.createChannel')}</Button>
							<Button variant="secondary" onclick={openDmDialog}>{t('chat.empty.newDm')}</Button>
							<Button variant="secondary" onclick={openBrowse}>{t('chat.empty.browse')}</Button>
						</div>
						{/if}
					{/snippet}
				</EmptyState>
			{/if}
		</div>
	{:else}
		<div class="chat-app__body" class:chat-app__body--conversation-open={mainPaneOpen}>
			<ChannelList
				conversations={chatStore.conversations}
				activeChannelId={chatStore.activeChannelId}
				selfUserId={chatStore.selfUserId}
				showMemberActions={member !== null}
				onSelect={selectChannel}
				onNewChannel={openCreate}
				onNewDM={openDmDialog}
				onBrowse={openBrowse}
				activeView={mainView === 'saved' ? 'saved' : mainView === 'threads' ? 'threads' : 'conversation'}
				onSelectSaved={openSaved}
				onSelectThreads={openThreads}
				onSearch={(q) => openSearch(null, q)}
				onPresenceChange={(next) => (presenceByUserId = next)}
			/>
			<!-- svelte-ignore a11y_no_static_element_interactions -->
			<div
				class="chat-app__main-pane"
				class:chat-app__main-pane--dragover={paneDragCounter > 0}
				ondragenter={handlePaneDragEnter}
				ondragover={handlePaneDragOver}
				ondragleave={handlePaneDragLeave}
				ondrop={handlePaneDrop}
			>
				{#if mainPaneOpen}
					<div class="chat-app__mobile-back">
						<Button variant="ghost" size="sm" onclick={handleBack}>
							<Icon name="ArrowLeft" size={16} />
							{t('chat.list.title')}
						</Button>
					</div>
				{/if}
				{#if mainView === 'saved'}
					<div class="chat-app__conv-header">
						<span class="chat-app__conv-title">{t('chat.saved.title')}</span>
					</div>
					<SavedView onJump={jumpTo} />
				{:else if mainView === 'threads'}
					<div class="chat-app__conv-header">
						<span class="chat-app__conv-title">{t('chat.threads.title')}</span>
					</div>
					<MyThreadsView onJump={jumpTo} />
				{:else if mainView === 'search'}
					<div class="chat-app__conv-header">
						<span class="chat-app__conv-title">{t('chat.search.title')}</span>
					</div>
					{#key searchRequest}
						<SearchView initialQuery={searchRequest.query} initialChannelId={searchRequest.channelId} onJump={jumpTo} />
					{/key}
				{:else if activeConversation}
					{@const conv = activeConversation}
					<div class="chat-app__conv-header">
						<span class="chat-app__conv-title">{activeTitle}</span>
						<!-- Guest G2: server-derived container state, independent of
						     the active roster fetch used by person-level surfaces. -->
						{#if conv.hasExternalMembers}
							<Badge label={t('chat.externalBadge')} />
						{/if}
						<!-- Pillar C1 Task 3 — the persistent federated-DM badge (a
						     phishing + records-jurisdiction signal, ExternalSenderBanner
						     precedent). Text, not just an icon+tooltip like the WORM/
						     retention badges below — the plan's own "External · {domain}"
						     wording is meant to be read, not hovered for. -->
						{#if conv.federatedPeerDomain}
							<span class="chat-app__external-badge">
								<Icon name="AlertTriangle" size={14} />
								{t('chat.header.federatedBadge', { domain: conv.federatedPeerDomain })}
							</span>
						{/if}
						<!-- Pillar C2 Task 7 — the persistent room-federation badge,
						     hub AND spoke alike (the C1 External-badge genre: a records-
						     jurisdiction signal every member org's users must see, not
						     just the room owner). fedActiveOrgCount is 0 until the
						     roster fetch resolves — same "starts empty, fills in"
						     posture as activeRoster above. -->
						{#if conv.federatedRoomId}
							<span class="chat-app__external-badge">
								<Icon name="Globe" size={14} />
								{t('chat.header.federatedRoomBadge', { n: String(fedActiveOrgCount) })}
							</span>
						{/if}
						<!-- A4a Task 13 — deliberately minimal end-user compliance surface:
						     a WORM badge for a gxp channel (legalHold is NEVER projected,
						     design review #11 — holds stay invisible to the custodians they
						     target) and a retention indicator whenever an org policy or
						     per-channel override applies. Icon + title tooltip only, no
						     inline text (Task 13's own "small badge" spec); classification
						     is never rendered raw. -->
						{#if conv.classification === 'gxp'}
							<Tooltip text={t('chat.compliance.wormChannel')}>
								<span class="chat-app__worm-badge" aria-label={t('chat.compliance.wormChannel')}>
									<Icon name="ShieldCheck" size={14} />
								</span>
							</Tooltip>
						{/if}
						{#if retentionNotice(conv.classification, conv.retentionDays)}
							{@const notice = retentionNotice(conv.classification, conv.retentionDays) ?? ''}
							<Tooltip text={notice}>
								<span class="chat-app__retention-badge" aria-label={notice}>
									<Icon name="Clock" size={14} />
								</span>
							</Tooltip>
						{/if}
						<div class="chat-app__conv-actions">
							{#if canEnlarge}
								<Button variant="ghost" size="sm" onclick={openAddPeopleDialog}>{t('chat.thread.addPeople')}</Button>
							{/if}
							{#if !guestSession && meetEnabled}
								<IconButton
									label={t('chat.header.startCall')}
									size="sm"
									disabled={startingCall}
									onclick={() => startCall(conv.channelId, activeTitle || t('meet.app.titlePlaceholder'))}
								>
									<Icon name="Video" size={16} />
								</IconButton>
							{/if}
							<IconButton label={t('chat.search.inChannel')} size="sm" onclick={() => openSearch(conv.channelId)}>
								<Icon name="Search" size={16} />
							</IconButton>
							<IconButton label={t('chat.pins.open')} size="sm" active={showPinsPanel} onclick={togglePinsPanel}>
								<Icon name="Pin" size={16} />
							</IconButton>
							{#if conv.federatedRoomId}
								<IconButton
									label={t('chat.federation.roster.title')}
									size="sm"
									active={showFederationSheet}
									onclick={() => (showFederationSheet = true)}
								>
									<Icon name="Globe" size={16} />
								</IconButton>
							{/if}
							<IconButton label={t('chat.settings.open')} size="sm" onclick={() => (showSettingsSheet = true)}>
								<Icon name="Settings" size={16} />
							</IconButton>
						</div>
					</div>
					<!-- Pillar C2 Task 7 — the kicked/scope-revoked mirror banner. ONE
					     string covers both causes (Task 5's op:'remove' AND
					     op:'room_revoked' both land as the same federatedRoomRemoved
					     marker) — non-dismissible, matching the Meet B2 consent-banner
					     posture: this is server state, not a toast the user can wave
					     away while it's still true. -->
					{#if conv.federatedRoomRemoved}
						<div class="chat-app__federation-banner" role="alert">
							<Icon name="AlertTriangle" size={14} />
							<span>{t('chat.federation.removed.banner')}</span>
						</div>
					{/if}
					<MessageList
						channelId={conv.channelId}
						roster={activeRoster}
						selfUserId={chatStore.selfUserId}
						canModerate={!guestSession && canBroadcast}
						{presenceByUserId}
						onOpenThread={(id) => {
							openThreadId = id;
							showPinsPanel = false;
						}}
					/>
					<Composer
						channelId={conv.channelId}
						canBroadcast={!guestSession && canBroadcast}
						disabled={composerDisabled}
						disabledMessage={conv.federatedRoomRemoved ? t('chat.federation.removed.composerNote') : undefined}
						noAttachments={!!conv.federatedRoomId}
						bind:this={composerRef}
					/>
				{:else}
					<div class="chat-app__placeholder">{t('chat.main.selectConversation')}</div>
				{/if}
			</div>
			{#if openThreadId != null && activeConversation}
				<div class="chat-app__thread-region">
					<ThreadPane
						parentId={openThreadId}
						channelId={activeConversation.channelId}
						roster={activeRoster}
						selfUserId={chatStore.selfUserId}
						canModerate={!guestSession && canBroadcast}
						canBroadcast={!guestSession && canBroadcast}
						{composerDisabled}
						composerDisabledMessage={activeConversation.federatedRoomRemoved
							? t('chat.federation.removed.composerNote')
							: undefined}
						noAttachments={!!activeConversation.federatedRoomId}
						{presenceByUserId}
						onClose={() => (openThreadId = null)}
					/>
				</div>
			{:else if showPinsPanel && activeConversation}
				{@const pinsConv = activeConversation}
				<div class="chat-app__thread-region">
					<PinsPanel
						channelId={pinsConv.channelId}
						roster={activeRoster}
						onClose={() => (showPinsPanel = false)}
						onJump={(seq) => jumpTo(pinsConv.channelId, seq)}
					/>
				</div>
			{/if}
		</div>
	{/if}
</div>

{#if activeConversation}
	<ChannelSettingsSheet
		open={showSettingsSheet}
		channelId={activeConversation.channelId}
		kind={activeConversation.kind}
		canManage={!guestSession && canBroadcast}
		notifLevel={activeConversation.notifLevel ?? 'all'}
		postPermission={activeConversation.postPermission ?? 'all'}
		broadcastPermission={activeConversation.broadcastPermission ?? 'admins'}
		classification={activeConversation.classification ?? 'regular'}
		retentionDays={activeConversation.retentionDays ?? null}
		federatedRoomId={activeConversation.federatedRoomId ?? null}
		isFederatedRoomHub={activeConversation.isFederatedRoomHub ?? false}
		federatedRoomRemoved={activeConversation.federatedRoomRemoved ?? false}
		roster={activeRoster}
		onClose={() => (showSettingsSheet = false)}
		onSaved={() => {
			void loadConversations(true);
			refreshFedRoom();
		}}
	/>
	<FederationRosterSheet
		open={showFederationSheet}
		channelId={activeConversation.channelId}
		canManage={!guestSession && canBroadcast}
		onClose={() => (showFederationSheet = false)}
		onChanged={refreshFedRoom}
	/>
{/if}

{#if dialog}
	{@const intent = dialog}
	<Dialog open title={intent.mode === 'create' ? t('chat.create.title') : intent.mode === 'add' ? t('chat.thread.addPeople') : t('chat.dm.title')} onClose={closeDialog}>
		<div class="chat-app__form">
			{#if intent.mode === 'create'}
				<Input label={t('chat.create.name')} bind:value={createName} disabled={busy || !!recheck} />
				<Input label={t('chat.create.topic')} bind:value={createTopic} disabled={busy || !!recheck} />
				<Select
					label={t('chat.create.visibility')} bind:value={createVisibility} disabled={busy || !!recheck}
					options={[
						{ value: 'public', label: t('chat.create.visibility.public') },
						{ value: 'private', label: t('chat.create.visibility.private') },
					]}
				/>
				<Button disabled={busy || !!recheck || !createName.trim()} onclick={() => submitCreate(intent)}>
					{t('chat.create.submit')}
				</Button>
			{:else if intent.mode !== 'add'}
				<div class="chat-app__modes">
					<Button variant="secondary" aria-pressed={intent.mode === 'local'} disabled={busy || !!recheck}
						onclick={() => { if (intent.mode !== 'local') setMode('local'); }}>{t('chat.dm.local')}</Button>
					<Button variant="secondary" aria-pressed={intent.mode === 'external'} disabled={busy || !!recheck}
						onclick={() => { if (intent.mode !== 'external') setMode('external'); }}>{t('chat.dm.external')}</Button>
				</div>
			{/if}
			{#if intent.mode === 'external'}
				<p>{t('chat.dm.federatedDivider')}</p>
				<Input label={t('chat.dm.federatedAddr')} hint={t('chat.dm.federatedAddrHint')}
					disabled={busy || !!recheck} bind:value={federatedAddr} />
				{#if federatedAddr.trim() && !validRemote}<p role="alert">{t('chat.dm.oneAddress')}</p>{/if}
				<Button disabled={busy || !!recheck || !validRemote} onclick={() => submitDm(intent)}>
					{t('chat.dm.federatedSubmit')}
				</Button>
			{:else if intent.mode !== 'create'}
				<ChatParticipants self={intent.member.self} accountId={intent.member.directory}
					{known} existing={intent.mode === 'add' ? known.map((p) => p.id) : []}
					disabled={busy || !!recheck} current={() => currentDialog(intent)}
					onExpired={expireSession} onReview={(people) => void submitDm(intent, people)} />
			{/if}
			{#if busy}
				<p role="status">{t('common.loading')}</p>
			{:else if recheck}
				<p role="alert">
					{recheck.channelId ? t('chat.action.confirmed') : t('chat.action.unknown')}
					{#if problem}{t('chat.action.refreshFailed')}{/if}
				</p>
				<Button variant="secondary" onclick={() => refreshReceipt(intent)}>{t('chat.action.recheck')}</Button>
			{:else if problem}
				<p role="alert">{problem === 'unavailable' ? t('chat.action.unavailable')
					: problem === 'denied' ? t('chat.action.denied') : intent.mode === 'create' ? t('chat.action.createFailed') : t('chat.action.failed')}</p>
			{/if}
		</div>
		{#snippet footer()}
			<Button variant="secondary" onclick={closeDialog}>{t('common.cancel')}</Button>
		{/snippet}
	</Dialog>
{/if}

<Dialog open={showBrowse && !!member} title={t('chat.browse.title')} onClose={closeBrowse} wide>
	{#if refreshFailed}
		<div class="chat-app__browse-error" role="alert">
			<span>{t('chat.action.refreshFailed')}</span>
			<Button variant="secondary" onclick={refreshJoined}>{t('chat.action.recheck')}</Button>
		</div>
	{/if}
	{#if browseLoading}
		<div role="status">{t('common.loading')}</div>
	{:else if browseError}
		<div class="chat-app__browse-error" role="alert">
			<Icon name="AlertTriangle" size={14} />
			<span>{t('chat.browse.failed')}</span>
			<Button variant="secondary" onclick={loadBrowse}>{t('common.retry')}</Button>
		</div>
	{:else if browseList.length === 0}
		<p role="status" class="chat-app__browse-empty">{t('chat.browse.empty')}</p>
	{:else}
		<ul class="chat-app__browse-list">
			{#each browseList as channel (channel.channelId)}
				{@const phase = joins[channel.channelId]?.phase}
				<li class="chat-app__browse-row" aria-busy={phase === 'pending'}>
					<div class="chat-app__browse-info">
						<span class="chat-app__browse-name">{channel.name}</span>
						{#if channel.topic}<span class="chat-app__browse-topic">{channel.topic}</span>{/if}
						<span class="chat-app__browse-count">{t('chat.browse.members', { n: formatNumber(channel.memberCount) })}</span>
						{#if phase === 'failed' && !joined(channel)}
							<span role="alert">{t('chat.browse.joinFailed')}</span>
						{:else if phase === 'unknown' && !joined(channel)}
							<span role="alert">{t('chat.browse.unknown')}</span>
						{/if}
					</div>
					{#if phase === 'pending'}
						<Button variant="secondary" disabled aria-label={t('chat.browse.joining_named', { name: channel.name })}>
							{t('chat.browse.joining')}
						</Button>
					{:else if joined(channel)}
						<span role={phase === 'confirmed' ? 'status' : undefined}>{t('chat.browse.joined')}</span>
					{:else if phase === 'unknown'}
						<Button variant="secondary" aria-label={t('chat.browse.check_named', { name: channel.name })} onclick={loadBrowse}>
							{t('chat.browse.check')}
						</Button>
					{:else}
						<Button variant="secondary" aria-label={t('chat.browse.join_named', { name: channel.name })}
							onclick={() => joinBrowsed(channel)}>{t('chat.browse.join')}</Button>
					{/if}
				</li>
			{/each}
		</ul>
	{/if}
	{#snippet footer()}
		<Button variant="secondary" onclick={closeBrowse}>{t('common.close')}</Button>
	{/snippet}
</Dialog>

<style>
	.chat-app {
		display: flex;
		flex-direction: column;
		height: 100%;
		overflow: hidden;
	}
	.chat-app__banner {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}
	.chat-app__banner span {
		flex: 1;
	}
	/* Pillar C2 Task 7 — the kicked/scope-revoked room-mirror banner. Same
	   danger tokens as .chat-app__banner but scoped under the conv-header
	   (not the whole-app banner slot above) and non-dismissible (no close
	   button) — this is server state for as long as it's true, matching the
	   Meet B2 consent-banner posture. */
	.chat-app__federation-banner {
		display: flex;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}
	.chat-app__loading,
	.chat-app__empty {
		display: flex;
		align-items: center;
		justify-content: center;
		flex: 1;
	}
	.chat-app__empty-actions {
		display: flex;
		flex-direction: column;
		gap: var(--space-2);
		align-items: stretch;
	}
	.chat-app__body {
		flex: 1;
		display: flex;
		min-height: 0;
	}
	.chat-app__main-pane {
		flex: 1;
		min-width: 0;
		display: flex;
		flex-direction: column;
		position: relative;
	}
	.chat-app__main-pane--dragover {
		outline: 2px dashed var(--accent);
		outline-offset: -4px;
	}
	.chat-app__mobile-back {
		display: none;
	}
	.chat-app__conv-header {
		display: flex;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-2);
		padding: var(--space-2) var(--space-3);
		min-height: var(--touch-target-min);
		border-bottom: 1px solid var(--border-subtle);
	}
	.chat-app__conv-title {
		font-size: var(--text-sm);
		font-weight: 600;
		color: var(--text-primary);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.chat-app__conv-actions {
		display: flex;
		align-items: center;
		gap: var(--space-0-5);
		flex: none;
	}
	.chat-app__worm-badge,
	.chat-app__retention-badge {
		display: inline-flex;
		align-items: center;
		flex: none;
		color: var(--text-caption);
	}
	/* Pillar C1 Task 3 — persistent federated-DM badge (warning tokens,
	   matching ExternalSenderBanner's 'external' variant / MessageRow's own
	   per-row badge). */
	.chat-app__external-badge {
		display: inline-flex;
		align-items: center;
		gap: var(--space-1);
		flex: none;
		padding: var(--space-0-5) var(--space-2);
		border-radius: var(--radius-full);
		background: var(--warning-bg);
		color: var(--warning-fg);
		font-size: var(--text-2xs);
		font-weight: var(--weight-semibold);
	}
	/* Desktop 3rd dock region — slides in beside the main pane exactly like
	   the main pane slides in beside ChannelList. */
	.chat-app__thread-region {
		flex-shrink: 0;
		width: clamp(280px, 32vw, 400px);
		height: 100%;
	}
	.chat-app__placeholder {
		flex: 1;
		display: flex;
		align-items: center;
		justify-content: center;
		color: var(--text-caption);
	}
	.chat-app__form {
		display: flex;
		flex-direction: column;
		gap: var(--space-3);
	}
	.chat-app__form p {
		margin: 0;
		font-size: var(--text-sm);
		color: var(--text-secondary);
		overflow-wrap: anywhere;
	}
	.chat-app__form [role='alert'] { color: var(--danger-fg); }
	.chat-app__modes {
		display: flex;
		flex-wrap: wrap;
		gap: var(--space-2);
	}
	.chat-app__modes :global([aria-pressed='true']) {
		background: var(--surface-selected);
		color: var(--accent-fg-on-subtle);
		border-color: var(--border-accent);
		font-weight: var(--weight-semibold);
	}
	.chat-app__form :global(.sj-btn) {
		height: auto;
		min-height: var(--control-height);
		white-space: normal;
		overflow-wrap: anywhere;
	}

	@media (forced-colors: active) {
		.chat-app__modes :global([aria-pressed='true']) { border: 2px solid Highlight; }
	}

	@media (max-width: 767px), (pointer: coarse) {
		.chat-app__form :global(.sj-btn),
		.chat-app__form :global(.sj-input),
		.chat-app__empty-actions :global(.sj-btn),
		.chat-app__conv-actions :global(button) {
			min-height: var(--touch-target-min);
		}
		.chat-app__conv-header, .chat-app__conv-actions {
			flex-wrap: wrap;
			max-width: 100%;
		}
	}
	.chat-app__browse-empty {
		padding: var(--space-3);
		color: var(--text-caption);
	}
	.chat-app__browse-error {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		gap: var(--space-2);
		padding: var(--space-3);
		background: var(--danger-bg);
		color: var(--danger-fg);
		font-size: var(--text-sm);
	}
	.chat-app__browse-error span {
		flex: 1;
	}
	.chat-app__browse-list {
		list-style: none;
		margin: 0;
		padding: 0;
		overflow-wrap: anywhere;
	}
	.chat-app__browse-row {
		display: flex;
		flex-wrap: wrap;
		align-items: center;
		justify-content: space-between;
		gap: var(--space-3);
		padding: var(--space-2) var(--space-1);
		border-bottom: 1px solid var(--border-subtle);
	}
	.chat-app__browse-row [role='alert'] { color: var(--danger-fg); }
	.chat-app__browse-row :global(.sj-btn), .chat-app__browse-error :global(.sj-btn) {
		height: auto;
		min-height: var(--touch-target-min);
		white-space: normal;
		overflow-wrap: anywhere;
	}
	.chat-app__browse-info {
		display: flex;
		flex-direction: column;
		gap: var(--space-0-5);
		min-width: 0;
	}
	.chat-app__browse-name {
		font-weight: 600;
		font-size: var(--text-sm);
	}
	.chat-app__browse-topic {
		font-size: var(--text-sm);
		color: var(--text-caption);
		overflow: hidden;
		text-overflow: ellipsis;
		white-space: nowrap;
	}
	.chat-app__browse-count {
		font-size: var(--text-sm);
		color: var(--text-caption);
	}

	/* Mobile: stack navigation — list ↔ conversation, matching /inbox's
	   list/reading-pane collapse rule. */
	@media (max-width: 767px) {
		.chat-app__main-pane {
			display: none;
		}
		.chat-app__body--conversation-open .chat-app__main-pane {
			display: flex;
			position: fixed;
			inset: 0;
			z-index: 20;
			background: var(--surface-card);
		}
		.chat-app__mobile-back {
			display: block;
			padding: var(--space-2);
			border-bottom: 1px solid var(--border-default);
		}
		/* ThreadPane: "mobile: pushed view" — a fixed overlay above the
		   conversation view, same push-navigation pattern as the conversation
		   pane above the channel list. */
		.chat-app__thread-region {
			position: fixed;
			inset: 0;
			z-index: 21;
			width: auto;
		}
	}
</style>
