import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor, within } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import ChatApp from './ChatApp.svelte';
import { chatStore } from '$lib/chat/store.svelte';
import type { BrowseChannel, Conversation } from '$lib/chat/api';
import { ChatError, ChatReceiptError } from '$lib/chat/api';
import * as jmap from '$lib/jmap/client';
import { jmapSession } from '$lib/stores/session';
import { reset as endLogin, user } from '$lib/stores/auth';
import { goto } from '$app/navigation';

const createMeeting = vi.fn();
vi.mock('$lib/meet/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/meet/api')>('$lib/meet/api');
	return { ...actual, createMeeting: (...a: unknown[]) => createMeeting(...a) };
});

const listConversations = vi.fn();
const listMembers = vi.fn();
const getPresence = vi.fn();
const createChannel = vi.fn();
const browseChannels = vi.fn();
const joinChannel = vi.fn();
const openDM = vi.fn();
const openFederatedDM = vi.fn();
const listMessages = vi.fn();
const searchMessages = vi.fn();
const threadMessages = vi.fn();
const sinceMessages = vi.fn();
// A3 QoL Task 15: Composer's onMount now calls chatStore.loadScheduled() (the
// "N scheduled" chip), which reaches this route whenever ChatApp mounts a
// real Composer for an open channel — stub it so that path never fires an
// unstubbed network call in this suite (the chip/queue UI itself is
// Composer.test.ts's own concern, not ChatApp's).
const listScheduled = vi.fn();
// Pillar C2 Task 7 review (M1) — ChatApp's own roster fetch for the
// header badge / roster sheet (refreshFedRoom).
const getFederationRoomRoster = vi.fn();

vi.mock('$lib/chat/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/chat/api')>('$lib/chat/api');
	return {
		...actual,
		listConversations: (...a: unknown[]) => listConversations(...a),
		listMembers: (...a: unknown[]) => listMembers(...a),
		getPresence: (...a: unknown[]) => getPresence(...a),
		createChannel: (...a: unknown[]) => createChannel(...a),
		browseChannels: (...a: unknown[]) => browseChannels(...a),
		joinChannel: (...a: unknown[]) => joinChannel(...a),
		openDM: (...a: unknown[]) => openDM(...a),
		openFederatedDM: (...a: unknown[]) => openFederatedDM(...a),
		listMessages: (...a: unknown[]) => listMessages(...a),
		searchMessages: (...a: unknown[]) => searchMessages(...a),
		threadMessages: (...a: unknown[]) => threadMessages(...a),
		sinceMessages: (...a: unknown[]) => sinceMessages(...a),
		listScheduled: (...a: unknown[]) => listScheduled(...a),
		sendTyping: vi.fn().mockResolvedValue(undefined),
		getFederationRoomRoster: (...a: unknown[]) => getFederationRoomRoster(...a),
	};
});

// capturedHandler keeps the ENVELOPE shape ({'@type', event: {...}}) —
// mirrors the MeetApp.test.ts/locks.test.ts convention: the mock's
// subscribeEvent unwraps `event` itself (the real jmap/websocket.ts hub-level
// unwrap) before forwarding to the handler ChatApp.svelte registers, so a
// test fires the same envelope shape the WS layer actually delivers.
let capturedHandler: ((envelope: Record<string, unknown>) => void) | null = null;
let websocketSubscribeCalls = 0;
vi.mock('$lib/jmap/websocket', () => ({
	disconnect: vi.fn(),
	subscribeEvent: (_type: string, handler: (event: Record<string, unknown>) => void) => {
		websocketSubscribeCalls += 1;
		capturedHandler = (envelope: Record<string, unknown>) => {
			const event = (envelope as { event?: unknown }).event;
			if (event && typeof event === 'object') handler(event as Record<string, unknown>);
		};
		return () => {
			capturedHandler = null;
		};
	},
}));

let capturedGuestHandler: ((event: Record<string, unknown>) => void) | null = null;
let capturedGuestOpen: (() => void) | null = null;
let guestEventSourceSubscribeCalls = 0;
let capturedSyncOpen: (() => void) | null = null;
vi.mock('$lib/chat/guestEventSource', () => ({
	subscribeGuestSyncWakeup: (_handler: unknown, onOpen: () => void) => {
		capturedSyncOpen = onOpen;
		return () => { capturedSyncOpen = null; };
	},
	subscribeGuestChatEvents: (handler: (event: Record<string, unknown>) => void, onOpen?: () => void) => {
		guestEventSourceSubscribeCalls += 1;
		capturedGuestHandler = handler;
		capturedGuestOpen = onOpen ?? null;
		return () => {
			capturedGuestHandler = null;
			capturedGuestOpen = null;
		};
	},
}));

function conv(over: Partial<Conversation> = {}): Conversation {
	return {
		channelId: 1,
		kind: 'channel',
		name: 'eng',
		topic: null,
		changeSeq: 5,
		lastReadSeq: 5,
		unreadCount: 0,
		hasMention: false,
		hasExternalMembers: false,
		lastMessagePreview: null,
		memberIds: [],
		...over,
	};
}

type Dir = { id: string; displayName: string; email: string };
const alex = { id: '43', displayName: 'Alex', email: 'alex.one@example.test' };
const otherAlex = { id: '44', displayName: 'Alex', email: 'alex.two@example.test' };
const members = [
	{ userId: 42, displayName: 'Me', avatarSha256: null, role: 'member', external: false, removed: false },
	{ userId: 43, displayName: 'Bob', avatarSha256: null, role: 'member', external: false, removed: false },
];

function verified(over: Record<string, unknown> = {}) {
	user.set({ email: 'me@example.test', displayName: 'Me', userId: 42, isAdmin: false, hasMailbox: true, accountType: 'member' });
	const mail = 'urn:ietf:params:jmap:mail';
	jmapSession.set({
		username: 'me@example.test', isGuest: false,
		primaryAccounts: { [mail]: '71' }, accounts: { '71': { isPersonal: true } },
		effectiveCapabilities: { apps: { chat: true, contacts: true }, features: {} }, ...over,
	} as never);
}

function directory(source: Dir[] | (() => Promise<Dir[]>)) {
	return vi.spyOn(jmap, 'jmapCall').mockImplementation(async () => {
		const list = typeof source === 'function' ? await source() : source;
		return { methodResponses: [['ContactCard/directorySearch', { accountId: '71', list }, 'people']] };
	});
}

async function emptyChat() {
	listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
	render(ChatApp);
	await screen.findByText('No channels yet');
}

async function newDm() {
	await fireEvent.click(await screen.findByRole('button', { name: 'Start a direct message' }));
	return within(await screen.findByRole('dialog'));
}

type DialogView = ReturnType<typeof within>;
function localSubmit(dialog: DialogView) {
	return dialog.getByRole('button', { name: 'Start conversation' });
}

async function search(dialog: DialogView, value: string) {
	await fireEvent.input(dialog.getByRole('searchbox', { name: 'Search by name or email' }), { target: { value } });
	await fireEvent.click(dialog.getByRole('button', { name: 'Search' }));
}

function refusal(status = 400) {
	return new ChatError({ status, code: 'unavailable', detail: 'private details' });
}

beforeEach(() => {
	vi.clearAllMocks();
	for (const endpoint of [listConversations, listMembers, createChannel, browseChannels, joinChannel, openDM, openFederatedDM]) {
		endpoint.mockReset();
	}
	capturedHandler = null;
	capturedGuestHandler = null;
	capturedGuestOpen = null;
	websocketSubscribeCalls = 0;
	guestEventSourceSubscribeCalls = 0;
	getPresence.mockResolvedValue({});
	listMembers.mockResolvedValue([]);
	listMessages.mockResolvedValue([]);
	sinceMessages.mockReset();
	listScheduled.mockResolvedValue([]);
	getFederationRoomRoster.mockResolvedValue({ roomId: 'room@hub.test', hubDomain: 'hub.test', isHub: true, removedAt: null, members: [] });
	jmapSession.set(null); // fail-closed until explicitly enabled in test
});

afterEach(() => {
	vi.clearAllMocks();
	vi.restoreAllMocks();
	chatStore.reset();
	delete (chatStore as unknown as { addAttachments?: unknown }).addAttachments;
	capturedHandler = null;
	capturedGuestHandler = null;
	capturedGuestOpen = null;
	websocketSubscribeCalls = 0;
	guestEventSourceSubscribeCalls = 0;
	jmapSession.set(null);
	user.set(null);
});

describe('ChatApp', () => {
	it('renders the first-run empty state with Create / New-DM / Browse CTAs when there are no channels', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('No channels yet')).toBeTruthy());
		expect(screen.getByText('Create a channel')).toBeTruthy();
		expect(screen.getByText('Start a direct message')).toBeTruthy();
		expect(screen.getByText('Browse channels')).toBeTruthy();
	});

	it('owns the Chat page with one level-1 heading while loading and in the empty state', async () => {
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		render(ChatApp);
		expect(screen.getByRole('heading', { level: 1, name: 'Chat' })).toBeInTheDocument();
		await waitFor(() => expect(screen.getByText('No channels yet')).toBeTruthy());
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('ignores a retired conversation failure while the same actor’s new login is loading', async () => {
		verified();
		const late = Promise.withResolvers<never>();
		const fresh = Promise.withResolvers<never>();
		const load = vi.spyOn(chatStore, 'loadConversations')
			.mockReturnValueOnce(late.promise).mockReturnValueOnce(fresh.promise);
		render(ChatApp);
		await waitFor(() => expect(load).toHaveBeenCalledTimes(1));
		endLogin();
		verified();
		await waitFor(() => expect(load).toHaveBeenCalledTimes(2));

		late.reject(refusal());
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByText('No channels yet')).toBeNull();

		fresh.reject(refusal());
		expect(await screen.findByRole('alert')).toHaveTextContent('private details');
		expect(screen.getByText('No channels yet')).toBeVisible();
	});

	it('keeps the guest reconnect load pending when the initial conversation request fails late', async () => {
		user.set({ email: 'guest@example.test', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		const initial = Promise.withResolvers<never>();
		const reconnect = Promise.withResolvers<never>();
		const load = vi.spyOn(chatStore, 'loadConversations')
			.mockReturnValueOnce(initial.promise).mockReturnValueOnce(reconnect.promise);
		render(ChatApp);
		await waitFor(() => expect(capturedGuestOpen).not.toBeNull());
		capturedGuestOpen!();
		expect(load).toHaveBeenCalledTimes(2);

		initial.reject(refusal());
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByText('Waiting for access')).toBeNull();

		reconnect.reject(refusal());
		expect(await screen.findByRole('alert')).toHaveTextContent('private details');
		expect(screen.getByText('Waiting for access')).toBeVisible();
	});

	it('does not read a late conversation error after unmount', async () => {
		const late = Promise.withResolvers<never>();
		const load = vi.spyOn(chatStore, 'loadConversations').mockReturnValueOnce(late.promise);
		const view = render(ChatApp);
		await waitFor(() => expect(load).toHaveBeenCalledTimes(1));
		await view.unmount();
		const detail = vi.fn(() => 'private details');
		late.reject(Object.defineProperty(refusal(), 'detail', { get: detail }));
		await tick();
		expect(detail).not.toHaveBeenCalled();
	});

	it('ignores a late deep-link failure after selecting the same channel successfully', async () => {
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		const late = Promise.withResolvers<never>();
		const jump = vi.spyOn(chatStore, 'openChannelAt').mockReturnValueOnce(late.promise);
		const select = vi.spyOn(chatStore, 'openChannel').mockResolvedValueOnce(undefined);
		render(ChatApp, { props: { deepLinkChannel: 1, deepLinkSeq: 4 } });
		await fireEvent.click(await screen.findByText('eng'));
		expect(jump).toHaveBeenCalledExactlyOnceWith(1, 4);
		expect(select).toHaveBeenCalledExactlyOnceWith(1);

		late.reject(refusal());
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('keeps the newer deep-link error when an earlier channel selection fails late', async () => {
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		const late = Promise.withResolvers<never>();
		const select = vi.spyOn(chatStore, 'openChannel').mockReturnValueOnce(late.promise);
		vi.spyOn(chatStore, 'openChannelAt').mockRejectedValueOnce(refusal());
		const view = render(ChatApp, { props: { deepLinkChannel: null, deepLinkSeq: null } });
		await fireEvent.click(await screen.findByText('eng'));
		expect(select).toHaveBeenCalledExactlyOnceWith(1);
		await view.rerender({ deepLinkChannel: 1, deepLinkSeq: 4 });
		expect(await screen.findByRole('alert')).toHaveTextContent('private details');

		late.reject(new Error());
		await tick();
		expect(screen.getByRole('alert')).toHaveTextContent('private details');
	});

	it('keeps a deep-link error when the initial conversation list finishes loading', async () => {
		const list = Promise.withResolvers<{ conversations: Conversation[]; attachmentsEnabled: boolean }>();
		listConversations.mockReturnValueOnce(list.promise);
		vi.spyOn(chatStore, 'openChannelAt').mockRejectedValueOnce(refusal());
		render(ChatApp, { props: { deepLinkChannel: 1, deepLinkSeq: 4 } });
		expect(await screen.findByRole('alert')).toHaveTextContent('private details');

		list.resolve({ conversations: [conv()], attachmentsEnabled: true });
		await screen.findByText('eng');
		expect(screen.getByRole('alert')).toHaveTextContent('private details');
	});

	it('ignores a pending channel selection failure after switching to search', async () => {
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		searchMessages.mockResolvedValue([]);
		const late = Promise.withResolvers<never>();
		const select = vi.spyOn(chatStore, 'openChannel').mockReturnValueOnce(late.promise);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		expect(select).toHaveBeenCalledExactlyOnceWith(1);
		const sidebar = screen.getByPlaceholderText('Search messages');
		await fireEvent.input(sidebar, { target: { value: 'report' } });
		await fireEvent.keyDown(sidebar, { key: 'Enter' });
		expect(searchMessages).toHaveBeenCalledExactlyOnceWith('report', {});

		late.reject(refusal());
		await tick();
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('discards channel selection and deep-link failures after a 401 retires chat', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		const late = Promise.withResolvers<never>();
		const jump = vi.spyOn(chatStore, 'openChannelAt').mockReturnValueOnce(late.promise);
		const select = vi.spyOn(chatStore, 'openChannel').mockReturnValueOnce(late.promise);
		render(ChatApp, { props: { deepLinkChannel: 7, deepLinkSeq: 42 } });
		await fireEvent.click(await screen.findByText('eng'));
		expect(select).toHaveBeenCalledWith(1);

		browseChannels.mockRejectedValueOnce(refusal(401));
		await fireEvent.click(screen.getByRole('button', { name: 'Browse channels' }));
		await screen.findByText('No channels yet');
		late.reject(refusal());
		await tick();
		expect(jump).toHaveBeenCalledExactlyOnceWith(7, 42);
		expect(screen.queryByRole('alert')).toBeNull();
	});

	it('renders Waiting for access without member creation actions for a guest with zero memberships', async () => {
		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: { apps: { chat: true, drive: false, meet: false }, features: { assist: false, bundles: false } },
		} as never);
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('Waiting for access')).toBeTruthy());
		expect(screen.queryByText('Create a channel')).toBeNull();
		expect(screen.queryByText('Start a direct message')).toBeNull();
		expect(screen.queryByText('Browse channels')).toBeNull();
	});

	it('uses the read-only EventSource rail for a guest and feeds its Chat events into ChatStore', async () => {
		user.set({ email: 'guest@partner.example', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: { apps: { chat: true }, features: { assist: false, bundles: false } },
		} as never);
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		const applyEvent = vi.spyOn(chatStore, 'applyEvent').mockResolvedValue({ refreshFederationRosterChannelId: null });
		const view = render(ChatApp);

		await waitFor(() => expect(guestEventSourceSubscribeCalls).toBe(1));
		expect(websocketSubscribeCalls).toBe(0);
		expect(capturedGuestHandler).not.toBeNull();
		expect(capturedGuestOpen).not.toBeNull();
		const event = { event: 'message_created', channelId: 7, messageId: 9, seq: 3 };
		capturedGuestHandler!(event);
		await waitFor(() => expect(applyEvent).toHaveBeenCalledWith(event));

		view.unmount();
		expect(capturedGuestHandler).toBeNull();
		applyEvent.mockRestore();
	});

	it('backfills missed guest messages and refreshes conversations on the initial EventSource open and every reopen', async () => {
		user.set({ email: 'guest@partner.example', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		jmapSession.set({
			isGuest: true,
			effectiveCapabilities: { apps: { chat: true }, features: { assist: false, bundles: false } },
		} as never);
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		sinceMessages
			.mockResolvedValueOnce({
				messages: [{
					messageId: 2, channelId: 7, seq: 2, authorId: 9,
					authorExternal: true, authorRemoved: false, parentMessageId: null,
					msgType: 'text', broadcast: null, body: 'missed while offline',
					editedAt: null, deletedAt: null, createdAt: '2026-07-20T00:00:00Z',
					reactions: [], mentionsMe: false, replyCount: 0, lastReplyAt: null, attachments: [],
				}],
				cursor: 2,
			})
			.mockResolvedValueOnce({ messages: [], cursor: 2 });
		render(ChatApp);

		await waitFor(() => expect(capturedGuestOpen).not.toBeNull());
		chatStore.activeChannelId = 7;
		chatStore.messagesByChannel[7] = [{
			messageId: 1, channelId: 7, seq: 1, authorId: 9,
			authorExternal: true, authorRemoved: false, parentMessageId: null,
			msgType: 'text', broadcast: null, body: 'already loaded', editedAt: null,
			deletedAt: null, createdAt: '2026-07-19T00:00:00Z', reactions: [],
			mentionsMe: false, replyCount: 0, lastReplyAt: null, attachments: [], status: 'sent',
		}];
		listConversations.mockClear();
		await waitFor(() => expect(capturedSyncOpen).not.toBeNull());
		capturedSyncOpen!();
		capturedGuestOpen!();
		await waitFor(() => expect(chatStore.messagesByChannel[7]?.map((row) => row.messageId)).toEqual([1, 2]));
		capturedSyncOpen!();
		capturedGuestOpen!();
		await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));

		expect(sinceMessages).toHaveBeenCalledTimes(2);
		const budget = expect.objectContaining({ maxRecords: 64, maxBytes: 2 * 1024 * 1024 });
		expect(sinceMessages).toHaveBeenNthCalledWith(1, 7, 1, expect.any(AbortSignal), budget);
		expect(sinceMessages).toHaveBeenNthCalledWith(2, 7, 2, expect.any(AbortSignal), budget);
	});

	it.each(['guest', 'member'] as const)('routes %s live reactions through the bounded channel replay and cancels on unmount', async (accountType) => {
		user.set({ email: 'me@example.com', isAdmin: false, hasMailbox: accountType === 'member', accountType });
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		const response = Promise.withResolvers<{ messages: []; cursor: number }>();
		sinceMessages.mockReturnValue(response.promise);
		chatStore.activeChannelId = 7;
		chatStore.applyIncrementalReplay(7, { messages: [], cursor: 15 });
		const view = render(ChatApp);
		await waitFor(() => expect(accountType === 'guest' ? capturedGuestHandler : capturedHandler).not.toBeNull());
		const evt = { event: 'reaction_added', channelId: 7, messageId: 3, seq: 3 };
		const emit = () => accountType === 'guest' ? capturedGuestHandler!(evt) : capturedHandler!({ event: evt });
		emit();
		await waitFor(() => expect(sinceMessages).toHaveBeenCalledWith(7, 2, expect.any(AbortSignal),
			expect.objectContaining({ maxRecords: 64, maxBytes: 2 * 1024 * 1024 })));
		for (let i = 0; i < 12; i++) emit();
		expect(sinceMessages).toHaveBeenCalledOnce();
		const signal = sinceMessages.mock.calls[0][2] as AbortSignal;
		view.unmount();
		expect(signal.aborted).toBe(true);
		response.resolve({ messages: [], cursor: 16 });
		await Promise.resolve();
		expect(chatStore.getReplayCursor(7)).toBe(15);
	});

	it('keeps member Chat push on the existing WebSocket subscribeEvent hub', async () => {
		user.set({ email: 'member@example.com', isAdmin: false, hasMailbox: true, accountType: 'member' });
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		render(ChatApp);

		await waitFor(() => expect(websocketSubscribeCalls).toBeGreaterThan(0));
		expect(guestEventSourceSubscribeCalls).toBe(0);
		expect(capturedHandler).not.toBeNull();
	});

	it('keeps member affordances hidden for a guest with an existing conversation even when fallback caps enable Meet', async () => {
		user.set({ email: 'pat@example.com', isAdmin: false, hasMailbox: false, accountType: 'guest' });
		jmapSession.set(null);
		listConversations.mockResolvedValue({ conversations: [conv({ kind: 'dm', name: 'Partner chat' })], attachmentsEnabled: true });
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('Partner chat')).toBeTruthy());
		expect(screen.queryByRole('button', { name: 'New channel' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'New direct message' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Browse channels' })).toBeNull();

		await fireEvent.click(screen.getByText('Partner chat'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		expect(screen.queryByRole('button', { name: 'Add people…' })).toBeNull();
		expect(screen.queryByRole('button', { name: 'Start call' })).toBeNull();
	});

	it.each([
		{ accountType: 'guest', removed: false, allowed: false },
		{ accountType: 'member', removed: true, allowed: false },
		{ accountType: 'member', removed: false, allowed: true },
	] as const)('gates timeline moderation for a $accountType with an admin roster entry (removed=$removed)', async ({ accountType, removed, allowed }) => {
		if (accountType === 'member') verified();
		else user.set({ email: 'pat@example.test', userId: 42, isAdmin: false, hasMailbox: false, accountType });
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		listMembers.mockResolvedValue([{ ...members[0], role: 'admin', removed }, members[1]]);
		listMessages.mockResolvedValue([{
			messageId: 1, channelId: 1, seq: 5, authorId: 43, authorExternal: false, authorRemoved: false,
			parentMessageId: null, msgType: 'text', broadcast: null, body: 'hello', editedAt: null,
			deletedAt: null, createdAt: '2026-07-11T00:00:00Z', reactions: [], mentionsMe: false,
			replyCount: 0, lastReplyAt: null,
		}]);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		const row = within(await screen.findByTestId('msg-1'));
		await row.findByText('Bob');
		await fireEvent.click(row.getByLabelText('More actions'));
		expect(row.queryByRole('menuitem', { name: 'Delete' }) !== null).toBe(allowed);
		expect(row.queryByRole('menuitem', { name: 'Pin message' }) !== null).toBe(allowed);
	});

	it('renders the channel list once conversations load, with a placeholder main pane', async () => {
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
		expect(screen.getByText('Select a conversation')).toBeTruthy();
	});

	it('creates a channel defaulting to public visibility', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		createChannel.mockResolvedValue({ channelId: 9 });
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('No channels yet')).toBeTruthy());
		await fireEvent.click(screen.getByText('Create a channel'));
		const nameInput = await screen.findByLabelText('Name');
		await fireEvent.input(nameInput, { target: { value: 'general' } });
		await fireEvent.click(screen.getByText('Create channel'));
		await waitFor(() => expect(createChannel).toHaveBeenCalledWith({ name: 'general', topic: '', visibility: 'public' }, expect.any(Function)));
	});

	it('browse-channels dialog lists public channels and joins one', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		browseChannels.mockResolvedValue([{ channelId: 5, name: 'random', topic: null, memberCount: 3, joined: false }]);
		joinChannel.mockResolvedValue(undefined);
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('No channels yet')).toBeTruthy());
		await fireEvent.click(screen.getAllByText('Browse channels')[0]);
		await waitFor(() => expect(screen.getByText('random')).toBeTruthy());
		await fireEvent.click(screen.getByText('Join'));
		await waitFor(() => expect(joinChannel).toHaveBeenCalledWith(5, expect.any(Function)));
	});

	it('clears stale browse rows and offers local retry after reopening with a failed load', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		browseChannels
			.mockResolvedValueOnce([{ channelId: 5, name: 'random', topic: null, memberCount: 3, joined: false }])
			.mockRejectedValueOnce(new Error('browse failed'))
			.mockResolvedValueOnce([{ channelId: 6, name: 'fresh', topic: null, memberCount: 2, joined: false }]);
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('No channels yet')).toBeTruthy());

		await fireEvent.click(screen.getAllByRole('button', { name: 'Browse channels' })[0]);
		await waitFor(() => expect(screen.getByText('random')).toBeTruthy());
		await fireEvent.click(within(screen.getByRole('dialog')).getByText('Close', { selector: 'button' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());

		await fireEvent.click(screen.getAllByRole('button', { name: 'Browse channels' })[0]);
		await waitFor(() => expect(browseChannels).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByText('random')).toBeNull());
		const dialog = screen.getByRole('dialog');
		expect(await within(dialog).findByRole('alert')).toBeVisible();
		expect(dialog.textContent).not.toMatch(/no public channels|nothing to show/i);
		const retry = within(dialog).getByRole('button', { name: /retry|try again|reload/i });
		await fireEvent.click(retry);
		await waitFor(() => expect(browseChannels).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(screen.getByText('fresh')).toBeTruthy());
		expect(screen.queryByText('random')).toBeNull();
	});

	// #901 T22. A 204 applies to exactly one channel. The read after it
	// cannot turn accepted membership into a second POST.
	describe('Channel membership', () => {
		const first = { channelId: 5, name: 'random', topic: null, memberCount: 3, joined: false };
		const second = { ...first, channelId: 6, name: 'news' };
		async function browse() {
			await fireEvent.click(screen.getByRole('button', { name: 'Browse channels' }));
			return within(await screen.findByRole('dialog'));
		}
		async function channel(name: string) {
			return within((await screen.findByText(name)).closest('li')!);
		}
		async function close() {
			await fireEvent.click(within(screen.getByRole('dialog')).getByText('Close', { selector: 'button' }));
			await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		}

		it('keeps only the current read, distinguishes empty, and exposes timeout as retryable', async () => {
			verified();
			const old = Promise.withResolvers<BrowseChannel[]>();
			browseChannels.mockReturnValueOnce(old.promise)
				.mockRejectedValueOnce(new DOMException('timeout', 'AbortError'))
				.mockResolvedValueOnce([]);
			await emptyChat();
			const loading = await browse();
			expect(loading.getByRole('status')).toHaveTextContent('Loading');
			const signal = browseChannels.mock.calls[0][0].signal as AbortSignal;
			await close();
			expect(signal.aborted).toBe(true);
			const dialog = await browse();
			expect(await dialog.findByRole('alert')).toHaveTextContent('Could not load public channels');
			await fireEvent.click(dialog.getByRole('button', { name: /retry/i }));
			expect(await dialog.findByText('No public channels yet')).toBeVisible();
			old.resolve([first]);
			await old.promise;
			expect(dialog.getByText('No public channels yet')).toBeVisible();
			expect(dialog.queryByText(first.name)).toBeNull();
		});

		it('withdraws malformed reads instead of offering a partial list or a false empty state', async () => {
			verified();
			browseChannels.mockResolvedValueOnce([first, first]).mockResolvedValueOnce([second, { ...first, joined: null }]);
			await emptyChat();
			const dialog = await browse();
			expect(await dialog.findByRole('alert')).toBeVisible();
			await fireEvent.click(dialog.getByRole('button', { name: /retry/i }));
			expect(await dialog.findByRole('alert')).toBeVisible();
			expect(dialog.queryByText(first.name)).toBeNull();
			expect(dialog.queryByText(second.name)).toBeNull();
			expect(dialog.queryByText('No public channels yet')).toBeNull();
		});

		it('locks each channel independently, preserves a confirmed join through failed refresh and retries refusal', async () => {
			verified();
			browseChannels.mockResolvedValue([first, second]);
			const join5 = Promise.withResolvers<void>();
			const join6 = Promise.withResolvers<void>();
			joinChannel.mockReturnValueOnce(join5.promise).mockReturnValueOnce(join6.promise).mockResolvedValueOnce(undefined);
			await emptyChat();
			listConversations.mockRejectedValueOnce(new Error('private details'));
			const dialog = await browse();
			const random = await channel(first.name);
			const news = await channel(second.name);
			const join = random.getByRole('button', { name: /Join/ });
			await Promise.all([fireEvent.click(join), fireEvent.click(join)]);
			expect(joinChannel).toHaveBeenCalledTimes(1);
			expect(joinChannel).toHaveBeenCalledWith(5, expect.any(Function));
			expect(random.getByRole('button', { name: /Joining/ })).toBeDisabled();
			const joinOther = news.getByRole('button', { name: /Join/ });
			expect(joinOther).toBeEnabled();
			await fireEvent.click(joinOther);
			expect(joinChannel).toHaveBeenLastCalledWith(6, expect.any(Function));
			join5.resolve();
			expect(await random.findByText('Joined')).toBeVisible();
			expect(await dialog.findByRole('alert')).toHaveTextContent('Could not refresh conversations');
			await fireEvent.click(dialog.getByRole('button', { name: 'Check conversations' }));
			await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(3));
			expect(random.getByText('Joined')).toBeVisible();
			join6.reject(refusal());
			expect(await news.findByRole('alert')).not.toHaveTextContent('private details');
			await fireEvent.click(news.getByRole('button', { name: /Join/ }));
			expect(await news.findByText('Joined')).toBeVisible();
			expect(joinChannel.mock.calls).toEqual([[5, expect.any(Function)], [6, expect.any(Function)], [6, expect.any(Function)]]);
		});

		it('keeps pending locks across reopen and ignores reads started before a confirmed join', async () => {
			verified();
			const pending = Promise.withResolvers<void>();
			const earlier = Promise.withResolvers<BrowseChannel[]>();
			browseChannels.mockResolvedValueOnce([first]).mockResolvedValueOnce([first]).mockReturnValueOnce(earlier.promise);
			joinChannel.mockReturnValueOnce(pending.promise);
			await emptyChat();
			await browse();
			await fireEvent.click((await channel(first.name)).getByRole('button', { name: /Join/ }));
			await close();
			await browse();
			expect((await channel(first.name)).getByRole('button', { name: /Joining/ })).toBeDisabled();
			await close();
			const dialog = await browse();
			pending.resolve();
			await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));
			earlier.resolve([first]);
			expect(await dialog.findByText('Joined')).toBeVisible();
			expect(joinChannel.mock.calls).toEqual([[5, expect.any(Function)]]);
		});

		it('keeps an in-flight join locked when a reopened browse is denied and retried', async () => {
			verified();
			const pending = Promise.withResolvers<void>();
			joinChannel.mockReturnValueOnce(pending.promise);
			browseChannels.mockResolvedValueOnce([first])
				.mockRejectedValueOnce(refusal(403))
				.mockResolvedValueOnce([first, second]);
			await emptyChat();
			await browse();
			await fireEvent.click((await channel(first.name)).getByRole('button', { name: /Join/ }));
			await close();
			const dialog = await browse();
			expect(await dialog.findByRole('alert')).toBeVisible();
			expect(dialog.queryByText(first.name)).toBeNull();
			await fireEvent.click(dialog.getByRole('button', { name: /retry/i }));
			const random = await channel(first.name);
			expect(random.getByRole('button', { name: /Joining/ })).toBeDisabled();
			expect((await channel(second.name)).getByRole('button', { name: /Join/ })).toBeEnabled();
			pending.resolve();
			expect(await random.findByText('Joined')).toBeVisible();
			expect(joinChannel).toHaveBeenCalledTimes(1);
		});

		it('requires a fresh membership read after an ambiguous join without replaying it', async () => {
			verified();
			browseChannels.mockResolvedValueOnce([first]).mockResolvedValueOnce([{ ...first, joined: true }]);
			joinChannel.mockRejectedValueOnce(new ChatReceiptError());
			await emptyChat();
			const dialog = await browse();
			await fireEvent.click((await channel(first.name)).getByRole('button', { name: /Join/ }));
			expect(await dialog.findByRole('alert')).toHaveTextContent('could not be confirmed');
			await fireEvent.click(dialog.getByRole('button', { name: /Check membership/ }));
			expect(await dialog.findByText('Joined')).toBeVisible();
			expect(dialog.getByText('Joined')).not.toHaveAttribute('role', 'status');
			expect(joinChannel.mock.calls).toEqual([[5, expect.any(Function)]]);
			expect(browseChannels).toHaveBeenCalledTimes(2);
		});

		it('leaves an already visible conversation non-actionable even if the browse projection lags', async () => {
			verified();
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 5 })], attachmentsEnabled: true });
			browseChannels.mockResolvedValue([first]);
			render(ChatApp);
			await screen.findByText('eng');
			await browse();
			const joinedBadge = (await channel(first.name)).getByText('Joined');
			expect(joinedBadge).toBeVisible();
			expect(joinedBadge).not.toHaveAttribute('role', 'status');
			expect(joinChannel).not.toHaveBeenCalled();
		});
	});

	it('preserves form input on channel refusal and confirms only one create while the response is pending', async () => {
		verified();
		const attempt = Promise.withResolvers<{ channelId: number }>();
		createChannel.mockReturnValueOnce(attempt.promise).mockRejectedValueOnce(new ChatReceiptError());
		await emptyChat();
		await fireEvent.click(screen.getByText('Create a channel'));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: 'Planning' } });
		await fireEvent.input(dialog.getByLabelText('Topic (optional)'), { target: { value: 'Quarter' } });
		await fireEvent.change(dialog.getByLabelText('Visibility'), { target: { value: 'private' } });
		const create = dialog.getByRole('button', { name: 'Create channel' });
		await Promise.all([fireEvent.click(create), fireEvent.click(create)]);
		expect(createChannel.mock.calls).toEqual([[{ name: 'Planning', topic: 'Quarter', visibility: 'private' }, expect.any(Function)]]);
		attempt.reject(refusal());
		expect(await dialog.findByRole('alert')).toHaveTextContent('Could not create');
		expect(dialog.getByLabelText('Name')).toHaveValue('Planning');
		expect(dialog.getByLabelText('Topic (optional)')).toHaveValue('Quarter');
		expect(dialog.getByLabelText('Visibility')).toHaveValue('private');
		await fireEvent.click(dialog.getByRole('button', { name: 'Create channel' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('outcome is unclear');
		expect(dialog.getByRole('button', { name: 'Create channel' })).toBeDisabled();
		await fireEvent.click(dialog.getByRole('button', { name: 'Check conversations' }));
		await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));
		expect(createChannel).toHaveBeenCalledTimes(2);
		expect(chatStore.activeChannelId).toBeNull();
	});

	it('keeps a confirmed creation separate from its failed readback and ignores late navigation', async () => {
		verified();
		createChannel.mockResolvedValueOnce({ channelId: 9 });
		await emptyChat();
		const retry = Promise.withResolvers<{ conversations: Conversation[]; attachmentsEnabled: boolean }>();
		listConversations.mockRejectedValueOnce(new Error('private details')).mockReturnValueOnce(retry.promise);
		await fireEvent.click(screen.getByText('Create a channel'));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: 'Planning' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Create channel' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('Saved');
		expect(dialog.getByRole('button', { name: 'Create channel' })).toBeDisabled();
		await fireEvent.click(dialog.getByRole('button', { name: 'Check conversations' }));
		await fireEvent.click(dialog.getByRole('button', { name: 'Cancel' }));
		retry.resolve({ conversations: [conv({ channelId: 9, name: 'Planning' })], attachmentsEnabled: true });
		expect(await screen.findByText('Planning')).toBeVisible();
		expect(chatStore.activeChannelId).toBeNull();
		expect(createChannel).toHaveBeenCalledTimes(1);
	});

	// #901 T22. A visible directory person is a user, distinct from mailbox 71.
	it('opens a verified DM once and keeps the selected same-name person after refusal', async () => {
		verified();
		const lookup = directory([alex, otherAlex]);
		const attempt = Promise.withResolvers<{ channelId: number }>();
		openDM.mockReturnValueOnce(attempt.promise).mockResolvedValueOnce({ channelId: 3 });
		await emptyChat();
		const dialog = await newDm();
		await search(dialog, 'Alex');
		expect(lookup).toHaveBeenCalledWith([
			['ContactCard/directorySearch', { accountId: '71', query: 'Alex', limit: 20 }, 'people'],
		], undefined, expect.any(AbortSignal), expect.any(Function));
		expect(await dialog.findByRole('button', { name: /Add Alex.*alex.two@example.test/ })).toBeVisible();
		await fireEvent.click(dialog.getByRole('button', { name: /Add Alex.*alex.one@example.test/ }));
		const submit = localSubmit(dialog);
		await Promise.all([fireEvent.click(submit), fireEvent.click(submit)]);
		expect(openDM).toHaveBeenCalledTimes(1);
		expect(openDM).toHaveBeenCalledWith([43], expect.any(Function));
		attempt.reject(refusal());
		expect(await dialog.findByRole('alert')).not.toHaveTextContent('private details');
		expect(dialog.getByRole('button', { name: /Remove Alex.*alex.one@example.test/ })).toBeVisible();
		await fireEvent.click(localSubmit(dialog));
		await waitFor(() => expect(openDM).toHaveBeenCalledTimes(2));
		expect(openDM).toHaveBeenLastCalledWith([43], expect.any(Function));
	});

	it('keeps local participant review and field values through live EN, ZH and DE switches', async () => {
		const { switchLocale, t } = await import('$lib/i18n');
		const dana = { id: '45', displayName: 'Dana', email: 'dana@example.test' };
		verified();
		directory([alex, dana]);
		await emptyChat();
		const dialog = await newDm();
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex.one@example.test/ }));
		await fireEvent.input(dialog.getByLabelText('User ID(s)'), { target: { value: '45' } });
		expect(dialog.getByRole('button', { name: /Remove Alex.*alex.one@example.test/ })).toBeVisible();
		try {
			for (const locale of ['zh', 'de', 'en'] as const) {
				await switchLocale(locale);
				await waitFor(() => expect(dialog.getByRole('button', { name: t('chat.dm.submit') })).toBeVisible());
				expect(dialog.getByRole('searchbox', { name: t('chat.people.find') })).toHaveValue('Alex');
				expect(dialog.getByLabelText(t('chat.dm.userIds'))).toHaveValue('45');
				expect(dialog.getByRole('button', {
					name: t('chat.people.remove', { person: 'Alex · alex.one@example.test' }),
				})).toBeVisible();
			}
		} finally {
			await switchLocale('en');
		}
	});

	it('clears the local selection and inputs when Contacts leaves and returns', async () => {
		const dana = { id: '45', displayName: 'Dana', email: 'dana@example.test' };
		verified();
		directory([alex, dana]);
		await emptyChat();
		let dialog = await newDm();
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex.one@example.test/ }));
		await fireEvent.input(dialog.getByLabelText('User ID(s)'), { target: { value: '45' } });
		expect(dialog.getByRole('button', { name: /Remove Alex/ })).toBeVisible();
		verified({ effectiveCapabilities: { apps: { chat: true, contacts: false }, features: {} } });
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		dialog = await newDm();
		expect(dialog.queryByRole('searchbox')).toBeNull();
		expect(dialog.queryByRole('button', { name: /Remove Alex/ })).toBeNull();
		expect(dialog.queryByLabelText('User ID(s)')).toBeNull();
		expect(localSubmit(dialog)).toBeDisabled();
		verified();
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		dialog = await newDm();
		expect(dialog.getByRole('searchbox', { name: 'Search by name or email' })).toHaveValue('');
		expect(dialog.queryByRole('button', { name: /Remove Alex/ })).toBeNull();
		await search(dialog, 'Alex');
		await dialog.findByRole('button', { name: /Add Alex.*alex.one@example.test/ });
		expect(dialog.getByLabelText('User ID(s)')).toHaveValue('');
		expect(localSubmit(dialog)).toBeDisabled();
	});

	it('withdraws a pending external DM when an expired session returns 401', async () => {
		verified();
		const pending = Promise.withResolvers<{ channelId: number }>();
		openFederatedDM.mockReturnValueOnce(pending.promise);
		await emptyChat();
		const dialog = await newDm();
		await fireEvent.click(dialog.getByRole('button', { name: 'External address' }));
		const input = dialog.getByLabelText('Address');
		await fireEvent.input(input, { target: { value: 'sample@example.test' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Message externally' }));
		expect(openFederatedDM).toHaveBeenCalledWith('sample@example.test', expect.any(Function));
		const stillCurrent = openFederatedDM.mock.calls[0][1] as () => boolean;
		expect(stillCurrent()).toBe(true);
		pending.reject(refusal(401));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.queryByRole('button', { name: 'Start a direct message' })).toBeNull();
		expect(listMembers).not.toHaveBeenCalled();
		endLogin();
		expect(stillCurrent()).toBe(false);
		verified();
		await waitFor(() => expect(screen.getByText('Start a direct message')).toBeVisible());
		const fresh = await newDm();
		expect(fresh.getByRole('searchbox', { name: 'Search by name or email' })).toHaveValue('');
		expect(fresh.queryByRole('alert')).toBeNull();
		expect(fresh.queryByLabelText('Address')).toBeNull();
		expect(openFederatedDM).toHaveBeenCalledTimes(1);
	});

	it('never lets a late emitted channel ID replace an unrelated new selection', async () => {
		verified();
		directory([alex]);
		const pending = Promise.withResolvers<{ channelId: number }>();
		openDM.mockReturnValueOnce(pending.promise);
		listConversations.mockResolvedValue({
			conversations: [
				conv({ channelId: 1, name: 'eng' }),
				conv({ channelId: 2, name: 'Design' }),
			],
			attachmentsEnabled: true,
		});
		listMembers.mockResolvedValue(members);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await waitFor(() => expect(chatStore.activeChannelId).toBe(1));
		await fireEvent.click(screen.getByRole('button', { name: 'New direct message' }));
		const dialog = within(await screen.findByRole('dialog'));
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex.one@example.test/ }));
		await fireEvent.click(localSubmit(dialog));
		expect(openDM).toHaveBeenCalledWith([43], expect.any(Function));
		await fireEvent.click(screen.getByText('Design'));
		await waitFor(() => expect(chatStore.activeChannelId).toBe(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		pending.resolve({ channelId: 3 });
		await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));
		expect(chatStore.activeChannelId).toBe(2);
	});

	// Task 15: opening a conversation mounts MessageList + Composer in the
	// main pane (replacing the Task 13 placeholder) and fetches that
	// channel's roster exactly once.
	it('opening a conversation mounts MessageList + Composer and fetches the channel roster', async () => {
		listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng' })], attachmentsEnabled: true });
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());

		await fireEvent.click(screen.getByText('eng'));

		await waitFor(() => expect(listMembers).toHaveBeenCalledWith(1, { signal: expect.any(AbortSignal), stillCurrent: expect.any(Function) }));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		expect(screen.queryByText('Select a conversation')).toBeNull();
	});

	it('keeps the composer and subscription when the same user refreshes their display name', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await fireEvent.input(await screen.findByTestId('composer-input'), { target: { value: 'unfinished' } });
		const handler = capturedHandler;
		user.update((actor) => actor && { ...actor, displayName: 'New name' });
		await tick();
		expect(capturedHandler).toBe(handler);
		expect(listConversations).toHaveBeenCalledTimes(1);
		expect(screen.getByTestId('composer-input')).toHaveValue('unfinished');
	});

	it('preserves the composer draft while saving channel settings refreshes conversations', async () => {
		const refresh = Promise.withResolvers<{ conversations: Conversation[]; attachmentsEnabled: boolean }>();
		listConversations.mockResolvedValueOnce({ conversations: [conv()], attachmentsEnabled: true })
			.mockReturnValueOnce(refresh.promise);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await fireEvent.input(await screen.findByTestId('composer-input'), { target: { value: 'unfinished' } });
		await fireEvent.click(screen.getByRole('button', { name: /settings/i }));
		await fireEvent.click(within(await screen.findByRole('dialog')).getByRole('button', { name: 'Save' }));
		expect(listConversations).toHaveBeenCalledTimes(2);
		expect(screen.getByTestId('composer-input')).toHaveValue('unfinished');
		refresh.resolve({ conversations: [conv({ name: 'renamed' })], attachmentsEnabled: true });
		await screen.findAllByText('renamed');
		expect(screen.getByTestId('composer-input')).toHaveValue('unfinished');
	});

	it('keeps the next draft and the send lock through a same-channel metadata refresh', async () => {
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		const receipt = Promise.withResolvers<Awaited<ReturnType<typeof chatStore.send>>>();
		const send = vi.spyOn(chatStore, 'send').mockReturnValue(receipt.promise);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		const input = await screen.findByTestId('composer-input');
		await fireEvent.input(input, { target: { value: 'first' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(send).toHaveBeenCalledExactlyOnceWith('first', null, [], null);
		await fireEvent.input(input, { target: { value: 'next' } });
		chatStore.conversations = [conv({ name: 'renamed' })];
		await screen.findAllByText('renamed');
		expect(input).toHaveValue('next');
		expect(screen.getByLabelText('Send')).toBeDisabled();
		await fireEvent.keyDown(input, { key: 'Enter' });
		expect(send).toHaveBeenCalledOnce();
		receipt.reject(new Error('No receipt'));
		await waitFor(() => expect(screen.getByLabelText('Send')).toBeEnabled());
		expect(screen.getByTestId('composer-input')).toHaveValue('next');
	});

	it('keeps an inline edit on a thread-only reply when conversation metadata refreshes', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		const root = {
			messageId: 1, channelId: 1, seq: 1, authorId: 43, authorExternal: false, authorRemoved: false,
			parentMessageId: null, msgType: 'text', broadcast: null, body: 'root', editedAt: null,
			deletedAt: null, createdAt: '2026-07-20T00:00:00Z', reactions: [], mentionsMe: false,
			replyCount: 1, lastReplyAt: null,
		};
		listMessages.mockResolvedValueOnce([root]);
		threadMessages.mockResolvedValue([root, {
			...root, messageId: 2, seq: 2, parentMessageId: 1, authorId: 42, body: 'reply', replyCount: 0,
		}]);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await fireEvent.click(await screen.findByLabelText('Reply in thread'));
		const reply = within(await screen.findByTestId('msg-2'));
		await fireEvent.click(reply.getByLabelText('More actions'));
		await fireEvent.click(reply.getByText('Edit'));
		await fireEvent.input(reply.getByRole('textbox'), { target: { value: 'unfinished' } });
		chatStore.conversations = [conv({ name: 'renamed' })];
		await screen.findAllByText('renamed');
		expect(threadMessages).toHaveBeenCalledExactlyOnceWith(1);
		expect(within(screen.getByTestId('msg-2')).getByRole('textbox')).toHaveValue('unfinished');
	});

	// grill Q5: a DM's header offers "Add people…"; a channel's never does.
	it('a DM conversation header offers "Add people…"; a channel does not', async () => {
		listConversations.mockResolvedValue({
			conversations: [
				conv({ channelId: 1, kind: 'channel', name: 'eng' }),
				conv({ channelId: 2, kind: 'dm', name: null, memberIds: [42, 43] }),
			],
			attachmentsEnabled: true,
		});
		listMembers.mockResolvedValue([
			{ userId: 42, displayName: 'Me', avatarSha256: null, role: 'member' },
			{ userId: 43, displayName: 'Bob', avatarSha256: null, role: 'member' },
		]);
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());

		await fireEvent.click(screen.getByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		expect(screen.queryByText('Add people…')).toBeNull();
	});

	it('shows the header External badge from hasExternalMembers even when the fetched roster has no external row', async () => {
		listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng', hasExternalMembers: true })], attachmentsEnabled: true });
		listMembers.mockResolvedValue([
			{ userId: 1, displayName: 'Me', avatarSha256: null, role: 'member', external: false, removed: false },
		]);
		const { container } = render(ChatApp);
		await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());

		await fireEvent.click(screen.getByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		expect(container.querySelector('.chat-app__conv-header')?.textContent).toContain('External');
	});

	it('shows no header External badge when hasExternalMembers is false even if a roster row is external', async () => {
		listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng' })], attachmentsEnabled: true });
		listMembers.mockResolvedValue([
			{ userId: 1, displayName: 'Pat', avatarSha256: null, role: 'member', external: true, removed: false },
		]);
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());

		await fireEvent.click(screen.getByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		expect(screen.queryByText('External')).toBeNull();
	});

	it('offers the enlarged set only after all additions are verified and keeps the original DM', async () => {
		verified();
		const original = conv({ channelId: 2, kind: 'dm', name: null, memberIds: [42, 43] });
		const enlarged = conv({ channelId: 9, kind: 'group_dm', name: null, memberIds: [42, 43, 44] });
		listConversations.mockResolvedValueOnce({ conversations: [original], attachmentsEnabled: true })
			.mockResolvedValue({ conversations: [original, enlarged], attachmentsEnabled: true });
		listMembers.mockResolvedValue(members);
		directory([{ id: '43', displayName: 'Bob', email: 'bob@example.test' }, otherAlex]);
		openDM.mockResolvedValue({ channelId: 9 });
		render(ChatApp);
		await fireEvent.click(await screen.findByText('Bob'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Add people…' }));
		const dialog = within(await screen.findByRole('dialog'));
		expect(dialog.getByText('Me')).toBeVisible();
		expect(dialog.getByText('Bob')).toBeVisible();
		await search(dialog, 'example.test');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex.two@example.test/ }));
		const numeric = dialog.getByLabelText('User ID(s)');
		for (const value of ['44,unknown', '43', '44', '999', '44,44']) {
			await fireEvent.input(numeric, { target: { value } });
			expect(dialog.getByRole('alert')).toBeVisible();
			expect(localSubmit(dialog)).toBeDisabled();
			await fireEvent.click(localSubmit(dialog));
			expect(openDM).not.toHaveBeenCalled();
		}
		expect(dialog.getByRole('button', { name: /Remove Alex.*alex.two@example.test/ })).toBeVisible();
		await fireEvent.input(numeric, { target: { value: '' } });
		await fireEvent.click(localSubmit(dialog));
		await waitFor(() => expect(openDM).toHaveBeenCalledWith([42, 43, 44], expect.any(Function)));
		await waitFor(() => expect(chatStore.activeChannelId).toBe(9));
		expect(chatStore.conversations.find((item) => item.channelId === 2)?.memberIds).toEqual([42, 43]);
	});

	it('adds people once, keeps the reviewed choice after a refusal, and retries with the original members', async () => {
		verified();
		const original = conv({ channelId: 2, kind: 'dm', name: null, memberIds: [42, 43] });
		const enlarged = conv({ channelId: 9, kind: 'group_dm', name: null, memberIds: [42, 43, 44] });
		listConversations.mockResolvedValueOnce({ conversations: [original], attachmentsEnabled: true })
			.mockResolvedValue({ conversations: [original, enlarged], attachmentsEnabled: true });
		listMembers.mockResolvedValue(members);
		directory([{ id: '43', displayName: 'Bob', email: 'bob@example.test' }, otherAlex]);
		const attempt = Promise.withResolvers<{ channelId: number }>();
		openDM.mockReturnValueOnce(attempt.promise).mockResolvedValueOnce({ channelId: 9 });
		render(ChatApp);
		await fireEvent.click(await screen.findByText('Bob'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Add people…' }));
		const dialog = within(await screen.findByRole('dialog'));
		const originalMembers = dialog.getByRole('list', { name: 'Already in the conversation' });
		expect(within(originalMembers).getByText('Me')).toBeVisible();
		expect(within(originalMembers).getByText('Bob')).toBeVisible();
		expect(within(originalMembers).queryByRole('button')).toBeNull();
		expect(dialog.queryByRole('button', { name: /Remove (Me|Bob)/ })).toBeNull();

		await search(dialog, 'example.test');
		expect(dialog.getAllByText('Already in the conversation').length).toBeGreaterThan(0);
		expect(dialog.queryByRole('button', { name: /Add Bob/ })).toBeNull();
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex\.two@example\.test/ }));
		expect(dialog.getByRole('button', { name: /Remove Alex.*alex\.two@example\.test/ })).toBeVisible();
		const submit = dialog.getByRole('button', { name: 'Start conversation' });
		await Promise.all([fireEvent.click(submit), fireEvent.click(submit)]);
		expect(openDM).toHaveBeenCalledTimes(1);
		expect(openDM).toHaveBeenCalledWith([42, 43, 44], expect.any(Function));

		attempt.reject(refusal(403));
		expect(await dialog.findByRole('alert')).toHaveTextContent('You do not have permission for this action.');
		expect(dialog.getByRole('button', { name: /Remove Alex.*alex\.two@example\.test/ })).toBeVisible();
		expect(dialog.getByRole('searchbox', { name: 'Search by name or email' })).toHaveValue('example.test');
		expect(within(dialog.getByRole('list', { name: 'Already in the conversation' })).getByText('Bob')).toBeVisible();

		await fireEvent.click(dialog.getByRole('button', { name: 'Start conversation' }));
		await waitFor(() => expect(openDM).toHaveBeenCalledTimes(2));
		expect(openDM).toHaveBeenLastCalledWith([42, 43, 44], expect.any(Function));
		await waitFor(() => expect(chatStore.activeChannelId).toBe(9));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(original.memberIds).toEqual([42, 43]);
	});

	it('checks conversations instead of replaying an uncertain Add people receipt', async () => {
		verified();
		const original = conv({ channelId: 2, kind: 'dm', name: null, memberIds: [42, 43] });
		const enlarged = conv({ channelId: 9, kind: 'group_dm', name: null, memberIds: [42, 43, 44] });
		listConversations.mockResolvedValueOnce({ conversations: [original], attachmentsEnabled: true })
			.mockResolvedValue({ conversations: [original, enlarged], attachmentsEnabled: true });
		listMembers.mockResolvedValue(members);
		directory([otherAlex]);
		openDM.mockRejectedValueOnce(refusal(503));
		render(ChatApp);
		await fireEvent.click(await screen.findByText('Bob'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Add people…' }));
		const dialog = within(await screen.findByRole('dialog'));
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex\.two@example\.test/ }));
		await fireEvent.click(dialog.getByRole('button', { name: 'Start conversation' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('The outcome is unclear');
		expect(openDM).toHaveBeenCalledTimes(1);
		expect(dialog.getByRole('button', { name: /Remove Alex.*alex\.two@example\.test/ })).toBeVisible();

		await fireEvent.click(dialog.getByRole('button', { name: 'Check conversations' }));
		await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(openDM).toHaveBeenCalledTimes(1);
		expect(chatStore.conversations.some((item) => item.channelId === 9)).toBe(true);
	});

	it.each([
		['Contacts', { effectiveCapabilities: { apps: { chat: true, contacts: false }, features: {} } }],
		['an explicit primary mailbox', { primaryAccounts: {} }],
		['a personal mailbox', { accounts: { '71': { isPersonal: false } } }],
	] as const)('never probes the directory or accepts guessed IDs without %s', async (_label, over) => {
		verified(over);
		const lookup = directory([alex]);
		await emptyChat();
		const dialog = await newDm();
		expect(dialog.queryByRole('searchbox')).toBeNull();
		expect(dialog.getByText('No verified local members are available.')).toBeVisible();
		expect(localSubmit(dialog)).toBeDisabled();
		expect(lookup).not.toHaveBeenCalled();
		expect(openDM).not.toHaveBeenCalled();
	});

	it('uses only the active verified roster when Chat is enabled without Contacts', async () => {
		verified({ effectiveCapabilities: { apps: { chat: true }, features: {} } });
		const lookup = directory([]);
		listConversations.mockResolvedValue({ conversations: [conv({ memberIds: [42, 43] })], attachmentsEnabled: true });
		listMembers.mockResolvedValue(members);
		openDM.mockResolvedValue({ channelId: 3 });
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await screen.findByTestId('composer-input');
		await fireEvent.click(screen.getByRole('button', { name: 'New direct message' }));
		const dialog = within(await screen.findByRole('dialog'));
		expect(dialog.queryByRole('searchbox')).toBeNull();
		await fireEvent.click(await dialog.findByRole('button', { name: 'Add Bob' }));
		await fireEvent.click(localSubmit(dialog));
		await waitFor(() => expect(openDM).toHaveBeenCalledWith([43], expect.any(Function)));
		expect(lookup).not.toHaveBeenCalled();
	});

	it('drops an old active roster and retires its selection on a membership change', async () => {
		verified();
		const late = Promise.withResolvers<typeof members>();
		const channel = conv({ channelId: 2, name: 'Design', memberIds: [42, 44] });
		listConversations.mockResolvedValue({ conversations: [conv({ memberIds: [42, 43] }), channel], attachmentsEnabled: true });
		listMembers.mockReturnValueOnce(late.promise).mockResolvedValue([members[0], { ...members[1], userId: 44, displayName: 'Carol' }]);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await waitFor(() => expect(listMembers).toHaveBeenCalledTimes(1));
		await fireEvent.click(screen.getByText('Design'));
		await waitFor(() => expect(listMembers).toHaveBeenCalledTimes(2));
		late.resolve(members);
		await fireEvent.click(screen.getByRole('button', { name: 'New direct message' }));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.click(await dialog.findByRole('button', { name: 'Add Carol' }));
		expect(dialog.queryByText('Bob')).toBeNull();
		chatStore.conversations = [conv({ ...channel, memberIds: [42] })];
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(openDM).not.toHaveBeenCalled();
	});

	it.each([
		['a guest session', { isGuest: true }],
		['a different JMAP owner', { username: 'other@example.test' }],
		['a disabled app', { effectiveCapabilities: { apps: { contacts: true }, features: {} } }],
	] as const)('hides member actions for %s', async (_label, over) => {
		verified(over);
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		render(ChatApp);
		await screen.findByText('eng');
		for (const name of ['New channel', 'New direct message', 'Browse channels']) {
			expect(screen.queryByRole('button', { name })).toBeNull();
		}
	});

	it('invalidates an old search when switching to external and never mixes targets', async () => {
		verified();
		const late = Promise.withResolvers<Dir[]>();
		const lookup = directory(() => late.promise);
		openFederatedDM.mockRejectedValueOnce(refusal(404));
		await emptyChat();
		const dialog = await newDm();
		await search(dialog, 'Alex');
		await fireEvent.click(dialog.getByRole('button', { name: 'External address' }));
		expect(lookup.mock.calls[0][2]?.aborted).toBe(true);
		late.resolve([alex]);
		const input = dialog.getByLabelText('Address');
		await fireEvent.input(input, { target: { value: 'one@example.test,two@example.test' } });
		expect(dialog.getByRole('button', { name: 'Message externally' })).toBeDisabled();
		await fireEvent.input(input, { target: { value: ' one@example.test ' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Message externally' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('External messaging is unavailable');
		expect(input).toHaveValue(' one@example.test ');
		expect(openFederatedDM).toHaveBeenCalledWith('one@example.test', expect.any(Function));
		expect(lookup).toHaveBeenCalledTimes(1);
		expect(openDM).not.toHaveBeenCalled();
		await fireEvent.click(dialog.getByRole('button', { name: 'In this organization' }));
		expect(dialog.queryByText('Alex')).toBeNull();
		expect(localSubmit(dialog)).toBeDisabled();
		await fireEvent.click(dialog.getByRole('button', { name: 'External address' }));
		expect(dialog.getByLabelText('Address')).toHaveValue('');
	});

	it('reruns the same sidebar search after a different query in the results pane', async () => {
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		searchMessages.mockResolvedValue([]);
		render(ChatApp);
		const sidebar = await screen.findByPlaceholderText('Search messages');
		await fireEvent.input(sidebar, { target: { value: 'first' } });
		await fireEvent.keyDown(sidebar, { key: 'Enter' });
		expect(searchMessages).toHaveBeenCalledExactlyOnceWith('first', {});
		const results = screen.getAllByPlaceholderText('Search messages').find((input) => input !== sidebar)!;
		await fireEvent.input(results, { target: { value: 'second' } });
		await fireEvent.keyDown(results, { key: 'Enter' });
		expect(searchMessages).toHaveBeenNthCalledWith(2, 'second', {});
		await fireEvent.keyDown(sidebar, { key: 'Enter' });
		expect(searchMessages).toHaveBeenNthCalledWith(3, 'first', {});
		expect(screen.queryByDisplayValue('second')).toBeNull();
	});

	it('does not resubmit a previous login’s chat search when the next conversation list loads', async () => {
		verified();
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		searchMessages.mockResolvedValue([]);
		render(ChatApp);
		const input = await screen.findByPlaceholderText('Search messages');
		await fireEvent.input(input, { target: { value: 'private query' } });
		await fireEvent.keyDown(input, { key: 'Enter' });
		await waitFor(() => expect(searchMessages).toHaveBeenCalledExactlyOnceWith('private query', {}));

		listConversations.mockResolvedValue({ conversations: [conv({ name: 'fresh room' })], attachmentsEnabled: true });
		endLogin();
		user.set({ email: 'new@example.test', displayName: 'New', userId: 77, isAdmin: false, hasMailbox: true, accountType: 'member' });
		await screen.findByText('fresh room');
		expect(screen.queryByDisplayValue('private query')).toBeNull();
		expect(searchMessages).toHaveBeenCalledTimes(1);
	});

	it('ignores the first login’s late DM after returning as the same actor', async () => {
		verified();
		directory([alex]);
		const late = Promise.withResolvers<{ channelId: number }>();
		openDM.mockReturnValueOnce(late.promise);
		await emptyChat();
		const dialog = await newDm();
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex/ }));
		await fireEvent.click(localSubmit(dialog));
		expect(openDM).toHaveBeenCalledWith([43], expect.any(Function));
		const stillCurrent = openDM.mock.calls[0][1] as () => boolean;
		expect(stillCurrent()).toBe(true);
		endLogin();
		verified();
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(stillCurrent()).toBe(false);
		await screen.findByText('No channels yet');
		const second = await newDm();
		const calls = listConversations.mock.calls.length;
		late.resolve({ channelId: 3 });
		await late.promise;
		await fireEvent.input(second.getByRole('searchbox'), { target: { value: 'Jane' } });
		expect(second.getByRole('searchbox')).toHaveValue('Jane');
		expect(chatStore.activeChannelId).toBeNull();
		expect(listConversations).toHaveBeenCalledTimes(calls);
		expect(second.queryByText('Alex')).toBeNull();
	});

	it('cannot replay a pending DM by closing and reopening its dialog', async () => {
		verified();
		directory([alex]);
		const attempt = Promise.withResolvers<{ channelId: number }>();
		openDM.mockReturnValueOnce(attempt.promise);
		await emptyChat();
		const first = await newDm();
		await search(first, 'Alex');
		await fireEvent.click(await first.findByRole('button', { name: /Add Alex.*alex.one@example.test/ }));
		await fireEvent.click(localSubmit(first));
		expect(openDM).toHaveBeenCalledWith([43], expect.any(Function));
		await fireEvent.click(first.getByRole('button', { name: 'Cancel' }));
		await fireEvent.click(screen.getByText('Start a direct message'));
		expect(screen.queryByRole('dialog')).toBeNull();
		attempt.resolve({ channelId: 3 });
		await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));
		expect(chatStore.activeChannelId).toBeNull();
		expect(openDM).toHaveBeenCalledTimes(1);
	});

	it('retains the external address when external messaging is denied', async () => {
		verified();
		openFederatedDM.mockRejectedValueOnce(refusal(403));
		await emptyChat();
		const dialog = await newDm();
		await fireEvent.click(dialog.getByRole('button', { name: 'External address' }));
		const address = dialog.getByLabelText('Address');
		await fireEvent.input(address, { target: { value: ' sample@example.test ' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Message externally' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('External messaging is unavailable for this address.');
		expect(address).toHaveValue(' sample@example.test ');
		expect(openFederatedDM).toHaveBeenCalledWith('sample@example.test', expect.any(Function));
	});

	it('submits an external DM once while the request is pending', async () => {
		verified();
		const attempt = Promise.withResolvers<{ channelId: number }>();
		openFederatedDM.mockReturnValueOnce(attempt.promise);
		await emptyChat();
		listConversations.mockResolvedValueOnce({
			conversations: [conv({
				channelId: 7, name: null, kind: 'dm', memberIds: [42],
				federatedRemoteId: 'sample@example.test', federatedPeerDomain: 'example.test'
			})],
			attachmentsEnabled: true
		});
		const dialog = await newDm();
		await fireEvent.click(dialog.getByRole('button', { name: 'External address' }));
		await fireEvent.input(dialog.getByLabelText('Address'), { target: { value: 'sample@example.test' } });
		const submit = dialog.getByRole('button', { name: 'Message externally' });
		await Promise.all([fireEvent.click(submit), fireEvent.click(submit)]);
		expect(openFederatedDM).toHaveBeenCalledExactlyOnceWith('sample@example.test', expect.any(Function));
		expect(openDM).not.toHaveBeenCalled();
		attempt.resolve({ channelId: 7 });
		await waitFor(() => expect(chatStore.activeChannelId).toBe(7));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(openFederatedDM).toHaveBeenCalledTimes(1);
	});

	it('treats an unreadable DM receipt as an unknown outcome', async () => {
		verified();
		directory([alex]);
		openDM.mockRejectedValueOnce(new ChatReceiptError('unreadable receipt'));
		await emptyChat();
		const dialog = await newDm();
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex.one@example.test/ }));
		await fireEvent.click(localSubmit(dialog));
		expect(await dialog.findByRole('alert')).toHaveTextContent('The outcome is unclear. Check your conversations before trying again.');
		expect(dialog.getByRole('button', { name: /Remove Alex.*alex.one@example.test/ })).toBeVisible();
		expect(dialog.getByRole('button', { name: 'Check conversations' })).toBeVisible();
		expect(localSubmit(dialog)).toBeDisabled();
	});

	it('refreshes conversations after a confirmed DM refresh fails', async () => {
		verified();
		directory([alex]);
		listMembers.mockResolvedValue(members);
		openDM.mockResolvedValue({ channelId: 3 });
		await emptyChat();
		listConversations.mockRejectedValueOnce(new Error('private details'))
			.mockResolvedValueOnce({ conversations: [conv({ channelId: 3, kind: 'dm', name: null, memberIds: [42, 43] })], attachmentsEnabled: true });
		const dialog = await newDm();
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex.*alex.one@example.test/ }));
		await fireEvent.click(localSubmit(dialog));
		expect(await dialog.findByRole('alert')).toBeVisible();
		await fireEvent.click(dialog.getByRole('button', { name: 'Check conversations' }));
		await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(3));
		expect((await screen.findAllByText('Bob')).length).toBeGreaterThan(0);
		expect(openDM.mock.calls).toEqual([[[43], expect.any(Function)]]);
		expect(chatStore.activeChannelId).toBe(3);
	});

	it('does not open a DM whose request resolves after unmount', async () => {
		verified();
		directory([alex]);
		const attempt = Promise.withResolvers<{ channelId: number }>();
		openDM.mockReturnValueOnce(attempt.promise);
		listConversations.mockResolvedValue({ conversations: [], attachmentsEnabled: true });
		const view = render(ChatApp);
		await screen.findByText('No channels yet');
		const dialog = await newDm();
		await search(dialog, 'Alex');
		await fireEvent.click(await dialog.findByRole('button', { name: /Add Alex/ }));
		await fireEvent.click(localSubmit(dialog));
		view.unmount();
		attempt.resolve({ channelId: 3 });
		await attempt.promise;
		expect(chatStore.activeChannelId).toBeNull();
		expect(screen.queryByRole('dialog')).toBeNull();
	});

	it('does not search the directory when the primary account has no corresponding account row', async () => {
		verified({ accounts: {} });
		const lookup = directory([alex]);
		await emptyChat();
		const dialog = await newDm();
		expect(dialog.queryByRole('searchbox')).toBeNull();
		expect(dialog.getByText('No verified local members are available.')).toBeVisible();
		expect(localSubmit(dialog)).toBeDisabled();
		expect(lookup).not.toHaveBeenCalled();
	});

	it('shows a retryable error when the directory search fails', async () => {
		verified();
		const lookup = directory(() => Promise.reject(new Error('private details')));
		await emptyChat();
		const dialog = await newDm();
		await search(dialog, 'Alex');
		expect(await dialog.findByRole('alert')).toHaveTextContent('Could not search the directory. Try again.');
		expect(dialog.queryByText('Alex')).toBeNull();
		expect(localSubmit(dialog)).toBeDisabled();
		expect(lookup).toHaveBeenCalledTimes(1);
		await search(dialog, 'Alex');
		expect(lookup).toHaveBeenCalledTimes(2);
	});
	// [UX #17, whole-pipeline review] selfUserId used to be resolved by
	// matching displayName against a fetched DM roster — wrong in
	// duplicate-displayName orgs. It now reads /auth/me's own `user_id`
	// (surfaced on the $lib/stores/auth `user` store as `userId`) directly.
	describe('selfUserId resolution (UX #17)', () => {
		it('resolves chatStore.selfUserId straight from $user.userId, with no roster fetch at all', async () => {
			user.set({ email: 'me@example.com', displayName: 'Me', isAdmin: false, hasMailbox: true, userId: 42 });
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 2, kind: 'dm', name: null, memberIds: [42, 43] })], attachmentsEnabled: true });
			render(ChatApp);

			await waitFor(() => expect(chatStore.selfUserId).toBe(42));
			expect(listMembers).not.toHaveBeenCalled();
		});

		it('a duplicate displayName in the roster never causes a wrong match once userId is known', async () => {
			// Two roster members share the SAME displayName as the caller — the
			// old displayName-matching hack would have had a 50/50 chance of
			// picking the wrong one. With userId present the roster is never
			// even consulted for self-resolution.
			user.set({ email: 'me@example.com', displayName: 'Alex', isAdmin: false, hasMailbox: true, userId: 42 });
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 2, kind: 'dm', name: null, memberIds: [42, 99] })], attachmentsEnabled: true });
			listMembers.mockResolvedValue([
				{ userId: 42, displayName: 'Alex', avatarSha256: null, role: 'member' },
				{ userId: 99, displayName: 'Alex', avatarSha256: null, role: 'member' },
			]);
			render(ChatApp);

			await waitFor(() => expect(chatStore.selfUserId).toBe(42));
		});

		it('ignores a legacy roster lookup after another login resolves the same name by ID', async () => {
			const late = Promise.withResolvers<typeof members>();
			user.set({ email: 'old@example.test', displayName: 'Me', isAdmin: false, hasMailbox: true });
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 2, kind: 'dm', name: 'Team', memberIds: [42, 43] })], attachmentsEnabled: true });
			listMembers.mockReturnValueOnce(late.promise);
			render(ChatApp);
			await waitFor(() => expect(listMembers).toHaveBeenCalledWith(2));
			endLogin();
			user.set({ email: 'new@example.test', displayName: 'Me', isAdmin: false, hasMailbox: true, userId: 77 });
			await waitFor(() => expect(chatStore.selfUserId).toBe(77));
			late.resolve(members);
			await late.promise;
			await tick();
			expect(chatStore.selfUserId).toBe(77);
		});

		it('leaves self unresolved for ambiguous legacy roster names', async () => {
			user.set({ email: 'me@example.test', displayName: 'Me', isAdmin: false, hasMailbox: true });
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 2, kind: 'dm', name: 'Team', memberIds: [42, 43] })], attachmentsEnabled: true });
			listMembers.mockResolvedValue(members.map((m) => ({ ...m, displayName: 'Me' })));
			render(ChatApp);
			await waitFor(() => expect(listMembers).toHaveBeenCalledWith(2));
			await tick();
			expect(chatStore.selfUserId).toBeNull();
		});

		it('falls back to the displayName match only when $user.userId is absent (old-gateway compatibility)', async () => {
			user.set({ email: 'me@example.com', displayName: 'Me', isAdmin: false, hasMailbox: true });
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 2, kind: 'dm', name: null, memberIds: [42, 43] })], attachmentsEnabled: true });
			listMembers.mockResolvedValue([
				{ userId: 42, displayName: 'Me', avatarSha256: null, role: 'member' },
				{ userId: 43, displayName: 'Bob', avatarSha256: null, role: 'member' },
			]);
			render(ChatApp);

			await waitFor(() => expect(chatStore.selfUserId).toBe(42));
			expect(listMembers).toHaveBeenCalledWith(2);
		});
	});

	// A3.5 Task 4: the deep-link props +page.svelte resolves from
	// ?channel=&seq= (a chat push notification's click-through) jump straight
	// to the target conversation via the same openChannelAt substrate
	// pin/save/search/My-Threads click-throughs already use.
	it('deepLinkChannel/deepLinkSeq props jump to the target conversation on mount', async () => {
		listConversations.mockResolvedValue({ conversations: [conv({ channelId: 7, name: 'eng' })], attachmentsEnabled: true });
		const openChannelAt = vi.spyOn(chatStore, 'openChannelAt').mockResolvedValue(undefined);
		render(ChatApp, { props: { deepLinkChannel: 7, deepLinkSeq: 42 } });
		await waitFor(() => expect(openChannelAt).toHaveBeenCalledWith(7, 42));
		openChannelAt.mockRestore();
	});

	it('consumes a deep link once until the route clears or changes it', async () => {
		listConversations.mockResolvedValue({ conversations: [conv()], attachmentsEnabled: true });
		const jump = vi.spyOn(chatStore, 'openChannelAt').mockResolvedValue(undefined);
		const link = { deepLinkChannel: 1, deepLinkSeq: 4 };
		const view = render(ChatApp, { props: link });
		await view.rerender(link);
		expect(jump).toHaveBeenCalledExactlyOnceWith(1, 4);
		await view.rerender({ deepLinkSeq: 5 });
		expect(jump).toHaveBeenNthCalledWith(2, 1, 5);
		await view.rerender({ deepLinkChannel: null, deepLinkSeq: null });
		await view.rerender(link);
		expect(jump).toHaveBeenNthCalledWith(3, 1, 4);
	});

	it('without deep-link props, no jump happens (plain mount is unaffected)', async () => {
		listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng' })], attachmentsEnabled: true });
		const openChannelAt = vi.spyOn(chatStore, 'openChannelAt').mockResolvedValue(undefined);
		render(ChatApp);
		await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
		expect(openChannelAt).not.toHaveBeenCalled();
		openChannelAt.mockRestore();
	});

	// T8 review blocker: drag-drop must be whole-pane, not composer-only — a
	// drop over MessageList (never touching the composer strip) must still
	// preventDefault (no browser navigation) and route into the active
	// composer's intake via composerRef.acceptDroppedFiles.
	it('dropping a file over the message-list region (not the composer) routes to the composer intake and prevents the browser navigating', async () => {
		chatStore.addAttachments = vi.fn().mockReturnValue([]);
		listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng' })], attachmentsEnabled: true });
		const { container } = render(ChatApp);
		await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());

		await fireEvent.click(screen.getByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());

		const messageListRegion = container.querySelector('.ml') as HTMLElement;
		expect(messageListRegion).toBeTruthy();
		const file = new File(['x'], 'dropped.png', { type: 'image/png' });
		const dispatched = await fireEvent.drop(messageListRegion, { dataTransfer: { types: ['Files'], files: [file] } });

		// dispatchEvent returns false when preventDefault was called on a
		// cancelable event — proof the browser did NOT navigate to the file.
		expect(dispatched).toBe(false);
		expect(chatStore.addAttachments).toHaveBeenCalledWith(1, null, [file]);
	});

	// A4a Task 13 — deliberately minimal end-user compliance surface: a WORM
	// badge for a gxp channel, a separate retention indicator whenever a
	// retention knob applies, and legalHold NEVER rendered (design review
	// #11 — not even a projected field to check here, see api.ts's Conversation).
	describe('A4a Task 13 — WORM badge + retention indicator', () => {
		it('a gxp channel header shows the WORM badge; a regular channel does not', async () => {
			listConversations.mockResolvedValue({
				conversations: [conv({ channelId: 1, name: 'records', classification: 'gxp', retentionDays: 90 })],
				attachmentsEnabled: true,
			});
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('records')).toBeTruthy());
			await fireEvent.click(screen.getByText('records'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());

			const badge = screen.getByLabelText('Compliance channel — messages cannot be edited or deleted');
			expect(badge).toBeTruthy();
			expect(badge.hasAttribute('title')).toBe(false);
		});

		it('a regular channel with no retentionDays shows neither badge', async () => {
			listConversations.mockResolvedValue({
				conversations: [conv({ channelId: 1, name: 'eng' })],
				attachmentsEnabled: true,
			});
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
			await fireEvent.click(screen.getByText('eng'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());

			expect(screen.queryByLabelText('Compliance channel — messages cannot be edited or deleted')).toBeNull();
			expect(screen.queryByLabelText(/Permanently delete messages older than/)).toBeNull();
		});

		it('a regular channel with an org retention policy shows the destroy-ceiling tooltip, not the WORM one', async () => {
			listConversations.mockResolvedValue({
				conversations: [conv({ channelId: 1, name: 'eng', retentionDays: 30 })],
				attachmentsEnabled: true,
			});
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
			await fireEvent.click(screen.getByText('eng'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());

			const retention = screen.getByLabelText('Permanently delete messages older than 30 days');
			expect(retention).toBeTruthy();
			expect(retention.hasAttribute('title')).toBe(false);
			expect(screen.queryByLabelText('Compliance channel — messages cannot be edited or deleted')).toBeNull();
		});
	});

	// [UX #3, pipeline review] the chat→meet huddle bridge (spec §3.3's
	// "no-ring launch") had no SENDER anywhere in webmail — meeting_create
	// accepts chatChannelId and MessageRow already renders the receiver-side
	// call card, but nothing ever posted one. This is the sender.
	describe('Start call (UX #3 — the chat→meet huddle bridge sender)', () => {
		it('does not navigate on a late meeting receipt after switching channels', async () => {
			jmapSession.set({ effectiveCapabilities: { apps: { chat: true, meet: true }, features: {} } } as never);
			listConversations.mockResolvedValue({ conversations: [conv(), conv({ channelId: 2, name: 'ops' })], attachmentsEnabled: true });
			const first = Promise.withResolvers<{ slug: string }>();
			createMeeting.mockReturnValueOnce(first.promise);
			render(ChatApp);
			await fireEvent.click(await screen.findByText('eng'));
			await fireEvent.click(await screen.findByLabelText('Start call'));
			expect(createMeeting).toHaveBeenCalledTimes(1);
			await fireEvent.click(screen.getByText('ops'));
			await waitFor(() => expect(chatStore.activeChannelId).toBe(2));
			first.resolve({ slug: 'old-meeting' });
			await tick();
			expect(goto).not.toHaveBeenCalled();
		});

		it('shows the Start call button in the conversation header once a channel is open when meet is enabled', async () => {
			jmapSession.set({ effectiveCapabilities: { apps: { chat: true, meet: true }, features: {} } } as never);
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng' })], attachmentsEnabled: true });
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
			expect(screen.queryByLabelText('Start call')).toBeNull(); // no channel open yet

			await fireEvent.click(screen.getByText('eng'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
			expect(screen.getByLabelText('Start call')).toBeTruthy();
		});

		it('hides the Start call button entirely when feature.meet is OFF', async () => {
			jmapSession.set({ effectiveCapabilities: { apps: { meet: false }, features: { assist: false, bundles: false } } } as never);
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng' })], attachmentsEnabled: true });
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
			await fireEvent.click(screen.getByText('eng'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
			expect(screen.queryByLabelText('Start call')).toBeNull();
		});

		it('clicking Start call creates a meeting bound to the open channel and navigates into it', async () => {
			jmapSession.set({ effectiveCapabilities: { apps: { chat: true, meet: true }, features: {} } } as never);
			listConversations.mockResolvedValue({ conversations: [conv({ channelId: 1, name: 'eng' })], attachmentsEnabled: true });
			createMeeting.mockResolvedValue({ meetingId: 5, slug: 'huddle-abc', roomName: 'room-5', chatChannelId: 1 });
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
			await fireEvent.click(screen.getByText('eng'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());

			await fireEvent.click(screen.getByLabelText('Start call'));

			await waitFor(() => expect(createMeeting).toHaveBeenCalledWith({ title: 'eng', chatChannelId: 1 }));
			await waitFor(() => expect(goto).toHaveBeenCalledWith('/meet?slug=huddle-abc'));
		});
	});

	// Pillar C2 Task 7 review (M1) — the server emits 'federation_removed'/
	// 'federation_roster' (notify_chat_state, no row of their own) but nothing
	// consumed them client-side: a kicked spoke's banner/composer-disable
	// never appeared live, and the roster/depth-warn badge never updated
	// live. This is the regression proof — reverting the ChatApp.svelte
	// subscription fix (the two event names added to the reload trigger +
	// the channel-scoped refreshFedRoom() call) makes both tests below fail.
	describe('Pillar C2 Task 7 review (M1) — live federation_removed/roster events', () => {
		it('keeps the latest organization count when the initial roster arrives after a refresh', async () => {
			const initial = Promise.withResolvers<unknown>();
			listConversations.mockResolvedValue({
				conversations: [conv({ federatedRoomId: 'room@hub.test', isFederatedRoomHub: true })], attachmentsEnabled: true,
			});
			getFederationRoomRoster.mockReturnValueOnce(initial.promise).mockResolvedValueOnce({
				roomId: 'room@hub.test', isHub: true, members: [{ state: 'active' }, { state: 'parked' }],
			});
			const { container } = render(ChatApp);
			await fireEvent.click(await screen.findByText('eng'));
			await waitFor(() => expect(getFederationRoomRoster).toHaveBeenCalledTimes(1));
			capturedHandler!({ '@type': 'ChatEvent', event: { event: 'federation_roster', channelId: 1, messageId: null, seq: null } });
			const badge = () => container.querySelector('.chat-app__external-badge');
			await waitFor(() => expect(badge()).toHaveTextContent('2'));
			initial.resolve({ roomId: 'room@hub.test', isHub: true, members: [] });
			await tick();
			expect(badge()).toHaveTextContent('2');
		});

		it('a federation_removed event for the OPEN channel reloads conversations (banner appears) and refetches that channel’s roster', async () => {
			listConversations
				.mockResolvedValueOnce({
					conversations: [conv({ channelId: 1, name: 'room', federatedRoomId: 'room@hub.test', isFederatedRoomHub: true })],
					attachmentsEnabled: true,
				})
				.mockResolvedValueOnce({
					conversations: [
						conv({
							channelId: 1,
							name: 'room',
							federatedRoomId: 'room@hub.test',
							isFederatedRoomHub: true,
							federatedRoomRemoved: true,
						}),
					],
					attachmentsEnabled: true,
				});
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('room')).toBeTruthy());
			await fireEvent.click(screen.getByText('room'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
			await waitFor(() => expect(getFederationRoomRoster).toHaveBeenCalledTimes(1));
			expect(screen.queryByText('This room was closed for your organization — it is now archive-only')).toBeNull();

			await vi.waitFor(() => expect(capturedHandler).not.toBeNull());
			capturedHandler!({ '@type': 'ChatEvent', event: { event: 'federation_removed', channelId: 1, messageId: null, seq: null } });

			await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));
			await waitFor(() =>
				expect(screen.getByText('This room was closed for your organization — it is now archive-only')).toBeTruthy(),
			);
			await waitFor(() => expect(getFederationRoomRoster).toHaveBeenCalledTimes(2));
		});

		it('a federation_roster event for a BACKGROUND channel reloads conversations but does not refetch a roster for the currently-open channel', async () => {
			listConversations.mockResolvedValue({
				conversations: [
					conv({ channelId: 1, name: 'eng' }),
					conv({ channelId: 2, name: 'room', federatedRoomId: 'other-room@hub.test', isFederatedRoomHub: true }),
				],
				attachmentsEnabled: true,
			});
			render(ChatApp);
			await waitFor(() => expect(screen.getByText('eng')).toBeTruthy());
			await fireEvent.click(screen.getByText('eng'));
			await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
			// channel 1 (open) has no federatedRoomId -> no roster fetch on open.
			expect(getFederationRoomRoster).not.toHaveBeenCalled();

			await vi.waitFor(() => expect(capturedHandler).not.toBeNull());
			capturedHandler!({ '@type': 'ChatEvent', event: { event: 'federation_roster', channelId: 2, messageId: null, seq: null } });

			await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(2));
			// the event named channel 2, not the active channel (1) -> no roster
			// fetch fired for it (the stale-response/wrong-channel guard).
			expect(getFederationRoomRoster).not.toHaveBeenCalled();
		});
	});

	it('rejects an external DM policy refusal, then opens and navigates on success', async () => {
		verified();
		openFederatedDM.mockRejectedValueOnce(refusal(403)).mockResolvedValueOnce({ channelId: 7 });
		await emptyChat();
		listConversations.mockResolvedValueOnce({
			conversations: [conv({ channelId: 7, name: null, kind: 'dm', memberIds: [42], federatedRemoteId: 'sample@example.test', federatedPeerDomain: 'example.test' })],
			attachmentsEnabled: true,
		});
		const dialog = await newDm();
		await fireEvent.click(dialog.getByRole('button', { name: 'External address' }));
		await fireEvent.input(dialog.getByLabelText('Address'), { target: { value: 'sample@example.test' } });
		const submit = dialog.getByRole('button', { name: 'Message externally' });
		await fireEvent.click(submit);
		expect(await dialog.findByRole('alert')).toHaveTextContent('External messaging is unavailable');
		await fireEvent.click(submit);
		await waitFor(() => expect(chatStore.activeChannelId).toBe(7));
		expect(openFederatedDM.mock.calls).toEqual([['sample@example.test', expect.any(Function)], ['sample@example.test', expect.any(Function)]]);
		expect(openDM).not.toHaveBeenCalled();
	});

	it('hides duplicate roster-only names from the direct-message picker', async () => {
		verified();
		listMembers.mockResolvedValue([...members, { ...members[1], userId: 44 }]);
		listConversations.mockResolvedValue({
			conversations: [conv({ channelId: 1, name: 'eng', memberIds: [42, 43, 44] })],
			attachmentsEnabled: true,
		});
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		await waitFor(() => expect(listMembers).toHaveBeenCalled());
		await fireEvent.click(screen.getByRole('button', { name: 'New direct message' }));
		const dialog = within(await screen.findByRole('dialog'));
		expect(dialog.queryByText('Bob')).toBeNull();
		expect(localSubmit(dialog)).toBeDisabled();
	});

	it('withdraws the stale chat session when a post-join refresh returns 401', async () => {
		verified();
		joinChannel.mockResolvedValue(undefined);
		browseChannels.mockResolvedValue([{ channelId: 5, name: 'random', topic: null, memberCount: 3, joined: false }]);
		listConversations.mockResolvedValue({
			conversations: [conv({ channelId: 1, name: 'eng' })],
			attachmentsEnabled: true,
		});
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'Browse channels' }));
		const dialog = within(await screen.findByRole('dialog'));
		await dialog.findByText('random');
		listConversations.mockRejectedValueOnce(refusal(401));
		await fireEvent.click(dialog.getByRole('button', { name: /join.*random/i }));
		await waitFor(() => expect(joinChannel).toHaveBeenCalledWith(5, expect.any(Function)));
		await waitFor(() => expect(screen.queryByTestId('composer-input')).toBeNull());
	});

	it('abandons a late browse after the same user signs in again', async () => {
		verified();
		const late = Promise.withResolvers<BrowseChannel[]>();
		const fresh = Promise.withResolvers<BrowseChannel[]>();
		browseChannels.mockReturnValueOnce(late.promise).mockReturnValueOnce(fresh.promise);
		await emptyChat();
		await fireEvent.click(screen.getByRole('button', { name: 'Browse channels' }));
		endLogin();
		verified();
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await fireEvent.click(await screen.findByRole('button', { name: 'Browse channels' }));
		const dialog = within(await screen.findByRole('dialog'));
		late.resolve([{ channelId: 8, name: 'late', topic: null, memberCount: 1, joined: false }]);
		await late.promise;
		fresh.resolve([{ channelId: 7, name: 'current', topic: null, memberCount: 2, joined: false }]);
		expect(await dialog.findByText('current')).toBeVisible();
		expect(dialog.queryByText('late')).toBeNull();
	});

	it('retries a 403 browse failure without stale rows', async () => {
		verified();
		browseChannels
			.mockResolvedValueOnce([{ channelId: 5, name: 'random', topic: null, memberCount: 3, joined: false }])
			.mockRejectedValueOnce(refusal(403))
			.mockResolvedValueOnce([{ channelId: 6, name: 'fresh', topic: null, memberCount: 2, joined: false }]);
		await emptyChat();
		await fireEvent.click(screen.getByRole('button', { name: 'Browse channels' }));
		let dialog = within(await screen.findByRole('dialog'));
		await dialog.findByText('random');
		await fireEvent.click(dialog.getByText('Close', { selector: 'button' }));
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		await fireEvent.click(screen.getByRole('button', { name: 'Browse channels' }));
		await waitFor(() => expect(browseChannels).toHaveBeenCalledTimes(2));
		dialog = within(screen.getByRole('dialog'));
		await dialog.findByRole('alert');
		await fireEvent.click(dialog.getByRole('button', { name: /retry|try again|reload/i }));
		await dialog.findByText('fresh');
		expect(dialog.queryByText('random')).toBeNull();
	});

	it('disables blank channel creation', async () => {
		verified();
		await emptyChat();
		await fireEvent.click(screen.getByText('Create a channel'));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: '   ' } });
		expect(dialog.getByRole('button', { name: 'Create channel' })).toBeDisabled();
	});

	it('does not offer directory lookup when the member has no mailbox', async () => {
		verified();
		user.update((value) => (value ? { ...value, hasMailbox: false } : value));
		await emptyChat();
		const dialog = await newDm();
		expect(dialog.queryByRole('searchbox', { name: 'Search by name or email' })).toBeNull();
	});
	it('keeps Create Channel inputs after unrelated chat member events', async () => {
		verified();
		const applyEvent = vi.spyOn(chatStore, 'applyEvent').mockResolvedValue({ refreshFederationRosterChannelId: null });
		listConversations
			.mockResolvedValueOnce({
				conversations: [conv({ channelId: 1, name: 'eng', memberIds: [42, 43] })],
				attachmentsEnabled: true,
			})
			.mockResolvedValueOnce({
				conversations: [
					conv({ channelId: 1, name: 'eng', memberIds: [42, 43] }),
					conv({ channelId: 9, name: 'Planning', memberIds: [42] }),
				],
				attachmentsEnabled: true,
			});
		listMembers.mockResolvedValue(members);
		createChannel.mockResolvedValueOnce({ channelId: 9 });
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		await waitFor(() => expect(capturedHandler).not.toBeNull());

		await fireEvent.click(screen.getByRole('button', { name: 'New channel' }));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: 'Planning' } });
		await fireEvent.input(dialog.getByLabelText('Topic (optional)'), { target: { value: 'Quarter' } });
		await fireEvent.change(dialog.getByLabelText('Visibility'), { target: { value: 'private' } });

		for (const event of ['member_added', 'member_removed']) {
			capturedHandler!({ '@type': 'ChatEvent', event: { event, channelId: 1 } });
		}
		await waitFor(() => expect(screen.getByRole('dialog')).toBeVisible());

		expect(dialog.getByLabelText('Name')).toHaveValue('Planning');
		expect(dialog.getByLabelText('Topic (optional)')).toHaveValue('Quarter');
		expect(dialog.getByLabelText('Visibility')).toHaveValue('private');
		expect(createChannel).not.toHaveBeenCalled();
		await fireEvent.click(dialog.getByRole('button', { name: 'Create channel' }));
		expect(createChannel.mock.calls).toEqual([[{ name: 'Planning', topic: 'Quarter', visibility: 'private' }, expect.any(Function)]]);
		await waitFor(() => expect(chatStore.activeChannelId).toBe(9));
		expect(listConversations).toHaveBeenCalledTimes(2);
		applyEvent.mockRestore();
	});

	it('keeps External address input after unrelated chat member events', async () => {
		verified();
		const applyEvent = vi.spyOn(chatStore, 'applyEvent').mockResolvedValue({ refreshFederationRosterChannelId: null });
		listConversations
			.mockResolvedValueOnce({
				conversations: [conv({ channelId: 1, name: 'eng', memberIds: [42, 43] })],
				attachmentsEnabled: true,
			})
			.mockResolvedValueOnce({
				conversations: [
					conv({ channelId: 1, name: 'eng', memberIds: [42, 43] }),
					conv({ channelId: 7, kind: 'dm', name: null, memberIds: [42, 43], hasExternalMembers: false }),
				],
				attachmentsEnabled: true,
			});
		listMembers.mockResolvedValue(members);
		openFederatedDM.mockResolvedValueOnce({ channelId: 7 });
		render(ChatApp);
		await fireEvent.click(await screen.findByText('eng'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		await waitFor(() => expect(capturedHandler).not.toBeNull());

		await fireEvent.click(screen.getByRole('button', { name: 'New direct message' }));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.click(dialog.getByRole('button', { name: 'External address' }));
		await fireEvent.input(dialog.getByLabelText('Address'), { target: { value: ' sample@example.test ' } });

		for (const event of ['member_added', 'member_removed']) {
			capturedHandler!({ '@type': 'ChatEvent', event: { event, channelId: 1 } });
		}
		await waitFor(() => expect(screen.getByRole('dialog')).toBeVisible());

		expect(dialog.getByLabelText('Address')).toHaveValue(' sample@example.test ');
		await fireEvent.click(dialog.getByRole('button', { name: 'Message externally' }));
		expect(openFederatedDM.mock.calls).toEqual([['sample@example.test', expect.any(Function)]]);
		await waitFor(() => expect(chatStore.activeChannelId).toBe(7));
		expect(listConversations).toHaveBeenCalledTimes(2);
		expect(openDM).not.toHaveBeenCalled();
		applyEvent.mockRestore();
	});

	it('retires local picker choices when a DM eligibility flag flips without membership changes', async () => {
		verified({ effectiveCapabilities: { apps: { chat: true }, features: {} } });
		const dm = conv({ channelId: 2, kind: 'dm', name: 'Direct chat', memberIds: [42, 43], hasExternalMembers: false });
		listConversations.mockResolvedValue({ conversations: [dm], attachmentsEnabled: true });
		listMembers.mockResolvedValue(members);
		render(ChatApp);
		await fireEvent.click(await screen.findByText('Direct chat'));
		await waitFor(() => expect(screen.getByTestId('composer-input')).toBeTruthy());
		await fireEvent.click(screen.getByRole('button', { name: 'New direct message' }));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.click(await dialog.findByRole('button', { name: 'Add Bob' }));
		expect(dialog.getByRole('button', { name: /Remove Bob/ })).toBeVisible();

		chatStore.conversations = [conv({ ...dm, hasExternalMembers: true })];
		await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
		expect(screen.queryByRole('button', { name: /Remove Bob/ })).toBeNull();
		expect(openDM).not.toHaveBeenCalled();
	});

	it('clears a prior refresh error when a manual recheck succeeds without a target channel', async () => {
		verified();
		createChannel.mockResolvedValueOnce({ channelId: 9 });
		await emptyChat();
		listConversations.mockRejectedValueOnce(new Error('private details'))
			.mockResolvedValueOnce({ conversations: [], attachmentsEnabled: true });
		await fireEvent.click(screen.getByText('Create a channel'));
		const dialog = within(await screen.findByRole('dialog'));
		await fireEvent.input(dialog.getByLabelText('Name'), { target: { value: 'Planning' } });
		await fireEvent.click(dialog.getByRole('button', { name: 'Create channel' }));
		expect(await dialog.findByRole('alert')).toHaveTextContent('Could not refresh conversations');
		expect(dialog.getByRole('alert')).toHaveTextContent('Saved');

		await fireEvent.click(dialog.getByRole('button', { name: 'Check conversations' }));
		await waitFor(() => expect(listConversations).toHaveBeenCalledTimes(3));
		await waitFor(() => expect(dialog.getByRole('alert')).not.toHaveTextContent('Could not refresh conversations'));

		expect(dialog.getByRole('alert')).toHaveTextContent('Saved');
		expect(dialog.getByRole('button', { name: 'Check conversations' })).toBeVisible();
		expect(chatStore.activeChannelId).toBeNull();
		expect(createChannel.mock.calls).toEqual([[{ name: 'Planning', topic: '', visibility: 'public' }, expect.any(Function)]]);
	});
});
