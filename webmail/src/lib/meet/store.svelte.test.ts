// MeetStore admission races, LiveKit capture and structural pins (arch review #A12).
import { mount, tick, unmount } from 'svelte';
import { afterEach, describe, it, expect, vi } from 'vitest';
import * as api from './api';
import { user } from '$lib/stores/auth';
import { MeetStore, type PreJoinChoice } from './store.svelte';

// Exercise the real MeetRoom, including its fresh LiveKit Room on moveTo.
const media = vi.hoisted(() => {
	const connect = vi.fn<() => Promise<void>>();
	const select = vi.fn<() => Promise<boolean>>();
	const rooms: Room[] = [];
	class Room {
		constructor() { rooms.push(this); }
		on() { return this; }
		removeAllListeners() {}
		switchActiveDevice = vi.fn(() => select());
		connect = vi.fn(() => connect());
		disconnect = vi.fn(async () => undefined);
		localParticipant = {
			identity: 'u:1',
			setMicrophoneEnabled: vi.fn(async () => undefined),
			setCameraEnabled: vi.fn(async () => undefined),
			publishData: vi.fn(async () => undefined),
		};
	}
	return { Room, rooms, connect, select };
});

vi.mock('livekit-client', async (importOriginal) => ({
	...await importOriginal<typeof import('livekit-client')>(),
	Room: media.Room,
}));
vi.mock('$lib/jmap/websocket', () => ({ subscribeEvent: () => () => {} }));
vi.mock('$lib/components/meet/WhiteboardPanel.svelte', () => ({ default: () => null }));

const choice: PreJoinChoice = {
	micOn: true, camOn: true, codec: 'vp8', blurEnabled: false,
	audioDeviceId: 'studio-mic', videoDeviceId: 'desk-camera',
};
const admission = { token: 'admission', wsPath: '/rtc', expiresAt: 'later' };

function meeting(meetingId: number): api.Meeting {
	return {
		meetingId, slug: `review-${meetingId}`, title: 'Review', roomName: 'review', state: 'live',
		locked: false, guestAllowed: false, scheduledStart: null, scheduledEnd: null,
		chatChannelId: null, calendarEventId: null, ownerUserId: 1, createdAt: '', endedAt: null,
		myRole: 'member', pendingJoinRequests: [], attendance: [], banned: [],
		recordingEnabled: false, recordingActive: false, recordings: [],
		breakoutsEnabled: false, breakouts: [], myBreakoutId: null, captionsEnabled: false, captionsOn: false,
	};
}

function prejoin() {
	const store = new MeetStore();
	store.meeting = meeting(1);
	store.view = 'prejoin';
	return store;
}

describe('MeetStore admission and capture', () => {
	afterEach(() => {
		user.set(null);
		vi.restoreAllMocks();
		media.rooms.length = 0;
		media.connect.mockReset();
		media.select.mockReset();
	});

	it('ignores a duplicate submission and a late grant after component destruction', async () => {
		user.set({ email: 'alice@example.test', isAdmin: false, hasMailbox: true, userId: 1 });
		const { default: MeetApp } = await import('$lib/components/meet/MeetApp.svelte');
		const pending = Promise.withResolvers<api.JoinResult>();
		const join = vi.spyOn(api, 'join').mockReturnValue(pending.promise);
		let store!: MeetStore;
		vi.spyOn(MeetStore.prototype, 'loadMeetings').mockImplementation(async function (this: MeetStore) {
			store = this;
		});
		const owner = mount(MeetApp, { target: document.createElement('div') });
		await tick();
		store.meeting = meeting(1);
		store.view = 'prejoin';
		const first = store.handlePreJoin(choice);
		const second = store.handlePreJoin({ ...choice, micOn: false });
		await unmount(owner);
		pending.resolve({ ...admission, meeting: meeting(1), recordingActive: true });
		await Promise.all([first, second]);
		expect(join).toHaveBeenCalledTimes(1);
		expect(media.rooms).toHaveLength(0);
		expect(store.meeting).toBeNull();
		expect(store.savedChoice).toBeNull();
		expect(store.recordingActive).toBe(false);
	});

	it('drops a stale locked response even after reopening the same meeting', async () => {
		const store = prejoin();
		const pending = Promise.withResolvers<api.JoinResult>();
		vi.spyOn(api, 'join').mockReturnValue(pending.promise);
		const knock = vi.spyOn(api, 'knock').mockRejectedValue(new Error('Unexpected knock'));
		vi.spyOn(api, 'getMeeting').mockResolvedValue(meeting(1));
		const first = store.handlePreJoin(choice);
		await store.openMeeting(1);
		pending.reject(new api.MeetError({ status: 403, code: 'BZ187', detail: 'Locked' }));
		await first;
		expect(knock).not.toHaveBeenCalled();
		expect(store.view).toBe('prejoin');
		expect(store.savedChoice).toBeNull();
	});

	it.each(['recording_ready', 'breakout_opened'])('discards the old %s read after reopening the same ID', async (event) => {
		const store = prejoin();
		const pending = Promise.withResolvers<api.Meeting>();
		const getMeeting = vi.spyOn(api, 'getMeeting')
			.mockReturnValueOnce(pending.promise)
			.mockResolvedValueOnce({ ...meeting(1), title: 'Current meeting' });
		store.applyEvent({ event, meetingId: 1 });
		await store.openMeeting(1);
		pending.resolve({ ...meeting(1), title: 'Previous view', recordingActive: true });
		await pending.promise;
		expect(getMeeting).toHaveBeenCalledTimes(2);
		expect(store.meeting?.title).toBe('Current meeting');
		expect(store.meeting?.recordingActive).toBe(false);
	});

	it('does not restore an older projection after a delayed lock on the same meeting ID', async () => {
		const store = prejoin();
		const pending = Promise.withResolvers<void>();
		vi.spyOn(api, 'lock').mockReturnValueOnce(pending.promise);
		vi.spyOn(api, 'getMeeting').mockResolvedValue({ ...meeting(1), title: 'Current meeting' });
		const lock = store.actions.lock(true);
		await store.openMeeting(1);
		pending.resolve();
		await lock;
		expect(store.meeting?.title).toBe('Current meeting');
		expect(store.meeting?.locked).toBe(false);
	});

	it.each([true, false])('ignores a stale knock completion (success = %s)', async (success) => {
		const store = prejoin();
		const pending = Promise.withResolvers<Awaited<ReturnType<typeof api.knock>>>();
		vi.spyOn(api, 'join').mockRejectedValue(new api.MeetError({ status: 403, code: 'BZ215', detail: 'Locked' }));
		const knock = vi.spyOn(api, 'knock').mockReturnValue(pending.promise);
		vi.spyOn(api, 'resolveSlug').mockResolvedValue(meeting(2));
		const first = store.handlePreJoin(choice, true);
		await vi.waitFor(() => expect(knock).toHaveBeenCalledWith(1, 'review-1'));
		await store.openBySlug('review-2');
		if (success) pending.resolve({ requestId: 1, secret: '' });
		else pending.reject(new Error('Offline'));
		await first;
		expect(store.knockCreds).toBeNull();
		expect(store.view).toBe('prejoin');
		expect(store.meeting?.meetingId).toBe(2);
	});

	it('disconnects a pending room immediately and again if its handshake outlives the replacement', async () => {
		const store = prejoin();
		const pending = Promise.withResolvers<void>();
		media.select.mockResolvedValue(true);
		media.connect.mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		vi.spyOn(api, 'join').mockImplementation(async (id) => ({ ...admission, meeting: meeting(id), recordingActive: id === 1 }));
		vi.spyOn(api, 'getMeeting').mockResolvedValue(meeting(2));
		const first = store.handlePreJoin(choice);
		await vi.waitFor(() => expect(media.connect).toHaveBeenCalledOnce());
		const old = media.rooms[0];
		await store.openMeeting(2);
		expect(old.disconnect).toHaveBeenCalledOnce();
		await store.handlePreJoin(choice);
		const replacement = store.room;
		expect(replacement?.room).toBe(media.rooms[1]);
		pending.resolve();
		await first;
		expect(old.disconnect).toHaveBeenCalledTimes(2);
		expect(old.localParticipant.setMicrophoneEnabled).not.toHaveBeenCalledWith(true);
		expect(old.localParticipant.setCameraEnabled).not.toHaveBeenCalledWith(true);
		expect(store.room).toBe(replacement);
		expect(store.meeting?.meetingId).toBe(2);
		expect(store.recordingActive).toBe(false);
		expect(store.view).toBe('in-room');
	});

	it('uses exact preview devices before capture on admission and on a breakout reconnect', async () => {
		const store = prejoin();
		media.select.mockResolvedValue(true);
		media.connect.mockResolvedValue(undefined);
		vi.spyOn(api, 'join').mockRejectedValue(new api.MeetError({ status: 403, code: 'BZ187', detail: 'Locked' }));
		vi.spyOn(api, 'knock').mockResolvedValue({ requestId: 1, secret: '' });
		await store.handlePreJoin(choice);
		store.handleKnockAdmitted(admission, true, false, 'cc:1');
		expect(media.rooms).toHaveLength(0);
		store.confirmPendingAdmission();
		await vi.waitFor(() => expect(store.view).toBe('in-room'));
		await store.room?.moveTo('breakout', '/rtc');
		expect(media.rooms).toHaveLength(2);
		for (const room of media.rooms) {
			expect(room.switchActiveDevice.mock.calls).toEqual([
				['audioinput', choice.audioDeviceId, true], ['videoinput', choice.videoDeviceId, true],
			]);
			expect(room.switchActiveDevice.mock.invocationCallOrder[1]).toBeLessThan(room.connect.mock.invocationCallOrder[0]);
			expect(room.localParticipant.setMicrophoneEnabled).toHaveBeenCalledWith(true);
			expect(room.localParticipant.setCameraEnabled).toHaveBeenCalledWith(true);
		}
	});

	it('stops before connecting if the meeting ends during device selection', async () => {
		const store = prejoin();
		const pending = Promise.withResolvers<boolean>();
		media.select.mockReturnValueOnce(pending.promise);
		vi.spyOn(api, 'join').mockResolvedValue({ ...admission, meeting: meeting(1), recordingActive: false });
		vi.spyOn(api, 'getMeeting').mockResolvedValue({ ...meeting(1), state: 'ended' });
		const first = store.handlePreJoin(choice);
		await vi.waitFor(() => expect(media.select).toHaveBeenCalledOnce());
		store.applyEvent({ event: 'meeting_state', meetingId: 1, payload: { state: 'ended' } });
		pending.resolve(true);
		await first;
		expect(media.select).toHaveBeenCalledOnce();
		expect(media.connect).not.toHaveBeenCalled();
		expect(media.rooms[0].disconnect).toHaveBeenCalledOnce();
		expect(store.room).toBeNull();
		expect(store.view).toBe('ended');
	});

	it('keeps receive-only capture off and leaves unselected devices at their defaults', async () => {
		const store = prejoin();
		media.connect.mockResolvedValue(undefined);
		vi.spyOn(api, 'join').mockResolvedValue({ ...admission, meeting: meeting(1), recordingActive: false });
		await store.handlePreJoin({ ...choice, micOn: false, camOn: false, audioDeviceId: null, videoDeviceId: null });
		expect(store.view).toBe('in-room');
		expect(media.select).not.toHaveBeenCalled();
		expect(media.rooms[0].localParticipant.setMicrophoneEnabled).toHaveBeenCalledWith(false);
		expect(media.rooms[0].localParticipant.setCameraEnabled).toHaveBeenCalledWith(false);
	});

	it('waits for consent when a recording push arrives ahead of an older knock grant', async () => {
		const store = prejoin();
		store.view = 'knocking';
		store.applyEvent({ event: 'recording_state', meetingId: 1, payload: { state: 'active' } });
		store.handleKnockAdmitted(admission, false, false, 'cc:1');
		expect(store.pendingAdmittedToken).toEqual(admission);
		expect(media.rooms).toHaveLength(0);
		store.confirmPendingAdmission();
		await vi.waitFor(() => expect(store.view).toBe('in-room'));
		expect(media.rooms).toHaveLength(1);
		expect(store.recordingActive).toBe(true);
	});

	it('follows a self assignment during handshake and an explicit return to main without enabling capture', async () => {
		const store = prejoin();
		const pending = Promise.withResolvers<void>();
		media.connect.mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const child = vi.spyOn(api, 'joinBreakout').mockResolvedValue({ ...admission, recordingActive: false });
		const main = vi.spyOn(api, 'join').mockResolvedValue({ ...admission, meeting: meeting(1), recordingActive: true });
		const connect = store.connectRoom('main', '/rtc', {
			...choice, micOn: false, camOn: false, audioDeviceId: null, videoDeviceId: null,
		});
		const assign = (breakoutId: unknown) => store.applyEvent({
			event: 'breakout_assigned', meetingId: 1, payload: { identity: 'u:1', breakoutId },
		});
		assign(7);
		pending.resolve();
		await connect;
		await vi.waitFor(() => expect(store.currentBreakoutId).toBe(7));
		assign(7);
		for (const bad of [undefined, '7', 0, -1, 1.5, Number.MAX_SAFE_INTEGER + 1]) assign(bad);
		expect(store.breakoutAssignments['u:1']).toBe(7);
		expect(child.mock.calls).toEqual([[1, 7]]);
		expect(main).not.toHaveBeenCalled();
		assign(null);
		assign(null);
		await vi.waitFor(() => expect(store.currentBreakoutId).toBeNull());
		expect(main.mock.calls).toEqual([[1]]);
		expect(store.recordingActive).toBe(true);
		expect(store.breakoutAssignments['u:1']).toBeNull();
		expect(media.rooms).toHaveLength(3);
		for (const room of media.rooms) {
			expect(room.localParticipant.setMicrophoneEnabled.mock.calls).toEqual([[false]]);
			expect(room.localParticipant.setCameraEnabled.mock.calls).toEqual([[false]]);
		}
	});

	it('rejects foreign and superseded reconnect reads, preserving newer recording and captions pushes', async () => {
		const store = prejoin();
		const older = Promise.withResolvers<api.Meeting>();
		const latest = Promise.withResolvers<api.Meeting>();
		vi.spyOn(api, 'getMeeting')
			.mockReturnValueOnce(older.promise)
			.mockReturnValueOnce(latest.promise)
			.mockResolvedValueOnce({ ...meeting(2), state: 'ended' });
		const first = store.reconcileCurrentMeeting();
		const second = store.reconcileCurrentMeeting();
		store.applyEvent({ event: 'recording_state', meetingId: 1, payload: { state: 'requested' } });
		store.applyEvent({ event: 'captions_state', meetingId: 1, payload: { on: true } });
		latest.resolve({ ...meeting(1), title: 'Updated' });
		await second;
		older.resolve(meeting(1));
		await first;
		await store.reconcileCurrentMeeting();
		expect(store.meeting?.title).toBe('Updated');
		expect(store.view).toBe('prejoin');
		expect(store.controlsRecordingState).toBe('starting');
		expect(store.captionsOn).toBe(true);
	});

	it('keeps a roaming cohost in an open child on reconnect, then returns when it closes', async () => {
		const store = prejoin();
		const open: api.Meeting = { ...meeting(1), myRole: 'cohost', breakouts: [{ breakoutId: 7, idx: 1, title: null }] };
		store.view = 'in-room';
		store.currentBreakoutId = 7;
		vi.spyOn(api, 'getMeeting').mockResolvedValueOnce(open).mockResolvedValueOnce({ ...open, breakouts: [] });
		const rejoin = vi.spyOn(store.actions, 'rejoinMain').mockResolvedValue(undefined);
		await store.reconcileCurrentMeeting();
		expect(rejoin).not.toHaveBeenCalled();
		await store.reconcileCurrentMeeting();
		expect(rejoin).toHaveBeenCalledOnce();
	});

	it('keeps closed rooms out of the panel and discards a late child grant and open read', async () => {
		const store = prejoin();
		const open = { ...meeting(1), breakouts: [{ breakoutId: 7, idx: 1, title: 'First' }] };
		store.meeting = open;
		media.select.mockResolvedValue(true);
		await store.connectRoom('main', '/rtc', choice);
		const read = Promise.withResolvers<api.Meeting>();
		const grant = Promise.withResolvers<Awaited<ReturnType<typeof api.joinBreakout>>>();
		vi.spyOn(api, 'getMeeting').mockReturnValue(read.promise);
		vi.spyOn(api, 'joinBreakout').mockReturnValueOnce(grant.promise);
		vi.spyOn(api, 'join').mockResolvedValue({ ...admission, meeting: meeting(1), recordingActive: false });
		store.applyEvent({ event: 'breakout_opened', meetingId: 1 });
		const reconnect = store.reconcileCurrentMeeting();
		store.applyEvent({ event: 'breakout_assigned', meetingId: 1, payload: { identity: 'u:1', breakoutId: 7 } });
		expect(store.moveInterstitial?.kind).toBe('moving');
		store.applyEvent({ event: 'breakout_closed', meetingId: 1 });
		expect(store.moveInterstitial?.kind).toBe('returning');
		grant.resolve({ ...admission, recordingActive: false });
		read.resolve(open);
		await reconnect;
		await vi.waitFor(() => expect(store.moveInterstitial).toBeNull());
		expect(store.meeting?.breakouts).toEqual([]);
		expect(store.breakoutAssignments).toEqual({});
		expect(store.currentBreakoutId).toBeNull();
		expect(media.rooms).toHaveLength(2);
	});

	it('serializes room swaps and applies only the latest assignment while the child connects', async () => {
		const store = prejoin();
		media.select.mockResolvedValue(true);
		await store.connectRoom('main', '/rtc', choice);
		const pending = Promise.withResolvers<void>();
		media.connect.mockReturnValueOnce(pending.promise).mockResolvedValue(undefined);
		const child = vi.spyOn(api, 'joinBreakout').mockResolvedValue({ ...admission, recordingActive: false });
		const first = store.actions.moveToBreakout(7);
		await vi.waitFor(() => expect(media.connect).toHaveBeenCalledTimes(2));
		const second = store.actions.moveToBreakout(8);
		const third = store.actions.moveToBreakout(9);
		expect(child).toHaveBeenCalledOnce();
		pending.resolve();
		await Promise.all([first, second, third]);
		expect(child.mock.calls).toEqual([[1, 7], [1, 9]]);
		expect(media.rooms).toHaveLength(3);
		expect(media.rooms[1].disconnect).toHaveBeenCalledOnce();
		expect(store.currentBreakoutId).toBe(9);
		expect(store.moveInterstitial).toBeNull();
	});

	it('fails closed if the selected device cannot be configured', async () => {
		const store = prejoin();
		media.select.mockResolvedValueOnce(true).mockResolvedValueOnce(false);
		vi.spyOn(api, 'join').mockResolvedValue({ ...admission, meeting: meeting(1), recordingActive: false });
		await store.handlePreJoin(choice);
		expect(store.view).toBe('error');
		expect(store.room).toBeNull();
		expect(media.connect).not.toHaveBeenCalled();
		expect(media.rooms[0].disconnect).toHaveBeenCalledOnce();
	});
});

describe('MeetStore — structural pins', () => {
	// F3 (structural, moved from MeetApp.test.ts): a meeting switch mid-room
	// must never leave the PREVIOUS room's mic/cam hot — teardownLiveRoom()
	// must be openMeeting/openBySlug's FIRST statement so a future edit can't
	// silently reorder it after the getMeeting/resolveSlug await.
	it('F3: openMeeting and openBySlug both call this.teardownLiveRoom() as their first statement', async () => {
		const mod = (await import('./store.svelte.ts?raw')) as unknown as { default: string };
		const src = mod.default;
		expect(src).toMatch(/async openMeeting\([^)]*\)\s*:\s*Promise<void>\s*\{\s*this\.teardownLiveRoom\(\);/);
		expect(src).toMatch(/async openBySlug\([^)]*\)\s*:\s*Promise<void>\s*\{\s*this\.teardownLiveRoom\(\);/);
	});

	// [UX #1, structural] (moved from MeetApp.test.ts): loadMeetings must
	// showToast(errText(e)) on failure, never a dead errorMessage assignment
	// (the landing view has no view==='error' transition to render it).
	// createMeeting's OWN copy of this pin stays in MeetApp.test.ts — it
	// stayed in MeetApp.svelte (thin landing-page form glue, not part of the
	// meeting/view/push slice).
	it('[UX #1] loadMeetings showToast(errText(e)) on failure, never the dead errorMessage assignment', async () => {
		const mod = (await import('./store.svelte.ts?raw')) as unknown as { default: string };
		const src = mod.default;
		const re = /async loadMeetings\(\)\s*:\s*Promise<void>\s*\{[\s\S]*?catch \(e\) \{\s*if \(gen !== this.openGeneration\) return;\s*showToast\(errText\(e\)\);/;
		expect(src, 'loadMeetings should showToast(errText(e)) on failure').toMatch(re);
	});

	// D4 (structural, moved from MeetApp.test.ts): teardownLiveRoom clears
	// every B3 state field — no leak into the next meeting.
	it('D4: teardownLiveRoom clears every B3 state field — no leak into the next meeting', async () => {
		const mod = (await import('./store.svelte.ts?raw')) as unknown as { default: string };
		const src = mod.default;
		const body = src.match(/teardownLiveRoom\(\): void \{[\s\S]*?\n\t\}/)?.[0] ?? '';
		expect(body).toMatch(/this\.sidePanel = null;/);
		expect(body).toMatch(/this\.breakoutAssignments = \{\};/);
		expect(body).toMatch(/this\.currentBreakoutId = null;/);
		expect(body).toMatch(/this\.moveInterstitial = null;/);
		// B3 Task 9: the main-stage whiteboard joins the same D4 enumeration.
		expect(body).toMatch(/this\.whiteboardOpen = false;/);
	});
});
