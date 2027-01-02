// join.test.ts — Meet B1 Task 17 named tests: the guest lobby page's own
// state machine, on top of what LobbyWaiting.test.ts / guestReconnect.test.ts
// / PreJoin.test.ts / MeetingRoom.test.ts / ControlsBar.test.ts already cover
// in isolation. Mirrors booking.test.ts's convention for testing a
// `[slug]/+page.svelte` from a sibling file, and room.svelte.test.ts's
// livekit-client fake (this page reaches real MeetRoom.connect, so the SFU
// test seam applies here too — the plan's "SFU is NOT run in unit tests").
import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, within } from '@testing-library/svelte/svelte5';
import { tick as flushUI } from 'svelte';
import { SvelteMap } from 'svelte/reactivity';
import { Room } from 'livekit-client';
import { goto } from '$app/navigation';
import { page } from '$app/state';
import { t } from '$lib/i18n';
import { MeetError } from '$lib/meet/api';
import { PreJoinRoom } from '$lib/meet/room.svelte';
import GuestJoinPage from './[slug]/+page.svelte';
import { authenticated, authInitializing } from '$lib/stores/auth';
import { get } from 'svelte/store';

const guestJoinRequest = vi.fn();
const guestPoll = vi.fn();
vi.mock('$lib/meet/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/meet/api')>('$lib/meet/api');
	return {
		...actual,
		guestJoinRequest: (...a: unknown[]) => guestJoinRequest(...a),
		guestPoll: (...a: unknown[]) => guestPoll(...a),
	};
});

const gotoMock = vi.mocked(goto);

const pickVideoCodec = vi.fn(async () => 'vp8' as const);
vi.mock('$lib/meet/codecProbe', () => ({ pickVideoCodec: () => pickVideoCodec() }));

vi.mock('$lib/meet/blur', () => ({
	isBlurAvailable: () => false,
	loadBlurPref: () => false,
	saveBlurPref: () => undefined,
	setBlur: async () => true,
}));

// vi.mock factories are hoisted above every import (incl. the static import
// of GuestJoinPage below, which transitively imports 'livekit-client' via
// $lib/meet/room.svelte and $lib/components/meet/PreJoin.svelte) — so the
// fake classes the factory closes over must themselves be defined inside
// vi.hoisted, or the factory runs before they exist (room.svelte.test.ts
// dodges this by never statically importing ./room.svelte; this file can't
// avoid it, since it imports the +page.svelte that does).
type Handler = (...args: unknown[]) => void;

const { FakeRoomInner, roomState } = vi.hoisted(() => {
	class FakeLocalParticipant {
		identity = 'g:1';
		name = 'Alex Guest';
		isCameraEnabled = false;
		isMicrophoneEnabled = false;
		isScreenShareEnabled = false;
		videoTrackPublications = new Map<string, unknown>();
		audioTrackPublications = new Map<string, unknown>();
		setMicrophoneEnabled = vi.fn(async () => undefined);
		setCameraEnabled = vi.fn(async () => undefined);
		setScreenShareEnabled = vi.fn(async () => undefined);
		publishData = vi.fn(async () => undefined);
		getTrackPublication = vi.fn(() => undefined as { videoTrack?: unknown } | undefined);
	}
	class FakeRoomInner {
		handlers = new Map<string, Handler[]>();
		localParticipant = new FakeLocalParticipant();
		remoteParticipants = new Map<string, unknown>();
		switchActiveDevice = vi.fn(async () => true);
		connect = vi.fn(async () => undefined);
		disconnect = vi.fn(async () => undefined);
		constructor(public opts: unknown) {}
		on(event: string, handler: Handler) {
			const list = this.handlers.get(event) ?? [];
			list.push(handler);
			this.handlers.set(event, list);
			return this;
		}
		emit(event: string, ...args: unknown[]) {
			for (const h of this.handlers.get(event) ?? []) h(...args);
		}
	}
	const roomState: { lastRoom?: FakeRoomInner; onCreate?: (room: FakeRoomInner) => void } = {};
	return { FakeRoomInner, roomState };
});

vi.mock('livekit-client', () => {
	class RoomCtor extends FakeRoomInner {
		static getLocalDevices = vi.fn(async () => [] as MediaDeviceInfo[]);
		constructor(opts: unknown) {
			super(opts);
			roomState.lastRoom = this;
			roomState.onCreate?.(this);
		}
	}
	class FakeLocalVideoTrack {
		attach = vi.fn();
		detach = vi.fn();
		constructor(public mediaStreamTrack: unknown) {}
	}
	return {
		Room: RoomCtor,
		LocalVideoTrack: FakeLocalVideoTrack,
		RoomEvent: {
			Connected: 'connected',
			Reconnecting: 'reconnecting',
			Reconnected: 'reconnected',
			Disconnected: 'disconnected',
			ParticipantConnected: 'participantConnected',
			ParticipantDisconnected: 'participantDisconnected',
			TrackSubscribed: 'trackSubscribed',
			ConnectionQualityChanged: 'connectionQualityChanged',
			ActiveSpeakersChanged: 'activeSpeakersChanged',
			DataReceived: 'dataReceived',
		},
		ConnectionQuality: { Excellent: 'excellent', Good: 'good', Poor: 'poor', Lost: 'lost', Unknown: 'unknown' },
		Track: { Source: { Camera: 'camera', Microphone: 'microphone', ScreenShare: 'screen_share' } },
		ScreenSharePresets: { h1080fps15: { encoding: {} } },
	};
});

function fakeStream(): MediaStream {
	const videoTrack = { kind: 'video', enabled: true, stop: vi.fn() };
	const audioTrack = { kind: 'audio', enabled: true, stop: vi.fn() };
	return {
		getAudioTracks: () => [audioTrack],
		getVideoTracks: () => [videoTrack],
		getTracks: () => [audioTrack, videoTrack],
	} as unknown as MediaStream;
}

async function fillNameAndSubmit(name = 'Alex Guest'): Promise<void> {
	const input = screen.getByLabelText('Your name') as HTMLInputElement;
	await fireEvent.input(input, { target: { value: name } });
	await fireEvent.click(screen.getByText('Ask to join'));
}

function expectSinglePageHeading(): void {
	expect(screen.getByRole('heading', { level: 1, name: 'Join meeting' })).toBeInTheDocument();
	expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
}

beforeEach(() => {
	(page as unknown as { params: Record<string, string> }).params = { slug: 'meet-slug-1' };
	authenticated.set(false);
	authInitializing.set(false);
	roomState.lastRoom = undefined;
	localStorage.removeItem('meet.devicePrefs');
	vi.mocked(Room.getLocalDevices).mockReset().mockResolvedValue([]);
	// mockResolvedValueOnce queues survive vi.clearAllMocks() (it only clears
	// calls/instances, not queued implementations) — an unconsumed queue
	// entry from one multi-step test would otherwise leak into the next.
	guestJoinRequest.mockReset();
	guestPoll.mockReset();
	gotoMock.mockReset().mockResolvedValue(undefined);
	vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: async () => fakeStream() } });
});

afterEach(() => {
	roomState.onCreate = undefined;
	localStorage.removeItem('meet.devicePrefs');
	vi.clearAllMocks();
	vi.unstubAllGlobals();
	page.url.pathname = '/inbox';
	(page as unknown as { params: Record<string, string> }).params = {};
	authenticated.set(false);
	authInitializing.set(true);
});

describe('/meet/join/[slug] (guest lobby page)', () => {
	// meet-live-ui.spec.ts d1 opens a guest link in a fresh browser context.
	it('opens the cold public lobby for a guest after one anonymous session check', { repeats: 1 }, async () => {
		vi.resetModules();
		const { default: GuestJoinLayoutFixture } = await import('./GuestJoinLayoutFixture.svelte');
		const locale = await import('$lib/i18n');
		await locale.loadLocale('en');
		locale.setLocale('en');
		const auth = await import('$lib/stores/auth');
		const { mount, tick, unmount } = await import('svelte');
		page.url.pathname = '/meet/join/meet-slug-1';
		expect(get(auth.authInitializing)).toBe(true);
		expect(get(auth.authResolution)).toEqual({ state: 'probing', attempt: 0 });
		const session = Promise.withResolvers<Response>();
		const fetchMock = vi.fn<typeof fetch>().mockReturnValue(session.promise);
		vi.stubGlobal('fetch', fetchMock);

		const layout = mount(GuestJoinLayoutFixture, { target: document.body });
		try {
			await tick();
			const lobby = within(screen.getByRole('main'));
			expect(lobby.getByRole('heading', { name: 'Join meeting' })).toBeVisible();
			expect(lobby.getByRole('status')).toHaveTextContent(locale.t('common.loading'));
			expect(lobby.queryByLabelText('Your name')).toBeNull();
			await vi.waitFor(() => expect(fetchMock).toHaveBeenCalledExactlyOnceWith(
				'/auth/me', expect.objectContaining({ method: 'GET' }),
			));
			expect(gotoMock).not.toHaveBeenCalled();
			expect(guestJoinRequest).not.toHaveBeenCalled();

			session.resolve(new Response(null, { status: 401 }));
			expect(await lobby.findByLabelText('Your name')).toBeEnabled();
			expect(get(auth.authResolution)).toMatchObject({ state: 'anonymous', status: 401 });
			expect(fetchMock).toHaveBeenCalledOnce();
			expect(gotoMock).not.toHaveBeenCalled();
			expect(guestJoinRequest).not.toHaveBeenCalled();
		} finally {
			await unmount(layout);
		}
	});

	it.each([true, false])('waits for authentication before choosing the join flow (signed in: %s)', async (signedIn) => {
		authInitializing.set(true);
		render(GuestJoinPage);
		expect(screen.getByRole('status')).toHaveTextContent(t('common.loading'));
		expect(screen.queryByLabelText('Your name')).toBeNull();
		expect(gotoMock).not.toHaveBeenCalled();

		authenticated.set(signedIn);
		authInitializing.set(false);
		await flushUI();
		if (signedIn) {
			expect(gotoMock).toHaveBeenCalledExactlyOnceWith('/meet?slug=meet-slug-1', { replaceState: true });
			expect(screen.queryByLabelText('Your name')).toBeNull();
		} else {
			expect(screen.getByLabelText('Your name')).toBeEnabled();
			expect(gotoMock).not.toHaveBeenCalled();
		}
		expect(guestJoinRequest).not.toHaveBeenCalled();
	});

	it('an authenticated visitor is redirected into the app instead of seeing the guest form', async () => {
		authenticated.set(true);
		render(GuestJoinPage);
		await vi.waitFor(() => expect(gotoMock).toHaveBeenCalledWith('/meet?slug=meet-slug-1', { replaceState: true }));
		expect(screen.queryByLabelText('Your name')).toBeNull();
	});

	it.each([true, false])('rejects a decoded path separator in a meeting code (signed in: %s)', async (signedIn) => {
		Object.defineProperty(page.params, 'slug', { configurable: true, value: 'one/two' });
		authenticated.set(signedIn);
		render(GuestJoinPage);
		await flushUI();
		expect(screen.getByRole('alert')).toHaveTextContent(t('meet.app.invalidLink'));
		expect(screen.queryByLabelText('Your name')).toBeNull();
		expect(gotoMock).not.toHaveBeenCalled();
		expect(guestJoinRequest).not.toHaveBeenCalled();
	});

	it('redirects once for the new signed-in snapshot when a recheck finishes before render', async () => {
		const first = Promise.withResolvers<void>();
		gotoMock.mockReturnValueOnce(first.promise);
		authenticated.set(true);
		render(GuestJoinPage);
		await flushUI();
		expect(gotoMock).toHaveBeenCalledOnce();
		authInitializing.set(true);
		authInitializing.set(false);
		await flushUI();
		expect(gotoMock).toHaveBeenCalledTimes(2);
		expect(gotoMock).toHaveBeenLastCalledWith('/meet?slug=meet-slug-1', { replaceState: true });
		first.reject(new Error('Navigation cancelled'));
		await flushUI();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByLabelText('Your name')).toBeNull();
	});

	it.each(['failed redirect', 'sign-out before render'])('clears the previous guest name across sign-in and %s', async (transition) => {
		render(GuestJoinPage);
		await fireEvent.input(screen.getByLabelText('Your name'), { target: { value: 'Alex Guest' } });
		expect(screen.getByRole('button', { name: 'Ask to join' })).toBeEnabled();
		gotoMock.mockRejectedValueOnce(new Error('Navigation failed'));
		authenticated.set(true);
		if (transition === 'failed redirect') {
			expect(await screen.findByRole('alert')).toHaveTextContent(t('common.error'));
		}
		authenticated.set(false);
		await flushUI();
		expect(screen.getByLabelText('Your name')).toHaveValue('');
		expect(screen.getByRole('button', { name: 'Ask to join' })).toBeDisabled();
		expect(guestJoinRequest).not.toHaveBeenCalled();
	});

	it('retries a failed signed-in redirect without submitting a guest request', async () => {
		authenticated.set(true);
		gotoMock.mockRejectedValueOnce(new Error('Navigation failed'));
		render(GuestJoinPage);
		expect(await screen.findByRole('alert')).toHaveTextContent(t('common.error'));
		expect(screen.queryByLabelText('Your name')).toBeNull();
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		expect(gotoMock).toHaveBeenCalledTimes(2);
		expect(gotoMock).toHaveBeenLastCalledWith('/meet?slug=meet-slug-1', { replaceState: true });
		expect(screen.queryByRole('alert')).toBeNull();
		expect(guestJoinRequest).not.toHaveBeenCalled();
	});

	it('ignores an earlier redirect failure after the meeting link changes', async () => {
		const link = new SvelteMap([['slug', 'meet-slug-1']]);
		Object.defineProperty(page.params, 'slug', { configurable: true, get: () => link.get('slug') });
		const first = Promise.withResolvers<void>();
		gotoMock.mockReturnValueOnce(first.promise);
		authenticated.set(true);
		render(GuestJoinPage);
		await vi.waitFor(() => expect(gotoMock).toHaveBeenCalledOnce());
		link.set('slug', 'meet-slug-2');
		await flushUI();
		expect(gotoMock).toHaveBeenLastCalledWith('/meet?slug=meet-slug-2', { replaceState: true });
		first.reject(new Error('Navigation cancelled'));
		await flushUI();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.queryByLabelText('Your name')).toBeNull();
	});

	it('submits the display-name form via guestJoinRequest and shows the shared waiting screen', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll.mockReturnValue(new Promise(() => {})); // stays pending
		render(GuestJoinPage);

		await fillNameAndSubmit();
		expect(guestJoinRequest).toHaveBeenCalledWith('meet-slug-1', 'Alex Guest');
		await vi.waitFor(() => expect(screen.getByTestId('lobby-waiting')).toBeTruthy());
	});

	it('keeps one level-1 Join meeting heading from the form into the waiting screen', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll.mockReturnValue(new Promise(() => {}));
		render(GuestJoinPage);

		expect(screen.getByRole('heading', { level: 1, name: 'Join meeting' })).toBeInTheDocument();
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByTestId('lobby-waiting')).toBeTruthy());
		expect(screen.getByRole('heading', { level: 1, name: 'Join meeting' })).toBeInTheDocument();
		expect(screen.getAllByRole('heading', { level: 1 })).toHaveLength(1);
	});

	it('admits the guest, connects the room, and mounts the in-room chrome with the guest chat notice', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll.mockResolvedValue({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(roomState.lastRoom).toBeDefined());
		expect(roomState.lastRoom!.connect).toHaveBeenCalledWith(`ws://${location.host}/rtc`, 'tok');
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		expectSinglePageHeading();
		const live = roomState.lastRoom!;
		expect(live.switchActiveDevice).not.toHaveBeenCalled();
		expect(live.localParticipant.setMicrophoneEnabled.mock.calls).toEqual([[false]]);
		expect(live.localParticipant.setCameraEnabled.mock.calls).toEqual([[false]]);
		// no host controls for a guest: no lock/end-for-all surface
		expect(screen.queryByText('Lock meeting')).toBeNull();
		expect(screen.queryByText('End meeting for all')).toBeNull();
	});

	it('a Disconnected classified as denied (kicked) shows the removed terminal state', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' })
			.mockResolvedValueOnce({ state: 'denied' });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		// roomState.lastRoom is set the instant `new Room()` runs (inside
		// MeetRoom's constructor), which is BEFORE the awaited connect()
		// resolves and view actually flips to 'in-room' — wait for the
		// in-room marker itself so the listener connectRoom attaches is
		// guaranteed live and `view === 'in-room'` really holds.
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		roomState.lastRoom!.emit('disconnected', 'PARTICIPANT_REMOVED');

		await vi.waitFor(() => expect(screen.getByText('You were removed from the meeting.')).toBeTruthy());
		expectSinglePageHeading();
	});

	it('drops a guest viewer’s remote screen while waiting for the disconnect verdict', async () => {
		const verdict = Promise.withResolvers<{ state: 'denied' }>();
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' })
			.mockReturnValueOnce(verdict.promise);
		render(GuestJoinPage);
		await fillNameAndSubmit();
		await screen.findByText("Guests in this meeting can't see chat");
		const live = roomState.lastRoom!;
		const sharer = {
			identity: 'u:7', name: 'Presenter', isCameraEnabled: false,
			videoTrackPublications: new Map(), audioTrackPublications: new Map(),
		};
		live.remoteParticipants.set(sharer.identity, sharer);
		live.emit('participantConnected', sharer);
		await flushUI();
		const track = { attach: vi.fn((element: HTMLMediaElement) => element), detach: vi.fn() };
		const pub = { source: 'screen_share', videoTrack: track, isSubscribed: true };
		sharer.videoTrackPublications.set('screen', pub);
		live.emit('trackSubscribed', track, pub, sharer);
		await flushUI();
		const screenVideo = screen.getByTestId('tile-u:7').querySelector('video');
		expect(screenVideo).toHaveClass('ptile__video--screen');
		expect(track.attach).toHaveBeenCalledExactlyOnceWith(screenVideo);
		expect(live.localParticipant.setScreenShareEnabled).not.toHaveBeenCalled();
		live.emit('disconnected', 'PARTICIPANT_REMOVED');
		await flushUI();
		expect(track.detach).toHaveBeenCalledExactlyOnceWith(screenVideo);
		expect(screenVideo?.isConnected).toBe(false);
		live.emit('participantConnected', sharer);
		live.emit('trackSubscribed', track, pub, sharer);
		await flushUI();
		expect(track.attach).toHaveBeenCalledOnce();
		verdict.resolve({ state: 'denied' });
		await screen.findByText('You were removed from the meeting.');
	});

	it('a Disconnected classified as expired (meeting ended) shows the ended terminal state', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' })
			.mockResolvedValueOnce({ state: 'expired' });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		roomState.lastRoom!.emit('disconnected', 'ROOM_DELETED');

		await vi.waitFor(() => expect(screen.getByText('The meeting has ended.')).toBeTruthy());
		expectSinglePageHeading();
	});

	// med-shard3-021 (CWE-359): a post-disconnect reconnect poll carries the
	// same recordingActive admission fact as the original admit — a recording
	// that started mid-call must re-present RecordingConsentGate before the
	// guest rejoins, through the same gate evaluation as the first admission.
	it('a reconnect after disconnect while recording re-presents the consent gate before joining', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' })
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok2', wsPath: '/rtc', expiresAt: 'later2', recordingActive: true });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		roomState.lastRoom!.emit('disconnected', 'SERVER_SHUTDOWN');

		await vi.waitFor(() =>
			expect(
				screen.getByText('This meeting is being recorded. If you join, your voice and video will be part of the recording.'),
			).toBeTruthy(),
		);
		expectSinglePageHeading();
		// the gate sits BEFORE the reconnect's MeetRoom.connect — exactly one
		// connect so far (the original admission), none since the disconnect.
		expect(roomState.lastRoom!.connect).toHaveBeenCalledTimes(1);

		await fireEvent.click(screen.getByText('Join'));
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		expect(roomState.lastRoom!.connect).toHaveBeenLastCalledWith(`ws://${location.host}/rtc`, 'tok2');
	});

	it('declining the reconnect consent gate returns to the join form without reconnecting', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' })
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok2', wsPath: '/rtc', expiresAt: 'later2', recordingActive: true });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		roomState.lastRoom!.emit('disconnected', 'SERVER_SHUTDOWN');

		await vi.waitFor(() =>
			expect(
				screen.getByText('This meeting is being recorded. If you join, your voice and video will be part of the recording.'),
			).toBeTruthy(),
		);
		await fireEvent.click(screen.getByText("Don't join"));

		await vi.waitFor(() => expect(screen.getByText('Ask to join')).toBeTruthy()); // back at the form
		expect(roomState.lastRoom!.connect).toHaveBeenCalledTimes(1); // the pre-disconnect connect only
		expect(
			screen.queryByText('This meeting is being recorded. If you join, your voice and video will be part of the recording.'),
		).toBeNull();
	});

	// Regression: a reconnect whose poll carries NO recordingActive flag stays
	// frictionless — direct reconnection, no interstitial (pre-existing design
	// #7 behavior, now pinned).
	it('a non-recording reconnect stays frictionless — no consent gate, direct reconnection', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later' })
			.mockResolvedValueOnce({ state: 'admitted', token: 'tok2', wsPath: '/rtc', expiresAt: 'later2' });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		roomState.lastRoom!.emit('disconnected', 'SERVER_SHUTDOWN');

		await vi.waitFor(() => expect(roomState.lastRoom!.connect).toHaveBeenLastCalledWith(`ws://${location.host}/rtc`, 'tok2'));
		await vi.waitFor(() => expect(screen.getByText("Guests in this meeting can't see chat")).toBeTruthy());
		expect(screen.queryByText('This meeting is being recorded')).toBeNull();
	});

	// Meet B2 Task 10, D5's flicker-window belt.
	it('a pending poll response carrying recordingActive renders the consent text on the waiting screen', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll.mockResolvedValue({ state: 'pending', recordingActive: true });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByText('This meeting is being recorded')).toBeTruthy());
	});

	it('an admitted grant carrying recordingActive shows the interstitial before connecting', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll.mockResolvedValue({ state: 'admitted', token: 'tok', wsPath: '/rtc', expiresAt: 'later', recordingActive: true });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() =>
			expect(
				screen.getByText('This meeting is being recorded. If you join, your voice and video will be part of the recording.'),
			).toBeTruthy(),
		);
		// not connected yet — the gate sits BEFORE MeetRoom.connect.
		expect(roomState.lastRoom).toBeUndefined();

		await fireEvent.click(screen.getByText('Join'));
		await vi.waitFor(() => expect(roomState.lastRoom).toBeDefined());
		expect(roomState.lastRoom!.connect).toHaveBeenCalledWith(`ws://${location.host}/rtc`, 'tok');
	});

	// B3 retro fix (design findings #4/#5): the admitted grant's ccIdentity
	// dissolves the guest-captions attestation ceiling — a guest now attests
	// real cc frames from the bot exactly like a member does, and a spoofed
	// sender is still dropped.
	it('the admitted grant\'s ccIdentity attests the guest MeetRoom for captions', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll.mockResolvedValue({
			state: 'admitted',
			token: 'tok',
			wsPath: '/rtc',
			expiresAt: 'later',
			captionsOn: true,
			ccIdentity: 'cc:42',
		});
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(roomState.lastRoom).toBeDefined());

		// a real cc frame from the attested bot identity renders...
		roomState.lastRoom!.emit(
			'dataReceived',
			new TextEncoder().encode(JSON.stringify({ t: 'cc', sid: 's1', p: 'g:1', text: 'hi', final: true })),
			{ identity: 'cc:42' },
		);
		await vi.waitFor(() => expect(screen.getByText('hi')).toBeTruthy());

		// ...but a SPOOFED sender (not the attested bot identity) is still dropped.
		roomState.lastRoom!.emit(
			'dataReceived',
			new TextEncoder().encode(JSON.stringify({ t: 'cc', sid: 's2', p: 'g:1', text: 'spoofed', final: true })),
			{ identity: 'g:99' },
		);
		expect(screen.queryByText('spoofed')).toBeNull();
	});

	it('a denied/expired poll response renders no consent line (the flag is absent)', async () => {
		guestJoinRequest.mockResolvedValue({ requestId: 7, secret: 'sec' });
		guestPoll.mockResolvedValue({ state: 'denied' });
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByText('Your request to join was declined.')).toBeTruthy());
		expectSinglePageHeading();
		expect(screen.queryByText('This meeting is being recorded')).toBeNull();
	});

	it('expired pre-admission renders "Ask again", which requests a fresh join-request and returns to pending', async () => {
		guestJoinRequest
			.mockResolvedValueOnce({ requestId: 7, secret: 'sec' })
			.mockResolvedValueOnce({ requestId: 8, secret: 'sec2' });
		guestPoll.mockResolvedValueOnce({ state: 'expired' }).mockReturnValue(new Promise(() => {}));
		render(GuestJoinPage);

		await fillNameAndSubmit();
		await vi.waitFor(() => expect(screen.getByText('Your request has expired.')).toBeTruthy());
		expectSinglePageHeading();

		await fireEvent.click(screen.getByText('Ask again'));
		await vi.waitFor(() => expect(guestJoinRequest).toHaveBeenCalledTimes(2));
		expect(guestJoinRequest).toHaveBeenLastCalledWith('meet-slug-1', 'Alex Guest');
		await vi.waitFor(() => expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('pending'));
	});
});

describe('guest waiting controls (#897)', () => {
	const admission = { state: 'admitted', token: String(31), wsPath: '/rtc', expiresAt: 'later' };
	const request = (id: number) => ({ requestId: id, secret: String(id) });
	const exit = () => screen.getByRole('button', { name: 'Leave waiting room' });

	it('discards a pending join request when authentication is rechecked', async () => {
		const pending = Promise.withResolvers<ReturnType<typeof request>>();
		guestJoinRequest.mockReturnValueOnce(pending.promise).mockResolvedValueOnce(request(2));
		guestPoll.mockReturnValue(new Promise(() => {}));
		render(GuestJoinPage);
		await fillNameAndSubmit();
		authInitializing.set(true);
		await flushUI();
		pending.resolve(request(1));
		await pending.promise;
		await flushUI();
		expect(screen.getByRole('status')).toHaveTextContent(t('common.loading'));
		expect(screen.queryByTestId('lobby-waiting')).toBeNull();
		expect(guestPoll).not.toHaveBeenCalled();

		authInitializing.set(false);
		await flushUI();
		expect(screen.getByLabelText('Your name')).toBeEnabled();
		await fireEvent.click(screen.getByText('Ask to join'));
		await screen.findByTestId('lobby-waiting');
		expect(guestJoinRequest).toHaveBeenCalledTimes(2);
		expect(guestPoll).toHaveBeenCalledOnce();
	});

	it('discards a pending request when an auth recheck finishes before render', async () => {
		const pending = Promise.withResolvers<ReturnType<typeof request>>();
		guestJoinRequest.mockReturnValueOnce(pending.promise);
		guestPoll.mockReturnValue(new Promise(() => {}));
		render(GuestJoinPage);
		await fillNameAndSubmit();
		expect(guestJoinRequest).toHaveBeenCalledOnce();
		authInitializing.set(true);
		authInitializing.set(false);
		pending.resolve(request(1));
		await pending.promise;
		await flushUI();
		expect(screen.getByLabelText('Your name')).toBeEnabled();
		expect(screen.queryByTestId('lobby-waiting')).toBeNull();
		expect(guestPoll).not.toHaveBeenCalled();
	});

	it.each(['auth recheck', 'link change'])('drops an admission queued just before a %s without opening a room', async (change) => {
		const link = new SvelteMap([['slug', 'meet-slug-1']]);
		Object.defineProperty(page.params, 'slug', { configurable: true, get: () => link.get('slug') });
		const pending = Promise.withResolvers<typeof admission>();
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockReturnValueOnce(pending.promise);
		render(GuestJoinPage);
		await fillNameAndSubmit();
		await vi.waitFor(() => expect(guestPoll).toHaveBeenCalledOnce());
		pending.resolve(admission);
		if (change === 'auth recheck') {
			authInitializing.set(true);
			authInitializing.set(false);
		} else {
			link.set('slug', 'meet-slug-2');
		}
		await flushUI();
		expect(roomState.lastRoom).toBeUndefined();
		expect(guestPoll).toHaveBeenCalledOnce();
		expect(screen.getByLabelText('Your name')).toHaveValue(change === 'auth recheck' ? 'Alex Guest' : '');
	});

	it('retires guest media and ignores a late admission when authentication is rechecked', async () => {
		const pending = Promise.withResolvers<typeof admission>();
		const stream = fakeStream();
		const acquire = vi.fn().mockResolvedValueOnce(stream);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: acquire } });
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockReturnValueOnce(pending.promise);
		render(GuestJoinPage);
		await fillNameAndSubmit();
		await vi.waitFor(() => expect(acquire).toHaveBeenCalledOnce());
		expect(guestPoll).toHaveBeenCalledOnce();
		authInitializing.set(true);
		await flushUI();
		expect(screen.queryByTestId('lobby-waiting')).toBeNull();
		for (const track of stream.getTracks()) expect(track.stop).toHaveBeenCalledOnce();
		pending.resolve(admission);
		await pending.promise;
		await flushUI();
		expect(roomState.lastRoom).toBeUndefined();
		expect(gotoMock).not.toHaveBeenCalled();
		authenticated.set(true);
		authInitializing.set(false);
		await flushUI();
		expect(gotoMock).toHaveBeenCalledExactlyOnceWith('/meet?slug=meet-slug-1', { replaceState: true });
	});

	it('disconnects a live guest without reconnecting when authentication is rechecked', async () => {
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockResolvedValueOnce(admission);
		render(GuestJoinPage);
		await fillNameAndSubmit();
		await screen.findByTestId('leave');
		const live = roomState.lastRoom!;
		authInitializing.set(true);
		await flushUI();
		expect(live.disconnect).toHaveBeenCalledOnce();
		expect(screen.queryByTestId('leave')).toBeNull();
		authInitializing.set(false);
		await flushUI();
		live.emit('disconnected', 'SERVER_SHUTDOWN');
		await flushUI();
		expect(screen.getByLabelText('Your name')).toBeEnabled();
		expect(guestJoinRequest).toHaveBeenCalledOnce();
		expect(guestPoll).toHaveBeenCalledOnce();
	});

	it('ignores a live room disconnect during an auth recheck that finishes before render', async () => {
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockResolvedValueOnce(admission).mockReturnValue(new Promise(() => {}));
		render(GuestJoinPage);
		await fillNameAndSubmit();
		await screen.findByTestId('leave');
		const live = roomState.lastRoom!;
		authInitializing.set(true);
		authInitializing.set(false);
		live.emit('disconnected', 'SERVER_SHUTDOWN');
		await flushUI();
		expect(live.disconnect).toHaveBeenCalledOnce();
		expect(guestPoll).toHaveBeenCalledOnce();
		expect(screen.getByLabelText('Your name')).toBeEnabled();
	});

	it.each(['', '   '])('shows a fallback alert for blank meeting error detail %#', async (detail) => {
		const error = Object.create(MeetError.prototype, { detail: { value: detail } });
		guestJoinRequest.mockRejectedValueOnce(error).mockResolvedValueOnce(request(1)).mockRejectedValueOnce(error);
		guestPoll.mockResolvedValueOnce({ state: 'expired' });
		render(GuestJoinPage);
		await fillNameAndSubmit();
		expect(await screen.findByRole('alert')).toHaveTextContent(t('common.error'));
		expect(screen.getByLabelText('Your name')).toBeEnabled();
		await fireEvent.click(screen.getByText('Ask to join'));
		await fireEvent.click(await screen.findByRole('button', { name: 'Ask again' }));
		expect(await screen.findByText(t('common.error'))).toHaveAttribute('role', 'alert');
		expect(screen.getByRole('button', { name: 'Ask again' })).toBeEnabled();
		expect(guestPoll).toHaveBeenCalledOnce();
	});

	it.each([
		{ requestId: null, secret: String(1) },
		request(0),
		request(1.5),
		request(Number.MAX_SAFE_INTEGER + 1),
		{ requestId: 1, secret: null },
		{ requestId: 1, secret: '  ' },
		{ requestId: 1, secret: '1\n2' },
		{ requestId: 1, secret: '1\u001f2' },
		{ requestId: 1, secret: '1\u007f2' },
		{ requestId: 1, secret: '1 ' },
	])('keeps the form editable without polling for invalid join response %#', async (invalid) => {
		guestJoinRequest.mockResolvedValueOnce(invalid).mockResolvedValueOnce(request(2));
		guestPoll.mockReturnValue(new Promise(() => {}));
		render(GuestJoinPage);
		await fillNameAndSubmit('Example');
		expect(await screen.findByRole('alert')).toHaveTextContent(t('common.error'));
		expect(screen.getByLabelText('Your name')).toHaveValue('Example');
		expect(screen.getByLabelText('Your name')).toBeEnabled();
		expect(screen.queryByTestId('lobby-waiting')).toBeNull();
		expect(guestPoll).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByText('Ask to join'));
		await screen.findByTestId('lobby-waiting');
		expect(guestJoinRequest).toHaveBeenCalledTimes(2);
		expect(guestPoll).toHaveBeenCalledOnce();
	});

	it.each([request(1), { requestId: 2, secret: '' }, { requestId: 2, secret: '2\r3' }, { requestId: 2, secret: '2\u007f3' }])(
		'keeps the expired lobby retryable after an unusable replacement %#', async (invalid) => {
			guestJoinRequest.mockResolvedValueOnce(request(1)).mockResolvedValueOnce(invalid)
				.mockResolvedValueOnce(request(3));
			guestPoll.mockResolvedValueOnce({ state: 'expired' }).mockReturnValue(new Promise(() => {}));
			render(GuestJoinPage);
			await fillNameAndSubmit();
			await fireEvent.click(await screen.findByRole('button', { name: 'Ask again' }));
			expect(await screen.findByText(t('common.error'))).toHaveAttribute('role', 'alert');
			expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('expired');
			expect(guestPoll).toHaveBeenCalledOnce();
			await fireEvent.click(screen.getByRole('button', { name: 'Ask again' }));
			await vi.waitFor(() => expect(guestPoll).toHaveBeenCalledTimes(2));
			expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('pending');
		},
	);

	const selected = [['audioinput', 'desk-mic', true], ['videoinput', 'desk-camera', true]];

	// DOX Meet requires the submitted preview choices on each fresh room.
	// Keep the poll pending so the real device pickers can be used first.
	async function submitGuestPreview() {
		const waiting = Promise.withResolvers<typeof admission>();
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockReturnValueOnce(waiting.promise);
		const inputs = (kind: MediaDeviceKind, chosen: string): MediaDeviceInfo[] =>
			['built-in', chosen].map(deviceId => ({ kind, deviceId, label: deviceId, groupId: '', toJSON: () => ({}) }));
		vi.mocked(Room.getLocalDevices)
			.mockResolvedValueOnce(inputs('audioinput', 'desk-mic'))
			.mockResolvedValueOnce(inputs('videoinput', 'desk-camera'));
		const acquire = vi.fn(async () => fakeStream());
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: acquire } });
		render(GuestJoinPage);
		await fillNameAndSubmit();
		const mic = await screen.findByRole('combobox', { name: 'Microphone' });
		await fireEvent.change(mic, { target: { value: 'desk-mic' } });
		await fireEvent.change(screen.getByRole('combobox', { name: 'Camera' }), { target: { value: 'desk-camera' } });
		expect(acquire).toHaveBeenLastCalledWith({
			audio: { deviceId: { exact: 'desk-mic' } }, video: { deviceId: { exact: 'desk-camera' } },
		});
		await fireEvent.click(screen.getByRole('button', { name: 'Unmute' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Start video' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Join' }));
		expect(screen.queryByTestId('prejoin-preview')).toBeNull();
		expect(roomState.lastRoom).toBeUndefined();
		return waiting;
	}

	function expectGuestCapture(live: InstanceType<typeof FakeRoomInner>) {
		expect(live.switchActiveDevice.mock.calls).toEqual(selected);
		expect(live.connect).toHaveBeenCalledOnce();
		const connected = live.connect.mock.invocationCallOrder[0];
		expect(live.switchActiveDevice.mock.invocationCallOrder[1]).toBeLessThan(connected);
		for (const enable of [live.localParticipant.setMicrophoneEnabled, live.localParticipant.setCameraEnabled]) {
			expect(enable.mock.calls).toEqual([[true]]);
			expect(enable.mock.invocationCallOrder[0]).toBeGreaterThan(connected);
		}
	}

	async function failedGuestCapture() {
		const alert = await screen.findByRole('alert');
		expect(alert).toHaveTextContent("We couldn't access your camera or microphone");
		expect(screen.getByRole('button', { name: 'Retry' })).toBeEnabled();
		expect(exit()).toBeEnabled();
		expect(screen.queryByRole('toolbar', { name: 'Meeting controls' })).toBeNull();
		expect(screen.queryByTestId('leave')).toBeNull();
		expect(guestPoll).toHaveBeenCalledOnce();
		const failed = roomState.lastRoom!;
		expect(failed.disconnect).toHaveBeenCalledOnce();
		return failed;
	}

	it('applies the guest preview devices after consent on admission and reconnect', async () => {
		const waiting = await submitGuestPreview();
		const recording = { ...admission, recordingActive: true };
		guestPoll.mockResolvedValueOnce(recording);
		waiting.resolve(recording);
		const approve = await screen.findByRole('button', { name: 'Join' });
		expect(roomState.lastRoom).toBeUndefined();
		await fireEvent.click(approve);
		await screen.findByTestId('leave');
		const first = roomState.lastRoom!;
		expectGuestCapture(first);
		first.emit('disconnected', 'SERVER_SHUTDOWN');
		const reconnect = await screen.findByRole('button', { name: 'Join' });
		expect(roomState.lastRoom).toBe(first);
		await fireEvent.click(reconnect);
		await screen.findByTestId('leave');
		const second = roomState.lastRoom!;
		expect(second).not.toBe(first);
		expectGuestCapture(second);
	});

	it.each([
		{ muted: true, cameraOff: false },
		{ muted: false, cameraOff: true },
	])('respects in-room capture changes on guest reconnect (muted=$muted, cameraOff=$cameraOff)', async ({ muted, cameraOff }) => {
		const connect = vi.spyOn(PreJoinRoom.prototype, 'connect');
		try {
			const waiting = await submitGuestPreview();
			guestPoll.mockResolvedValueOnce(admission);
			waiting.resolve(admission);
			await screen.findByTestId('leave');
			const first = roomState.lastRoom!;
			expectGuestCapture(first);
			const live = connect.mock.contexts[0] as PreJoinRoom;
			live.localMuted = muted;
			live.localCameraOff = cameraOff;
			first.emit('disconnected', 'SERVER_SHUTDOWN');
			await vi.waitFor(() => expect(roomState.lastRoom).not.toBe(first));
			await screen.findByTestId('leave');
			const replacement = roomState.lastRoom!;
			expect(replacement.switchActiveDevice.mock.calls).toEqual(selected);
			expect(replacement.localParticipant.setMicrophoneEnabled.mock.calls).toEqual([[!muted]]);
			expect(replacement.localParticipant.setCameraEnabled.mock.calls).toEqual([[!cameraOff]]);
		} finally {
			connect.mockRestore();
		}
	});

	it.each([
		{ input: 'microphone', rejects: false },
		{ input: 'microphone', rejects: true },
		{ input: 'camera', rejects: false },
		{ input: 'camera', rejects: true },
	])('stops before connecting if guest $input selection fails (rejection $rejects)', async ({ input, rejects }) => {
		const waiting = await submitGuestPreview();
		roomState.onCreate = ({ switchActiveDevice }) => {
			if (input === 'camera') switchActiveDevice.mockResolvedValueOnce(true);
			if (rejects) switchActiveDevice.mockRejectedValueOnce(new Error('Device unavailable'));
			else switchActiveDevice.mockResolvedValueOnce(false);
		};
		waiting.resolve(admission);
		const failed = await failedGuestCapture();
		expect(failed.switchActiveDevice.mock.calls).toEqual(selected.slice(0, input === 'camera' ? 2 : 1));
		expect(failed.connect).not.toHaveBeenCalled();
		expect(failed.localParticipant.setMicrophoneEnabled).not.toHaveBeenCalled();
		expect(failed.localParticipant.setCameraEnabled).not.toHaveBeenCalled();
	});

	it.each(['microphone', 'camera'])('disconnects on guest %s publication failure and retries on demand', async (device) => {
		const waiting = await submitGuestPreview();
		roomState.onCreate = ({ localParticipant }) => {
			const { setMicrophoneEnabled, setCameraEnabled } = localParticipant;
			const capture = device === 'microphone' ? setMicrophoneEnabled : setCameraEnabled;
			capture.mockRejectedValueOnce(new Error('Device unavailable'));
		};
		waiting.resolve(admission);
		const failed = await failedGuestCapture();
		expect(failed.switchActiveDevice.mock.calls).toEqual(selected);
		expect(failed.connect).toHaveBeenCalledOnce();
		expect(failed.localParticipant.setMicrophoneEnabled.mock.calls).toEqual([[true]]);
		expect(failed.localParticipant.setCameraEnabled.mock.calls).toEqual(device === 'camera' ? [[true]] : []);
		roomState.onCreate = undefined;
		guestPoll.mockResolvedValueOnce(admission);
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await screen.findByTestId('leave');
		expect(roomState.lastRoom).not.toBe(failed);
		expectGuestCapture(roomState.lastRoom!);
		expect(guestJoinRequest).toHaveBeenCalledOnce();
		expect(guestPoll).toHaveBeenCalledTimes(2);
	});

	it('reports a failed guest connection and shows progress only during the requested retry', async () => {
		const retry = Promise.withResolvers<typeof admission>();
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockResolvedValueOnce(admission).mockReturnValueOnce(retry.promise);
		roomState.onCreate = room => room.connect.mockRejectedValueOnce(new Error('Connection failed'));
		render(GuestJoinPage);
		await fillNameAndSubmit();
		expect(await screen.findByRole('alert')).toHaveTextContent(t('common.error'));
		expect(screen.queryByText(t('meet.guestJoin.reconnecting'))).toBeNull();
		expect(roomState.lastRoom?.disconnect).toHaveBeenCalledOnce();
		expect(guestPoll).toHaveBeenCalledOnce();

		roomState.onCreate = undefined;
		const button = screen.getByRole('button', { name: 'Retry' });
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByText(t('meet.guestJoin.reconnecting'))).toHaveAttribute('role', 'status');
		retry.resolve(admission);
		await screen.findByTestId('leave');
		expect(screen.queryByText(t('meet.guestJoin.reconnecting'))).toBeNull();
		expect(guestJoinRequest).toHaveBeenCalledOnce();
		expect(guestPoll).toHaveBeenCalledTimes(2);
	});

	it('retires a room disconnected during camera startup before retrying admission', async () => {
		const waiting = await submitGuestPreview();
		const camera = Promise.withResolvers<undefined>();
		roomState.onCreate = ({ localParticipant }) => {
			localParticipant.setCameraEnabled.mockReturnValueOnce(camera.promise);
		};
		waiting.resolve(admission);
		await vi.waitFor(() => expect(roomState.lastRoom?.localParticipant.setCameraEnabled).toHaveBeenCalledOnce());
		const original = roomState.lastRoom!;
		original.emit('disconnected', 'SERVER_SHUTDOWN');
		const retry = await screen.findByRole('button', { name: 'Retry' });
		expect(original.disconnect).toHaveBeenCalledOnce();
		expect(screen.queryByTestId('leave')).toBeNull();
		expect(guestPoll).toHaveBeenCalledOnce();

		roomState.onCreate = undefined;
		guestPoll.mockResolvedValueOnce(admission);
		await fireEvent.click(retry);
		await screen.findByTestId('leave');
		const replacement = roomState.lastRoom!;
		expect(replacement).not.toBe(original);
		expectGuestCapture(replacement);
		camera.resolve(undefined);
		await camera.promise;
		await flushUI();
		expect(guestPoll).toHaveBeenCalledTimes(2);
		expect(replacement.disconnect).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByTestId('leave'));
		expect(replacement.disconnect).toHaveBeenCalledOnce();
	});

	it.each(['leave', 'link change'])('retires a pending guest device selection after %s', async (exitKind) => {
		const link = new SvelteMap([['slug', 'meet-slug-1']]);
		Object.defineProperty(page.params, 'slug', { configurable: true, get: () => link.get('slug') });
		const waiting = await submitGuestPreview();
		const selection = Promise.withResolvers<boolean>();
		roomState.onCreate = room => room.switchActiveDevice.mockReturnValueOnce(selection.promise);
		waiting.resolve(admission);
		await vi.waitFor(() => expect(roomState.lastRoom?.switchActiveDevice).toHaveBeenCalledOnce());
		const original = roomState.lastRoom!;
		if (exitKind === 'leave') await fireEvent.click(exit());
		else link.set('slug', 'meet-slug-2');
		await screen.findByLabelText('Your name');
		expect(original.disconnect).toHaveBeenCalledOnce();
		roomState.onCreate = undefined;
		guestJoinRequest.mockResolvedValueOnce(request(2));
		guestPoll.mockResolvedValueOnce(admission);
		await fillNameAndSubmit();
		await screen.findByTestId('leave');
		const replacement = roomState.lastRoom!;
		expect(replacement).not.toBe(original);
		selection.resolve(exitKind === 'leave');
		await selection.promise;
		await flushUI();
		expect(original.switchActiveDevice.mock.calls).toEqual(selected.slice(0, 1));
		expect(original.connect).not.toHaveBeenCalled();
		expect(original.localParticipant.setMicrophoneEnabled).not.toHaveBeenCalled();
		expect(original.localParticipant.setCameraEnabled).not.toHaveBeenCalled();
		expect(original.disconnect).toHaveBeenCalledOnce();
		expect(replacement.disconnect).not.toHaveBeenCalled();
		expect(screen.queryByRole('alert')).toBeNull();
		expect(screen.getByTestId('leave')).toBeInTheDocument();
	});

	it('leaves locally, stops the preview and permits a fresh request with an edited name', async () => {
		const stream = fakeStream();
		const acquire = vi.fn().mockResolvedValueOnce(stream).mockResolvedValueOnce(fakeStream());
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: acquire } });
		const earlier = Promise.withResolvers<typeof admission>();
		guestJoinRequest.mockResolvedValueOnce(request(1)).mockResolvedValueOnce(request(2));
		guestPoll.mockReturnValueOnce(earlier.promise).mockReturnValue(new Promise(() => {}));
		render(GuestJoinPage);
		await fillNameAndSubmit('First name');
		await vi.waitFor(() => expect(acquire).toHaveBeenCalledOnce());
		await fireEvent.click(exit());
		for (const track of stream.getTracks()) expect(track.stop).toHaveBeenCalledOnce();
		expect(screen.queryByTestId('lobby-waiting')).toBeNull();
		const name = screen.getByLabelText('Your name');
		expect(name).toHaveValue('First name');
		expect(name).toHaveFocus();
		expect(document.body).toHaveTextContent(/host may still see/i);
		expect(guestJoinRequest).toHaveBeenCalledOnce();
		await fillNameAndSubmit('Updated name');
		await vi.waitFor(() => expect(guestPoll).toHaveBeenCalledTimes(2));
		expect(guestJoinRequest).toHaveBeenCalledTimes(2);
		expect(guestJoinRequest).toHaveBeenLastCalledWith(page.params.slug, 'Updated name');
		earlier.resolve(admission);
		await earlier.promise;
		expect(roomState.lastRoom).toBeUndefined();
		expect(screen.getByTestId('lobby-waiting').dataset.state).toBe('pending');
	});

	it('ignores a replacement request that arrives after leaving the expired state', async () => {
		const pending = Promise.withResolvers<ReturnType<typeof request>>();
		guestJoinRequest.mockResolvedValueOnce(request(1)).mockReturnValueOnce(pending.promise);
		guestPoll.mockResolvedValueOnce({ state: 'expired' }).mockResolvedValue({ state: 'pending' });
		render(GuestJoinPage);
		await fillNameAndSubmit('Example');
		await fireEvent.click(await screen.findByRole('button', { name: 'Ask again' }));
		await fireEvent.click(exit());
		pending.resolve(request(2));
		await pending.promise;
		expect(screen.getByLabelText('Your name')).toHaveValue('Example');
		expect(screen.queryByTestId('lobby-waiting')).toBeNull();
		expect(guestPoll).toHaveBeenCalledOnce();
	});

	it('preserves the displayed name when the guest leaves after a denial', async () => {
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockResolvedValueOnce({ state: 'denied' });
		render(GuestJoinPage);
		await fillNameAndSubmit('Example');
		await screen.findByText('Your request to join was declined.');
		await fireEvent.click(exit());
		expect(screen.getByLabelText('Your name')).toHaveValue('Example');
		expect(guestJoinRequest).toHaveBeenCalledOnce();
		expect(roomState.lastRoom).toBeUndefined();
	});

	it.each(['voluntary leave', 'link change'])('does not re-enter a room on a delayed reconnect decision after %s', async (reason) => {
		const link = new SvelteMap([['slug', 'meet-slug-1']]);
		Object.defineProperty(page.params, 'slug', { configurable: true, get: () => link.get('slug') });
		const pending = Promise.withResolvers<typeof admission>();
		guestJoinRequest.mockResolvedValueOnce(request(1));
		guestPoll.mockResolvedValueOnce(admission).mockReturnValueOnce(pending.promise);
		render(GuestJoinPage);
		await fillNameAndSubmit('Example');
		await screen.findByTestId('leave');
		const previous = roomState.lastRoom!;
		previous.emit('disconnected', 'SERVER_SHUTDOWN');
		expect(await screen.findByText(t('meet.guestJoin.reconnecting'))).toHaveAttribute('role', 'status');
		expect(screen.queryByTestId('leave')).toBeNull();
		expect(screen.getByRole('button', { name: 'Retry' })).toBeDisabled();
		expect(previous.disconnect).toHaveBeenCalledOnce();
		previous.emit('disconnected', 'SERVER_SHUTDOWN');
		expect(guestPoll).toHaveBeenCalledTimes(2);
		if (reason === 'voluntary leave') await fireEvent.click(exit());
		else link.set('slug', 'meet-slug-2');
		expect(await screen.findByLabelText('Your name')).toHaveValue(reason === 'voluntary leave' ? 'Example' : '');
		expect(previous.disconnect).toHaveBeenCalledOnce();
		pending.resolve(admission);
		await pending.promise;
		await flushUI();
		expect(roomState.lastRoom).toBe(previous);
		expect(previous.connect).toHaveBeenCalledOnce();
		expect(screen.getByLabelText('Your name')).toBeVisible();
	});
});
