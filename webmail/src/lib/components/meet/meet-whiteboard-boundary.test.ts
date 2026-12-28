import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest';
import { render, screen, fireEvent, waitFor } from '@testing-library/svelte/svelte5';
import MeetApp from './MeetApp.svelte';
import type { Meeting } from '$lib/meet/api';
import { user } from '$lib/stores/auth';
import { jmapSession } from '$lib/stores/session';
import { setLocale } from '$lib/i18n';

const wbCrashState = vi.hoisted(() => ({
	shouldThrow: true,
}));

const listMeetings = vi.fn();
const resolveSlug = vi.fn();
const join = vi.fn();

vi.mock('$lib/meet/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/meet/api')>('$lib/meet/api');
	return {
		...actual,
		listMeetings: (...a: unknown[]) => listMeetings(...a),
		resolveSlug: (...a: unknown[]) => resolveSlug(...a),
		join: (...a: unknown[]) => join(...a),
	};
});

vi.mock('$lib/jmap/websocket', () => ({
	subscribeEvent: () => () => {},
}));

vi.mock('$lib/chat/guestEventSource', () => ({
	subscribeGuestMeetEvents: () => () => {},
}));

vi.mock('$lib/meet/codecProbe', () => ({ pickVideoCodec: async () => 'vp8' as const }));

vi.mock('$lib/meet/blur', () => ({
	isBlurAvailable: () => false,
	loadBlurPref: () => false,
	saveBlurPref: () => undefined,
	setBlur: async () => true,
}));

vi.mock('./WhiteboardPanel.svelte', () => ({
	default: (_anchor: unknown) => {
		if (wbCrashState.shouldThrow) {
			throw new Error('WhiteboardPanel render crash');
		}
		const el = document.createElement('div');
		el.setAttribute('data-testid', 'whiteboard-recovered');
		el.textContent = 'Whiteboard OK';
		if (_anchor && (_anchor as Node).parentNode) {
			(_anchor as Node).parentNode!.insertBefore(el, _anchor as Node);
		}
		return {};
	},
}));

vi.mock('livekit-client', () => {
	class FakeLocalParticipant {
		identity = 'u:1';
		name = 'Alice Host';
		isCameraEnabled = false;
		isMicrophoneEnabled = false;
		isScreenShareEnabled = false;
		videoTrackPublications = new Map();
		audioTrackPublications = new Map();
		setMicrophoneEnabled = vi.fn(async () => undefined);
		setCameraEnabled = vi.fn(async () => undefined);
		setScreenShareEnabled = vi.fn(async () => undefined);
		publishData = vi.fn(async () => undefined);
		getTrackPublication = vi.fn(() => undefined);
	}
	class Room {
		static getLocalDevices = vi.fn(async () => []);
		handlers = new Map<string, Array<(...a: unknown[]) => void>>();
		localParticipant = new FakeLocalParticipant();
		remoteParticipants = new Map();
		connect = vi.fn(async () => undefined);
		disconnect = vi.fn(async () => undefined);
		removeAllListeners = vi.fn();
		on(event: string, h: (...a: unknown[]) => void) {
			const list = this.handlers.get(event) ?? [];
			list.push(h);
			this.handlers.set(event, list);
			return this;
		}
	}
	class LocalVideoTrack {
		attach = vi.fn();
		detach = vi.fn();
	}
	return {
		Room,
		LocalVideoTrack,
		RoomEvent: {
			Connected: 'connected',
			Reconnecting: 'reconnecting',
			Reconnected: 'reconnected',
			Disconnected: 'disconnected',
			ParticipantConnected: 'participantConnected',
			ParticipantDisconnected: 'participantDisconnected',
			ConnectionQualityChanged: 'connectionQualityChanged',
			ActiveSpeakersChanged: 'activeSpeakersChanged',
			DataReceived: 'dataReceived',
		},
		ConnectionQuality: { Excellent: 'excellent', Good: 'good', Poor: 'poor', Lost: 'lost', Unknown: 'unknown' },
		Track: { Source: { Camera: 'camera', Microphone: 'microphone', ScreenShare: 'screen_share' } },
		ScreenSharePresets: { h1080fps15: { encoding: {} } },
		DisconnectReason: { PARTICIPANT_REMOVED: 4 },
	};
});

function meetingFixture(): Meeting {
	return {
		meetingId: 77,
		slug: 'wb-boundary',
		title: 'Design Review',
		roomName: 'room-77',
		state: 'live',
		locked: false,
		guestAllowed: false,
		scheduledStart: null,
		scheduledEnd: null,
		chatChannelId: null,
		chatChannelMember: true,
		calendarEventId: null,
		ownerUserId: 1,
		createdAt: '',
		endedAt: null,
		myRole: 'member',
		pendingJoinRequests: [],
		recordingActive: false,
		recordingEnabled: false,
		recordings: [],
		attendance: [],
		banned: [],
		breakoutsEnabled: false,
		breakouts: [],
		myBreakoutId: null,
		captionsEnabled: false,
		captionsOn: false,
	};
}

beforeEach(() => {
	setLocale('en');
	wbCrashState.shouldThrow = true;
	user.set({ email: 'alice@example.test', isAdmin: false, hasMailbox: true, userId: 1 });
	jmapSession.set(null);
	listMeetings.mockResolvedValue([]);
	const videoTrack = { kind: 'video', enabled: true, stop: vi.fn() };
	const audioTrack = { kind: 'audio', enabled: true, stop: vi.fn() };
	vi.stubGlobal('navigator', {
		...navigator,
		mediaDevices: {
			getUserMedia: async () =>
				({
					getAudioTracks: () => [audioTrack],
					getVideoTracks: () => [videoTrack],
					getTracks: () => [audioTrack, videoTrack],
				}) as unknown as MediaStream,
		},
	});
});

afterEach(() => {
	user.set(null);
	setLocale('en');
	wbCrashState.shouldThrow = true;
	vi.clearAllMocks();
	vi.unstubAllGlobals();
});

describe('MeetApp WhiteboardPanel <svelte:boundary>', () => {
	it('contains WhiteboardPanel crash, keeps meeting room and controls intact, and recovers on Retry', async () => {
		const m = meetingFixture();
		resolveSlug.mockResolvedValue(m);
		join.mockResolvedValue({ token: 'tok', wsPath: '/rtc', expiresAt: 'later', meeting: m, recordingActive: false });

		render(MeetApp);
		await waitFor(() => expect(listMeetings).toHaveBeenCalled());
		const joinLinkInput = screen.getByPlaceholderText('Paste a meeting link or code');
		await fireEvent.input(joinLinkInput, { target: { value: m.slug } });
		await fireEvent.click(screen.getByText('Join by link'));
		await waitFor(() => expect(screen.getByText('Join')).toBeInTheDocument());
		await fireEvent.click(screen.getByText('Join'));
		await waitFor(() => expect(document.querySelector('.controls-bar')).toBeTruthy());

		await fireEvent.click(screen.getByLabelText('Whiteboard'));
		await waitFor(() => {
			expect(screen.getByText('Unable to display whiteboard')).toBeInTheDocument();
		});
		// Controls bar & video region stay intact
		expect(document.querySelector('.controls-bar')).toBeTruthy();
		expect(document.querySelector('.meet-app__video-region')).toBeTruthy();

		// Retry recovers whiteboard once fixed
		wbCrashState.shouldThrow = false;
		await fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
		await waitFor(() => {
			expect(screen.getByTestId('whiteboard-recovered')).toBeInTheDocument();
		});
	});
});
