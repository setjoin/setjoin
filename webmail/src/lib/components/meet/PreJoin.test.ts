// PreJoin.test.ts — Meet B1 Task 16, design #1's named tests: the
// denied-device state still allows a receive-only join, and the probe
// result renders while the Join button independently gates on the
// `joining` prop (never on the probe itself resolving).
import { describe, it, expect, vi, afterEach } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { Room } from 'livekit-client';
import PreJoin from './PreJoin.svelte';

const { FakeLocalVideoTrack } = vi.hoisted(() => {
	class FakeLocalVideoTrack {
		attach = vi.fn();
		detach = vi.fn();
		constructor(public mediaStreamTrack: unknown) {}
	}
	return { FakeLocalVideoTrack };
});
vi.mock('livekit-client', () => ({
	Room: { getLocalDevices: vi.fn(async () => []) },
	LocalVideoTrack: FakeLocalVideoTrack,
}));

const pickVideoCodec = vi.fn(async () => 'vp9' as const);
vi.mock('$lib/meet/codecProbe', () => ({
	pickVideoCodec: () => pickVideoCodec(),
}));

// Task 16b: default unsupported so the pre-existing tests below (written
// before blur existed) keep exercising the plain preview path unchanged;
// the two blur-specific tests override this per-case.
const isBlurAvailable = vi.fn((_codec: string) => false);
const setBlur = vi.fn(async (_track: unknown, _enabled: boolean) => true);
vi.mock('$lib/meet/blur', () => ({
	isBlurAvailable: (codec: string) => isBlurAvailable(codec),
	loadBlurPref: () => false,
	saveBlurPref: () => undefined,
	setBlur: (track: unknown, enabled: boolean) => setBlur(track, enabled),
}));

function fakeStream() {
	const videoTrack = { kind: 'video', enabled: true, stop: vi.fn() };
	const audioTrack = { kind: 'audio', enabled: true, stop: vi.fn() };
	return {
		getAudioTracks: () => [audioTrack],
		getVideoTracks: () => [videoTrack],
		getTracks: () => [audioTrack, videoTrack],
	} as unknown as MediaStream;
}

afterEach(() => {
	vi.clearAllMocks();
	vi.unstubAllGlobals();
	localStorage.removeItem('meet.devicePrefs');
	vi.mocked(Room.getLocalDevices).mockReset();
	isBlurAvailable.mockReturnValue(false);
});

describe('PreJoin', () => {
	it.each([
		'null',
		JSON.stringify({ micOn: 'false', camOn: 'false', audioDeviceId: null, videoDeviceId: null }),
		JSON.stringify({ micOn: true, camOn: true, audioDeviceId: 1, videoDeviceId: {} }),
	])('keeps preview and join muted for malformed saved preferences %s', async (raw) => {
		localStorage.setItem('meet.devicePrefs', raw);
		const stream = fakeStream();
		const getUserMedia = vi.fn(async () => stream);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia } });
		const onJoin = vi.fn();
		render(PreJoin, { onJoin });

		await vi.waitFor(() => expect(screen.getByRole('button', { name: 'Unmute' })).toBeEnabled());
		expect(getUserMedia).toHaveBeenCalledExactlyOnceWith({ audio: true, video: true });
		for (const track of stream.getTracks()) expect(track.enabled).toBe(false);
		await fireEvent.click(screen.getByRole('button', { name: 'Join' }));
		expect(onJoin).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
			micOn: false, camOn: false, audioDeviceId: null, videoDeviceId: null,
		}));
	});

	it('joins receive-only after denial without sending or clearing stale device IDs', async () => {
		const devices = { audioDeviceId: 'old-mic', videoDeviceId: 'old-camera' };
		localStorage.setItem('meet.devicePrefs', JSON.stringify({ ...devices, micOn: true, camOn: true }));
		vi.stubGlobal('navigator', {
			...navigator,
			mediaDevices: {
				getUserMedia: async () => {
					const err = new Error('denied');
					err.name = 'NotAllowedError';
					throw err;
				},
			},
		});
		const onJoin = vi.fn();
		render(PreJoin, { onJoin });

		const joinReceiveOnlyBtn = await screen.findByText(/receive-only|without camera|without mic/i);
		expect(joinReceiveOnlyBtn).toBeTruthy();
		expect(Room.getLocalDevices).not.toHaveBeenCalled();
		await fireEvent.click(joinReceiveOnlyBtn);
		expect(onJoin).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({
			micOn: false, camOn: false, audioDeviceId: null, videoDeviceId: null,
		}));
		expect(JSON.parse(localStorage.getItem('meet.devicePrefs')!)).toMatchObject(devices);
	});

	it('renders the probe result and disables Join only via the `joining` prop, never the probe itself', async () => {
		vi.stubGlobal('navigator', {
			...navigator,
			mediaDevices: {
				getUserMedia: async () => {
					const err = new Error('none');
					err.name = 'NotFoundError';
					throw err;
				},
			},
		});
		const onJoin = vi.fn();
		const { rerender } = render(PreJoin, { onJoin, joining: true });

		// Join is disabled while a join is already in flight (waiting on the token) …
		const joinBtn = screen.getByText(/Loading|Join/i).closest('button')!;
		expect(joinBtn).toBeDisabled();

		// … but resolves/renders the probe's result independently of that flag.
		await vi.waitFor(() => expect(pickVideoCodec).toHaveBeenCalled());
		await screen.findByTestId('prejoin-codec');

		// Once joining flips back to false the button re-enables — the probe
		// never held it hostage in the first place.
		await rerender({ onJoin, joining: false });
		expect(screen.getByText('Join').closest('button')).not.toBeDisabled();
	});

	// Task 16b: the blur toggle is hidden entirely — never a broken switch —
	// whenever the codec/browser gate says unsupported (vp8 fallback or a
	// browser lacking the background-processor stack).
	it('hides the blur toggle when the codec/browser gate says unsupported', async () => {
		isBlurAvailable.mockReturnValue(false);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: async () => fakeStream() } });
		render(PreJoin, { onJoin: vi.fn() });

		await vi.waitFor(() => expect(pickVideoCodec).toHaveBeenCalled());
		expect(screen.queryByText(/blur/i)).toBeNull();
	});

	it('shows the blur toggle and applies/persists it when the gate says supported', async () => {
		isBlurAvailable.mockReturnValue(true);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: async () => fakeStream() } });
		const onJoin = vi.fn();
		render(PreJoin, { onJoin });

		const toggle = await screen.findByText(/blur/i);
		await fireEvent.click(toggle);
		expect(setBlur).toHaveBeenCalledWith(expect.any(FakeLocalVideoTrack), true);

		const joinBtn = screen.getByText('Join').closest('button')!;
		await fireEvent.click(joinBtn);
		expect(onJoin).toHaveBeenCalledWith(expect.objectContaining({ blurEnabled: true }));
	});

	it('detaches each camera preview and stops capture even when the final detach fails', async () => {
		isBlurAvailable.mockReturnValue(true);
		const stream = fakeStream();
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: async () => stream } });
		const { unmount } = render(PreJoin, { onJoin: vi.fn() });
		const blur = await screen.findByRole('button', { name: 'Background blur off' });
		await vi.waitFor(() => expect(blur).toBeEnabled());
		setBlur.mockClear();
		await fireEvent.click(blur);
		const track = setBlur.mock.calls[0][0] as InstanceType<typeof FakeLocalVideoTrack>;
		const preview = screen.getByTestId('prejoin-preview');
		await fireEvent.click(screen.getByRole('button', { name: 'Start video' }));
		const first = preview.querySelector('video')!;
		expect(track.attach).toHaveBeenCalledExactlyOnceWith(first);
		await fireEvent.click(screen.getByRole('button', { name: 'Stop video' }));
		expect(track.detach).toHaveBeenCalledExactlyOnceWith(first);
		for (const raw of stream.getTracks()) expect(raw.stop).not.toHaveBeenCalled();

		await fireEvent.click(screen.getByRole('button', { name: 'Start video' }));
		const second = preview.querySelector('video')!;
		expect(second).not.toBe(first);
		expect(track.attach).toHaveBeenLastCalledWith(second);
		track.detach.mockImplementationOnce(() => { throw new Error('SDK unavailable'); });
		unmount();
		expect(track.detach).toHaveBeenLastCalledWith(second);
		for (const raw of stream.getTracks()) expect(raw.stop).toHaveBeenCalledOnce();
	});

	it.each(['returns false', 'rejects'])('serializes preview blur changes and rolls back when start %s', async (failure) => {
		isBlurAvailable.mockReturnValue(true);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: async () => fakeStream() } });
		const onJoin = vi.fn();
		render(PreJoin, { onJoin });
		const blur = await screen.findByRole('button', { name: 'Background blur off' });
		await vi.waitFor(() => expect(blur).toBeEnabled());
		const pending = Promise.withResolvers<boolean>();
		setBlur.mockClear().mockReturnValueOnce(pending.promise);
		await fireEvent.click(blur);
		expect(blur).toBeDisabled();
		expect(blur).toHaveAttribute('aria-pressed', 'false');
		const join = screen.getByRole('button', { name: 'Join' });
		expect(join).toBeDisabled();
		await fireEvent.click(join);
		expect(onJoin).not.toHaveBeenCalled();
		await fireEvent.click(blur);
		expect(setBlur).toHaveBeenCalledExactlyOnceWith(expect.any(FakeLocalVideoTrack), true);

		if (failure === 'rejects') pending.reject(new Error('processor unavailable'));
		else pending.resolve(false);
		await vi.waitFor(() => expect(blur).toBeEnabled());
		expect(blur).toHaveAttribute('aria-pressed', 'false');
		await fireEvent.click(screen.getByRole('button', { name: 'Join' }));
		expect(onJoin).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ blurEnabled: false }));
	});

	it('clears the blur indicator and join choice if the replacement camera cannot apply blur', async () => {
		isBlurAvailable.mockReturnValue(true);
		const cameras: MediaDeviceInfo[] = ['desk', 'laptop'].map((id) => ({
			kind: 'videoinput', deviceId: id, label: id, groupId: '', toJSON: () => ({}),
		}));
		vi.mocked(Room.getLocalDevices).mockResolvedValueOnce([]).mockResolvedValueOnce(cameras);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: async () => fakeStream() } });
		const onJoin = vi.fn();
		render(PreJoin, { onJoin });
		const camera = await screen.findByRole('combobox', { name: 'Camera' });
		const blur = screen.getByRole('button', { name: 'Background blur off' });
		await fireEvent.click(blur);
		expect(blur).toHaveAttribute('aria-pressed', 'true');

		const pending = Promise.withResolvers<boolean>();
		setBlur.mockClear().mockResolvedValueOnce(true).mockReturnValueOnce(pending.promise);
		await fireEvent.change(camera, { target: { value: 'laptop' } });
		await vi.waitFor(() => expect(setBlur).toHaveBeenCalledTimes(2));
		const join = screen.getByRole('button', { name: 'Join' });
		expect(join).toBeDisabled();
		await fireEvent.click(join);
		expect(onJoin).not.toHaveBeenCalled();
		pending.resolve(false);
		await vi.waitFor(() => expect(blur).toHaveAttribute('aria-pressed', 'false'));
		expect(setBlur).toHaveBeenLastCalledWith(expect.any(FakeLocalVideoTrack), true);
		expect(join).toBeEnabled();
		await fireEvent.click(join);
		expect(onJoin).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ videoDeviceId: 'laptop', blurEnabled: false }));
	});

	it('locks the submitted media controls and cannot restart the stopped preview while joining', async () => {
		const devices = (kind: MediaDeviceKind): MediaDeviceInfo[] =>
			['desk', 'laptop'].map((id) => ({ kind, deviceId: id, label: id, groupId: '', toJSON: () => ({}) }));
		vi.mocked(Room.getLocalDevices)
			.mockResolvedValueOnce(devices('audioinput'))
			.mockResolvedValueOnce(devices('videoinput'));
		isBlurAvailable.mockReturnValue(true);
		const stream = fakeStream();
		const acquire = vi.fn(async () => stream);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: acquire } });
		const onJoin = vi.fn();
		const { rerender } = render(PreJoin, { onJoin });
		const mic = await screen.findByRole('combobox', { name: 'Microphone' });
		const camera = screen.getByRole('combobox', { name: 'Camera' });
		expect(vi.mocked(Room.getLocalDevices).mock.calls).toEqual([['audioinput', false], ['videoinput', false]]);
		await fireEvent.click(screen.getByRole('button', { name: 'Unmute' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Start video' }));
		await fireEvent.click(screen.getByRole('button', { name: 'Join' }));
		await rerender({ onJoin, joining: true });

		expect(onJoin).toHaveBeenCalledExactlyOnceWith(expect.objectContaining({ micOn: true, camOn: true }));
		for (const name of ['Mute', 'Stop video', 'Background blur off']) {
			expect(screen.getByRole('button', { name })).toBeDisabled();
		}
		for (const select of [mic, camera]) {
			expect(select).toBeDisabled();
			await fireEvent.change(select, { target: { value: 'laptop' } });
		}
		expect(acquire).toHaveBeenCalledOnce();
		for (const track of stream.getTracks()) expect(track.stop).toHaveBeenCalledOnce();
	});

	it('stops every track if a device prompt resolves after closing the preview', async () => {
		const stream = fakeStream();
		const pending = Promise.withResolvers<MediaStream>();
		const acquire = vi.fn(() => pending.promise);
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: acquire } });
		const { unmount } = render(PreJoin, { onJoin: vi.fn() });
		await vi.waitFor(() => expect(acquire).toHaveBeenCalledOnce());
		unmount();
		pending.resolve(stream);
		await pending.promise;
		await vi.waitFor(() => {
			for (const track of stream.getTracks()) expect(track.stop).toHaveBeenCalledOnce();
		});
	});

	it('does not keep a late local preview running after choosing to join', async () => {
		const stream = fakeStream();
		const pending = Promise.withResolvers<MediaStream>();
		vi.stubGlobal('navigator', { ...navigator, mediaDevices: { getUserMedia: () => pending.promise } });
		const onJoin = vi.fn();
		render(PreJoin, { onJoin });
		await fireEvent.click(screen.getByRole('button', { name: 'Join' }));
		expect(onJoin).toHaveBeenCalledOnce();
		pending.resolve(stream);
		await pending.promise;
		await vi.waitFor(() => {
			for (const track of stream.getTracks()) expect(track.stop).toHaveBeenCalledOnce();
		});
	});
});
