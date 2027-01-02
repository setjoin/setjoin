// Meet B1 design 4/5 and docs/archive/designs/unified-chat-meet-control-map.md
// ME11. The cap limits visible tiles. Each current remote microphone has one
// playback sink, and the promoted screen belongs to the sharer. These are
// offline attachment checks only, with no device, SFU or capacity evidence.
import { EventEmitter } from 'node:events';
import { mount, tick, unmount } from 'svelte';
import { fromStore, writable } from 'svelte/store';
import { screen, within } from '@testing-library/svelte/svelte5';
import { describe, expect, it, onTestFinished, vi } from 'vitest';

class OfflineRoom extends EventEmitter {
	localParticipant = new Peer('u:1', true);
	remoteParticipants = new Map<string, Peer>();
}

vi.mock('livekit-client', async (importOriginal) => ({
	...await importOriginal<typeof import('livekit-client')>(),
	Room: OfflineRoom,
}));
vi.mock('$lib/meet/blur', () => ({ isBlurAvailable: () => false }));
const getPresence = vi.fn(async (_ids: number[]) => ({}));
vi.mock('$lib/chat/api', async (importOriginal) => ({
	...await importOriginal<typeof import('$lib/chat/api')>(),
	getPresence,
}));

const { ConnectionQuality, RoomEvent, Track, TrackPublication } = await import('livekit-client');
const { MeetRoom } = await import('$lib/meet/room.svelte');
const { default: MeetingRoom } = await import('./MeetingRoom.svelte');
const { Microphone, Camera, ScreenShare, ScreenShareAudio } = Track.Source;

class FakeTrack {
	element?: HTMLMediaElement;
	overlap = false;
	mediaStreamTrack = { readyState: 'live' };
	stop = vi.fn();
	attach = vi.fn((element: HTMLMediaElement) => {
		if (this.element || this.owners.has(element)) this.overlap = true;
		this.owners.set(element, this);
		this.element = element;
		return element;
	});
	detach = vi.fn((element: HTMLMediaElement) => {
		if (this.owners.get(element) === this) this.owners.delete(element);
		if (element === this.element) this.element = undefined;
		return element;
	});
	constructor(readonly source: string, readonly sid: string, private owners: Map<HTMLMediaElement, FakeTrack>) {}
	get kind() {
		return this.source === Microphone || this.source === ScreenShareAudio ? 'audio' : 'video';
	}
}

class Publication {
	isMuted = false;
	permissionStatus = TrackPublication.PermissionStatus.Allowed;
	isEnabled = true;
	subscribed = true;
	constructor(readonly source: string, readonly trackSid: string, public track?: FakeTrack) {}
	get isSubscribed() { return this.subscribed && !!this.track; }
	get audioTrack() { return this.track?.kind === 'audio' ? this.track : undefined; }
	get videoTrack() { return this.track?.kind === 'video' ? this.track : undefined; }
}

// SDK classes and Maps are deliberately not Svelte state. Replacement keeps
// the participant, publication, track SID and device-enabled flags unchanged.
class Peer {
	audioTrackPublications = new Map<string, Publication>();
	videoTrackPublications = new Map<string, Publication>();
	constructor(readonly identity: string, readonly isLocal = false) {}
	get name() { return this.identity; }
	get isMicrophoneEnabled() { return this.enabled(Microphone); }
	get isScreenShareEnabled() { return this.enabled(ScreenShare); }
	get isCameraEnabled() { return this.enabled(Camera); }
	getTrackPublication(source: string) {
		const pubs = source === Microphone || source === ScreenShareAudio ? this.audioTrackPublications : this.videoTrackPublications;
		return [...pubs.values()].find((p) => p.source === source);
	}
	private enabled(source: string) {
		const pub = this.getTrackPublication(source);
		return !!pub && !pub.isMuted;
	}
}

function fixture(count: number, pollPresence = false) {
	const room = new MeetRoom('vp8');
	const sdk = room.room as unknown as OfflineRoom;
	const local = sdk.localParticipant;
	const capture = vi.fn();
	Object.assign(local, {
		setMicrophoneEnabled: capture, setCameraEnabled: capture, setScreenShareEnabled: capture,
		publishTrack: capture, publishData: capture,
	});
	const remotes = Array.from({ length: count }, (_, i) => new Peer(`u:${i + 2}`));
	for (const peer of remotes) sdk.remoteParticipants.set(peer.identity, peer);

	const tracks: FakeTrack[] = [];
	const owners = new Map<HTMLMediaElement, FakeTrack>();
	function trackFor(peer: Peer, source: string) {
		const track = new FakeTrack(source, `${peer.identity}/${source}`, owners);
		tracks.push(track);
		return track;
	}
	function add(peer: Peer, source: string) {
		const track = trackFor(peer, source);
		const publication = new Publication(source, track.sid, track);
		const map = track.kind === 'audio' ? peer.audioTrackPublications : peer.videoTrackPublications;
		map.set(track.sid, publication);
		return track;
	}

	// The scenario supplies the expected *objects* independently of the SDK
	// maps, cap and layout logic. Include all retired tracks in every check.
	function expectActive(...expected: FakeTrack[]) {
		expect(capture).not.toHaveBeenCalled();
		for (const track of tracks) {
			expect(track.stop, track.sid).not.toHaveBeenCalled();
			expect(track.overlap, track.sid).toBe(false);
			for (const [target] of track.detach.mock.calls) expect(target, track.sid).toBeInstanceOf(HTMLMediaElement);
			const element = track.element;
			if (!expected.includes(track)) {
				expect(element, track.sid).toBeUndefined();
				continue;
			}
			expect(element, track.sid).toBeInstanceOf(track.kind === 'audio' ? HTMLAudioElement : HTMLVideoElement);
			expect(element?.isConnected, track.sid).toBe(true);
			expect(element?.autoplay, track.sid).toBe(true);
			if (track.kind === 'audio') expect(element?.muted, track.sid).toBe(false);
			expect(owners.get(element!), track.sid).toBe(track);
		}
		expect(owners.size).toBe(expected.length);
	}

	const view = fromStore(writable<'gallery' | 'speaker'>('gallery'));
	async function show() {
		const target = document.body.appendChild(document.createElement('div'));
		const component = mount(MeetingRoom, {
			target,
			props: {
				get localParticipant() { return room.localParticipant; },
				get remoteParticipants() { return room.participants; },
				get mediaRevision() { return room.mediaRevision; },
				get dominantSpeakerId() { return room.dominantSpeakerId; },
				get connectionQuality() { return room.connectionQuality; },
				get raisedHands() { return room.raisedHands; },
				get view() { return view.current; },
				presenceByIdentity: pollPresence ? undefined : {},
			},
		});
		async function close() {
			if (!target.isConnected) return;
			await unmount(component);
			target.remove();
		}
		onTestFinished(close);
		await tick();
		return close;
	}
	async function start() {
		sdk.emit(RoomEvent.Connected);
		return show();
	}
	return { sdk, local, remotes, add, trackFor, expectActive, view, start, show };
}

describe('MeetingRoom inbound media', () => {
	it('attaches a remote microphone and camera, excluding the local microphone and an unsubscribed remote', async () => {
		const f = fixture(2);
		const [remote, pending] = f.remotes;
		const self = f.add(f.local, Microphone);
		const mic = f.add(remote, Microphone);
		const camera = f.add(remote, Camera);
		pending.audioTrackPublications.set('waiting', new Publication(Microphone, 'waiting'));
		await f.start();
		f.expectActive(mic, camera);
		expect(camera.element).toBe(screen.getByTestId('tile-u:2').querySelector('video'));
		expect(camera.element).not.toHaveClass('ptile__video--screen');
		expect(camera.element).not.toHaveClass('ptile__video--mirror');
		expect(self.attach).not.toHaveBeenCalled();
	});

	it('keeps local camera framing mirrored and never plays the local screen or microphone', async () => {
		const f = fixture(1);
		const camera = f.add(f.local, Camera);
		const screenTrack = f.add(f.local, ScreenShare);
		const mic = f.add(f.local, Microphone);
		await f.start();
		f.expectActive(camera);
		expect(camera.element).toHaveClass('ptile__video--mirror');
		expect(camera.element).not.toHaveClass('ptile__video--screen');
		expect(camera.element?.muted).toBe(true);
		expect(screenTrack.attach).not.toHaveBeenCalled();
		expect(mic.attach).not.toHaveBeenCalled();
	});

	it('keeps every microphone attached across the gallery boundary, reordering and speaker changes', async () => {
		const f = fixture(11);
		const microphones = f.remotes.map((peer) => f.add(peer, Microphone));
		const self = f.add(f.local, Microphone);
		await f.start();
		f.expectActive(...microphones);
		expect(screen.queryByTestId('gallery-overflow')).toBeNull();

		const extra = new Peer('u:13');
		const extraMic = f.add(extra, Microphone);
		f.sdk.remoteParticipants.set(extra.identity, extra);
		f.sdk.emit(RoomEvent.ParticipantConnected, extra);
		await tick();
		const all = [...microphones, extraMic];
		expect(screen.getByTestId('gallery-overflow')).toHaveTextContent('+1');
		expect(screen.queryByTestId('tile-u:13')).toBeNull();
		expect(screen.getByTestId('gallery').querySelectorAll('[data-testid^="tile-"]')).toHaveLength(12);
		f.expectActive(...all);

		f.sdk.emit(RoomEvent.ActiveSpeakersChanged, [extra]);
		f.view.current = 'speaker';
		await tick();
		expect(screen.getByTestId('tile-u:13')).toBeInTheDocument();
		f.expectActive(...all);
		f.sdk.remoteParticipants = new Map([...f.sdk.remoteParticipants].reverse());
		f.sdk.emit(RoomEvent.ParticipantConnected, extra);
		f.view.current = 'gallery';
		await tick();
		expect(screen.getByTestId('tile-u:13')).toBeInTheDocument();
		expect(screen.queryByTestId('tile-u:2')).toBeNull();
		f.expectActive(...all);
		for (const track of all) expect(track.attach, track.sid).toHaveBeenCalledTimes(1);
		expect(self.attach).not.toHaveBeenCalled();

		f.sdk.remoteParticipants.delete('u:2');
		f.sdk.emit(RoomEvent.ParticipantDisconnected, f.remotes[0]);
		await tick();
		f.expectActive(...all.slice(1));
		expect(screen.queryByTestId('gallery-overflow')).toBeNull();
	});

	it.each([false, true])('promotes the screen over a different speaker with camera enabled = %s', async (cameraOn) => {
		const f = fixture(2);
		const [speaker, sharer] = f.remotes;
		const mic = f.add(sharer, Microphone);
		const camera = cameraOn ? f.add(sharer, Camera) : undefined;
		const share = f.add(sharer, ScreenShare);
		const pub = sharer.videoTrackPublications.get(share.sid)!;
		f.sdk.emit(RoomEvent.ActiveSpeakersChanged, [speaker]);
		await f.start();
		const tile = screen.getByTestId('tile-u:3');
		expect(screen.getByTestId('filmstrip')).not.toContainElement(tile);
		f.expectActive(mic, share);
		expect(share.element).toBe(tile.querySelector('video'));
		expect(share.element).toHaveClass('ptile__video--screen');
		expect(share.element).not.toHaveClass('ptile__video--mirror');
		if (camera) expect(camera.attach).not.toHaveBeenCalled();

		sharer.videoTrackPublications.delete(share.sid);
		f.sdk.emit(RoomEvent.TrackUnpublished, pub, sharer);
		await tick();
		expect(screen.getByTestId('gallery')).toBeInTheDocument();
		f.expectActive(mic, ...(camera ? [camera] : []));
		if (camera) expect(camera.element).not.toHaveClass('ptile__video--screen');
		expect(mic.attach).toHaveBeenCalledTimes(1);
	});

	it('switches directly to the next active screen before returning to speaker view', async () => {
		const f = fixture(3);
		const [first, second, speaker] = f.remotes;
		const firstScreen = f.add(first, ScreenShare);
		const secondScreen = f.add(second, ScreenShare);
		f.view.current = 'speaker';
		f.sdk.emit(RoomEvent.ActiveSpeakersChanged, [speaker]);
		await f.start();
		f.expectActive(firstScreen);
		for (const [peer, track, expected] of [
			[first, firstScreen, [secondScreen]],
			[second, secondScreen, []],
		] as const) {
			const pub = peer.videoTrackPublications.get(track.sid)!;
			peer.videoTrackPublications.delete(track.sid);
			f.sdk.emit(RoomEvent.TrackUnpublished, pub, peer);
			await tick();
			f.expectActive(...expected);
		}
		expect(screen.getByTestId('filmstrip')).not.toContainElement(screen.getByTestId('tile-u:4'));
	});

	it('promotes a newly subscribed overflow sharer and releases a muted screen without losing audio', async () => {
		const f = fixture(14);
		const sharer = f.remotes[13];
		const mic = f.add(sharer, Microphone);
		const share = f.trackFor(sharer, ScreenShare);
		const pub = new Publication(ScreenShare, share.sid);
		await f.start();
		expect(screen.getByTestId('gallery-overflow')).toHaveTextContent('+3');
		f.expectActive(mic);

		sharer.videoTrackPublications.set(share.sid, pub);
		f.sdk.emit(RoomEvent.TrackPublished, pub, sharer);
		await tick();
		expect(screen.getByTestId('gallery')).toBeInTheDocument();
		f.expectActive(mic);
		pub.track = share;
		f.sdk.emit(RoomEvent.TrackSubscribed, share, pub, sharer);
		await tick();
		f.expectActive(mic, share);
		expect(share.element).toBe(screen.getByTestId('tile-u:15').querySelector('video'));

		pub.isMuted = true;
		f.sdk.emit(RoomEvent.TrackMuted, pub, sharer);
		await tick();
		expect(screen.getByTestId('gallery-overflow')).toHaveTextContent('+3');
		f.expectActive(mic);
		pub.isMuted = false;
		f.sdk.emit(RoomEvent.TrackUnmuted, pub, sharer);
		await tick();
		f.expectActive(mic, share);
		expect(mic.attach).toHaveBeenCalledTimes(1);
	});

	it('does not give a pending share priority over a subscribed screen or retain it after unsubscribe', async () => {
		const f = fixture(2);
		const [pending, sharer] = f.remotes;
		pending.videoTrackPublications.set('waiting', new Publication(ScreenShare, 'waiting'));
		const share = f.add(sharer, ScreenShare);
		const pub = sharer.videoTrackPublications.get(share.sid)!;
		await f.start();
		f.expectActive(share);
		expect(share.element).toBe(screen.getByTestId('tile-u:3').querySelector('video'));

		pub.track = undefined;
		f.sdk.emit(RoomEvent.TrackUnsubscribed, share, pub, sharer);
		await tick();
		f.expectActive();
		expect(screen.getByTestId('gallery')).toBeInTheDocument();
	});

	it.each([Microphone, Camera, ScreenShare])('rebinds a replaced %s track on the same SDK objects', async (source) => {
		const f = fixture(1);
		const peer = f.remotes[0];
		const before = f.add(peer, source);
		const pubs = before.kind === 'audio' ? peer.audioTrackPublications : peer.videoTrackPublications;
		const pub = pubs.get(before.sid)!;
		await f.start();
		f.expectActive(before);
		const oldElement = before.element;

		const next = f.trackFor(peer, source);
		pub.track = next;
		f.sdk.emit(RoomEvent.TrackSubscribed, next, pub, peer);
		await tick();
		f.expectActive(next);
		expect(before.detach).toHaveBeenCalledWith(oldElement);
		f.sdk.emit(RoomEvent.TrackUnsubscribed, before, pub, peer);
		await tick();
		f.expectActive(next);
		f.sdk.emit(RoomEvent.TrackSubscribed, next, pub, peer);
		await tick();
		f.expectActive(next);
		expect(next.attach).toHaveBeenCalledTimes(1);

		pub.track = undefined;
		f.sdk.emit(RoomEvent.TrackUnsubscribed, next, pub, peer);
		await tick();
		f.expectActive();
	});

	it('plays one microphone once across duplicate publication references and subscription callbacks', async () => {
		const f = fixture(1);
		const [peer] = f.remotes;
		const mic = f.add(peer, Microphone);
		const pub = peer.audioTrackPublications.get(mic.sid)!;
		peer.audioTrackPublications.set('duplicate', pub);
		await f.start();
		f.expectActive(mic);
		f.sdk.emit(RoomEvent.TrackSubscribed, mic, pub, peer);
		await tick();
		f.expectActive(mic);
		expect(mic.attach).toHaveBeenCalledTimes(1);
		pub.track = undefined;
		f.sdk.emit(RoomEvent.TrackUnsubscribed, mic, pub, peer);
		await tick();
		f.expectActive();
	});

	it.each([Microphone, Camera, ScreenShare])('withdraws revoked %s while the same SDK track is still referenced', async (source) => {
		const f = fixture(2);
		const [peer, other] = f.remotes;
		const unaffected = f.add(other, Microphone);
		const track = f.add(peer, source);
		const pub = peer.getTrackPublication(source)!;
		await f.start();
		f.expectActive(track, unaffected);
		pub.permissionStatus = TrackPublication.PermissionStatus.NotAllowed;
		f.sdk.emit(RoomEvent.TrackSubscriptionPermissionChanged, pub, pub.permissionStatus, peer);
		await tick();
		f.expectActive(unaffected);
		f.sdk.emit(RoomEvent.TrackSubscribed, track, pub, peer);
		await tick();
		f.expectActive(unaffected);

		pub.subscribed = false;
		pub.permissionStatus = TrackPublication.PermissionStatus.Allowed;
		f.sdk.emit(RoomEvent.TrackSubscriptionPermissionChanged, pub, pub.permissionStatus, peer);
		await tick();
		f.expectActive(unaffected);
		pub.subscribed = true;
		track.mediaStreamTrack.readyState = 'ended';
		f.sdk.emit(RoomEvent.TrackSubscriptionStatusChanged, pub, TrackPublication.SubscriptionStatus.Subscribed, peer);
		await tick();
		f.expectActive(unaffected);
		expect(track.attach).toHaveBeenCalledTimes(1);
		expect(unaffected.attach).toHaveBeenCalledTimes(1);
	});

	it.each(['reconnect', 'participant disconnect'])('clears stale speaker selection and tile indicators after %s', async (event) => {
		const f = fixture(12);
		const [first] = f.remotes;
		const speaker = f.remotes[11];
		const mic = f.add(first, Microphone);
		const hand = new TextEncoder().encode(JSON.stringify({ t: 'hand', v: true }));
		const tile = (peer: Peer) => screen.getByTestId('tile-' + peer.identity);
		await f.start();
		f.sdk.emit(RoomEvent.ActiveSpeakersChanged, [speaker]);
		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Poor, speaker);
		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Good, first);
		f.sdk.emit(RoomEvent.DataReceived, hand, speaker);
		f.sdk.emit(RoomEvent.DataReceived, hand, first);
		await tick();
		expect(screen.getByTestId('gallery-overflow')).toHaveTextContent('+1');
		expect(screen.queryByTestId('tile-u:13')).toBeNull();

		f.view.current = 'speaker';
		await tick();
		expect(screen.getByTestId('filmstrip')).not.toContainElement(tile(speaker));
		expect(within(tile(speaker)).getByLabelText('Raise hand')).toBeInTheDocument();
		expect(within(tile(speaker)).getByRole('img', { name: 'Connection: poor' })).toBeInTheDocument();

		if (event === 'reconnect') f.sdk.emit(RoomEvent.Reconnecting);
		f.sdk.remoteParticipants.delete(speaker.identity);
		if (event === 'reconnect') f.sdk.emit(RoomEvent.Reconnected);
		else f.sdk.emit(RoomEvent.ParticipantDisconnected, speaker);
		f.view.current = 'gallery';
		await tick();
		expect(screen.queryByTestId('gallery-overflow')).toBeNull();
		expect(screen.getByTestId('gallery').lastElementChild).toBe(tile(f.local));

		const returning = new Peer(speaker.identity);
		f.sdk.remoteParticipants.set(returning.identity, returning);
		f.sdk.emit(RoomEvent.ParticipantConnected, returning);
		f.view.current = 'speaker';
		await tick();
		expect(screen.getByTestId('filmstrip')).toContainElement(tile(returning));
		expect(screen.getByTestId('filmstrip')).not.toContainElement(tile(first));
		expect(within(tile(returning)).queryByLabelText('Raise hand')).toBeNull();
		expect(within(tile(returning)).getByRole('img', { name: 'Connection: unknown' })).toBeInTheDocument();
		expect(within(tile(first)).getByLabelText('Raise hand')).toBeInTheDocument();
		expect(within(tile(first)).getByRole('img', { name: 'Connection: good' })).toBeInTheDocument();

		f.sdk.emit(RoomEvent.ActiveSpeakersChanged, [returning]);
		f.sdk.emit(RoomEvent.DataReceived, hand, returning);
		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Excellent, returning);
		await tick();
		expect(screen.getByTestId('filmstrip')).not.toContainElement(tile(returning));
		expect(within(tile(returning)).getByLabelText('Raise hand')).toBeInTheDocument();
		expect(within(tile(returning)).getByRole('img', { name: 'Connection: excellent' })).toBeInTheDocument();
		f.expectActive(mic);
		expect(mic.attach).toHaveBeenCalledOnce();
	});

	it('keeps local speaker and quality through an empty reconnect roster and the next join', async () => {
		const f = fixture(1);
		f.view.current = 'speaker';
		await f.start();
		f.sdk.emit(RoomEvent.ActiveSpeakersChanged, [f.local]);
		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Poor, f.local);
		f.sdk.emit(RoomEvent.Reconnecting);
		f.sdk.remoteParticipants.clear();
		f.sdk.emit(RoomEvent.Reconnected);
		await tick();
		expect(screen.getAllByTestId(/^tile-/)).toEqual([screen.getByTestId('tile-u:1')]);
		const newcomer = new Peer('u:3');
		f.sdk.remoteParticipants.set(newcomer.identity, newcomer);
		f.sdk.emit(RoomEvent.ParticipantConnected, newcomer);
		await tick();
		expect(screen.getByTestId('filmstrip')).toContainElement(screen.getByTestId('tile-u:3'));
		expect(within(screen.getByTestId('tile-u:1')).getByRole('img', { name: 'Connection: poor' })).toBeInTheDocument();
	});

	it('reconciles replaced tracks on reconnect and ignores further callbacks after disconnect', async () => {
		const f = fixture(1);
		const [peer] = f.remotes;
		const old = f.add(peer, Microphone);
		await f.start();
		f.expectActive(old);
		f.sdk.emit(RoomEvent.Reconnecting);
		const next = f.add(peer, Microphone);
		f.sdk.emit(RoomEvent.Reconnected);
		await tick();
		f.expectActive(next);
		f.sdk.emit(RoomEvent.Disconnected);
		f.sdk.emit(RoomEvent.ParticipantConnected, peer);
		f.sdk.emit(RoomEvent.Reconnected);
		await tick();
		f.expectActive();
	});

	it('does not poll presence or interrupt the other microphone on mute and unmute', async () => {
		getPresence.mockClear();
		const f = fixture(2, true);
		const [peer, other] = f.remotes;
		const mic = f.add(peer, Microphone);
		const steady = f.add(other, Microphone);
		const pub = peer.getTrackPublication(Microphone)!;
		await f.start();
		f.expectActive(mic, steady);
		expect(getPresence).toHaveBeenCalledExactlyOnceWith([1, 2, 3]);
		pub.isMuted = true;
		f.sdk.emit(RoomEvent.TrackMuted, pub, peer);
		await tick();
		f.expectActive(steady);
		pub.isMuted = false;
		f.sdk.emit(RoomEvent.TrackUnmuted, pub, peer);
		await tick();
		f.expectActive(mic, steady);
		expect(getPresence).toHaveBeenCalledOnce();
		expect(steady.attach).toHaveBeenCalledOnce();
	});

	it('releases a failed partial attachment and continues playing other tracks', async () => {
		const f = fixture(2);
		const failed = f.add(f.remotes[0], Microphone);
		const good = f.add(f.remotes[1], Microphone);
		failed.attach.mockImplementationOnce((element) => {
			failed.element = element;
			throw new Error('Simulated playback failure');
		});
		await f.start();
		f.expectActive(good);
		expect(failed.detach).toHaveBeenCalledExactlyOnceWith(failed.attach.mock.calls[0][0]);
		const replacement = f.add(f.remotes[0], Microphone);
		f.sdk.emit(RoomEvent.TrackSubscribed, replacement, f.remotes[0].getTrackPublication(Microphone), f.remotes[0]);
		await tick();
		f.expectActive(good, replacement);
		expect(good.attach).toHaveBeenCalledOnce();
	});

	it('clears the owned audio element if SDK detach fails during deactivation', async () => {
		const f = fixture(2);
		const [peer, other] = f.remotes;
		const mic = f.add(peer, Microphone);
		const good = f.add(other, Microphone);
		const pub = peer.getTrackPublication(Microphone)!;
		await f.start();
		f.expectActive(mic, good);
		const element = mic.element!;
		// jsdom has no media pipeline. Give the element a synthetic source
		// so dropping the DOM node without silencing it cannot pass.
		Object.defineProperty(element, 'srcObject', { value: {}, writable: true });
		mic.detach.mockImplementationOnce(() => { throw new Error('SDK unavailable'); });
		pub.isEnabled = false;
		f.sdk.emit(RoomEvent.TrackSubscriptionStatusChanged, pub, TrackPublication.SubscriptionStatus.Unsubscribed, peer);
		await tick();
		expect(mic.detach).toHaveBeenCalledExactlyOnceWith(element);
		expect(element.srcObject).toBeNull();
		expect(element.isConnected).toBe(false);
		expect(mic.stop).not.toHaveBeenCalled();
		expect(good.element?.isConnected).toBe(true);
		expect(good.attach).toHaveBeenCalledOnce();
	});

	it('detaches on unmount, remounts once and retires all microphones on disconnect', async () => {
		const f = fixture(1);
		const [peer] = f.remotes;
		const mic = f.add(peer, Microphone);
		const other = f.add(peer, ScreenShareAudio);
		const bot = new Peer('cc:7');
		const botMic = f.add(bot, Microphone);
		f.sdk.remoteParticipants.set(bot.identity, bot);
		const close = await f.start();
		f.expectActive(mic);
		const first = mic.element;
		await close();
		f.expectActive();
		expect(first?.isConnected).toBe(false);
		await f.show();
		f.expectActive(mic);
		expect(mic.element).not.toBe(first);
		expect(mic.attach).toHaveBeenCalledTimes(2);
		f.sdk.emit(RoomEvent.Disconnected);
		await tick();
		f.expectActive();
		f.sdk.emit(RoomEvent.TrackSubscribed, mic, peer.audioTrackPublications.get(mic.sid), peer);
		await tick();
		f.expectActive();
		expect(mic.attach).toHaveBeenCalledTimes(2);
		expect(other.attach).not.toHaveBeenCalled();
		expect(botMic.attach).not.toHaveBeenCalled();
	});

	it.each(['local object', 'omitted participant'])('keeps the local degraded status separate from remote quality with %s', async (form) => {
		const f = fixture(1);
		const [peer] = f.remotes;
		const explicit = form === 'local object';
		const status = /Connection degraded/;
		const localTile = () => within(screen.getByTestId('tile-u:1'));
		const remoteTile = () => within(screen.getByTestId('tile-u:2'));
		await f.start();
		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Poor, peer);
		await tick();
		expect(remoteTile().getByRole('img', { name: 'Connection: poor' })).toBeInTheDocument();
		expect(localTile().queryByRole('img', { name: 'Connection: poor' })).toBeNull();
		expect(screen.queryByText(status)).toBeNull();

		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Poor, ...(explicit ? [f.local] : []));
		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Good, peer);
		await tick();
		expect(screen.getByText(status)).toHaveAttribute('role', 'status');
		expect(localTile().getByRole('img', { name: 'Connection: poor' })).toBeInTheDocument();
		expect(remoteTile().getByRole('img', { name: 'Connection: good' })).toBeInTheDocument();

		// Recovery can arrive through the other event form. A stale alias in
		// the map must never override the most recent local quality.
		f.sdk.emit(RoomEvent.ConnectionQualityChanged, ConnectionQuality.Excellent, ...(explicit ? [] : [f.local]));
		await tick();
		expect(screen.queryByText(status)).toBeNull();
		expect(localTile().getByRole('img', { name: 'Connection: excellent' })).toBeInTheDocument();
	});
});
