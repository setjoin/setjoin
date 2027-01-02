// MeetingRoom.test.ts — Meet B1 Task 16 named tests: gallery caps at 12 +
// overflow tile; the live region announces join/leave.
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { render, screen } from '@testing-library/svelte/svelte5';
import { SvelteMap } from 'svelte/reactivity';
import type { Participant } from 'livekit-client';

const getPresence = vi.fn<(...args: unknown[]) => Promise<Record<string, boolean>>>();

vi.mock('$lib/chat/api', async () => {
	const actual = await vi.importActual<typeof import('$lib/chat/api')>('$lib/chat/api');
	return {
		...actual,
		getPresence: (...args: unknown[]) => getPresence(...args),
	};
});

import MeetingRoom from './MeetingRoom.svelte';

function fakeParticipant(identity: string): Participant {
	return {
		identity,
		name: identity,
		isCameraEnabled: false,
		isMicrophoneEnabled: true,
		isScreenShareEnabled: false,
		videoTrackPublications: new SvelteMap(),
		audioTrackPublications: new SvelteMap(),
	} as unknown as Participant;
}

const local = fakeParticipant('u:1');

beforeEach(() => {
	getPresence.mockReset();
	getPresence.mockResolvedValue({});
});

describe('MeetingRoom gallery cap', () => {
	it('caps the gallery at 12 visible tiles total (11 remotes + local) with a "+N more" overflow tile', () => {
		// 15 remotes + 1 local = 16 total → 11 remotes rendered + local + an
		// overflow tile standing in for the other 4 remotes.
		const remotes = Array.from({ length: 15 }, (_, i) => fakeParticipant(`u:${i + 2}`));
		render(MeetingRoom, { localParticipant: local, remoteParticipants: remotes, view: 'gallery' });

		const gallery = screen.getByTestId('gallery');
		const tiles = gallery.querySelectorAll('[data-testid^="tile-"]');
		expect(tiles.length).toBe(12); // 11 remote tiles + local tile
		expect(screen.getByTestId('gallery-overflow').textContent).toContain('+4');
	});

	it('renders no overflow tile when everyone fits', () => {
		const remotes = Array.from({ length: 5 }, (_, i) => fakeParticipant(`u:${i + 2}`));
		render(MeetingRoom, { localParticipant: local, remoteParticipants: remotes, view: 'gallery' });
		expect(screen.queryByTestId('gallery-overflow')).toBeNull();
		expect(screen.getByTestId('gallery').querySelectorAll('[data-testid^="tile-"]').length).toBe(6);
	});
});

describe('MeetingRoom a11y live region', () => {
	it('announces joins and departures together on a single roster update', async () => {
		const bob = fakeParticipant('u:2');
		bob.name = 'Bob';
		const alice = fakeParticipant('u:3');
		alice.name = 'Alice';
		const { rerender } = render(MeetingRoom, { localParticipant: local, remoteParticipants: [bob] });
		await rerender({ localParticipant: local, remoteParticipants: [alice] });
		const text = screen.getAllByRole('status')[0].textContent;
		expect(text).toContain('Alice joined');
		expect(text).toContain('Bob left');
	});

	it('announces when a participant joins', async () => {
		const { rerender } = render(MeetingRoom, { localParticipant: local, remoteParticipants: [], view: 'gallery' });
		expect(screen.getByRole('status', { name: '' }).textContent).toBe('');

		await rerender({ localParticipant: local, remoteParticipants: [fakeParticipant('u:2')], view: 'gallery' });
		await vi.waitFor(() => expect(screen.getAllByRole('status')[0].textContent).toContain('joined'));
	});

	it('announces when a participant leaves', async () => {
		const { rerender } = render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [fakeParticipant('u:2')],
			view: 'gallery',
		});
		await rerender({ localParticipant: local, remoteParticipants: [], view: 'gallery' });
		await vi.waitFor(() => expect(screen.getAllByRole('status')[0].textContent).toContain('left'));
	});

	// B1 live-gate ledger fix 3: the leave announcement used to render the
	// raw LiveKit wire identity ("u:1 left the meeting") instead of the
	// participant's display name — `id` was used directly instead of looking
	// the participant up (the "joined" branch, right above, always resolved
	// `.name`). A leaving participant is already gone from remoteParticipants
	// by the time this fires, so the fix caches names while participants are
	// still present.
	it('uses the display name, never the raw wire identity, in the leave announcement', async () => {
		const bob = fakeParticipant('u:2');
		bob.name = 'Bob Remote';
		const { rerender } = render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [bob],
			view: 'gallery',
		});
		await rerender({ localParticipant: local, remoteParticipants: [], view: 'gallery' });
		await vi.waitFor(() => expect(screen.getAllByRole('status')[0].textContent).toContain('Bob Remote left the meeting'));
		expect(screen.getAllByRole('status')[0].textContent).not.toContain('u:2 left');
	});

	it('falls back to a generic label, never the raw wire identity, when the participant never set a display name', async () => {
		const noName = fakeParticipant('u:3');
		noName.name = '';
		const { rerender } = render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [noName],
			view: 'gallery',
		});
		await rerender({ localParticipant: local, remoteParticipants: [], view: 'gallery' });
		await vi.waitFor(() => expect(screen.getAllByRole('status')[0].textContent).toContain('A participant left the meeting'));
		expect(screen.getAllByRole('status')[0].textContent).not.toContain('u:3');
	});
});

// B3 Task 15: the CaptionsOverlay mount (chip + transcript + always-mounted
// log region) and its participantNames attribution map.
describe('MeetingRoom — captions mount (B3 Task 15)', () => {
	it('mounts CaptionsOverlay\'s role=log region unconditionally, even with captionsOn omitted (default false)', () => {
		render(MeetingRoom, { localParticipant: local, remoteParticipants: [], view: 'gallery' });
		expect(screen.getByRole('log', { hidden: true })).toBeTruthy();
	});

	it('shows the captions chip when captionsOn is true', () => {
		render(MeetingRoom, { localParticipant: local, remoteParticipants: [], view: 'gallery', captionsOn: true });
		expect(screen.getByText('Live captions on')).toBeTruthy();
	});

	it('hides the captions chip when captionsOn is false', () => {
		render(MeetingRoom, { localParticipant: local, remoteParticipants: [], view: 'gallery', captionsOn: false });
		expect(screen.queryByText('Live captions on')).toBeNull();
	});

	it('builds the participant name map from local + remote participants for per-speaker attribution', () => {
		const remote = fakeParticipant('u:2');
		remote.name = 'Bob Remote';
		render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [remote],
			view: 'gallery',
			captionsOn: true,
			captionSegments: [{ sid: 's1', identity: 'u:2', text: 'hi from bob', final: true }],
			captionsFinalsLog: [{ sid: 's1', identity: 'u:2', text: 'hi from bob', final: true }],
		});
		// "Bob Remote" appears twice (the sr-only log entry AND the styled
		// transcript's speaker span) — both are real per-speaker attribution,
		// not a display name-lookup fallback to the raw identity 'u:2'.
		expect(screen.queryAllByText('Bob Remote').length).toBeGreaterThan(0);
		expect(screen.queryByText('u:2')).toBeNull();
	});

	// B3 retro fix (eng #13 / design D7-break): the sr-only region reads
	// captionsFinalsLog, not captionSegments — a caller that forwards only
	// captionSegments must still see the region mount (empty is fine; this
	// pins that the NEW prop is what actually feeds it).
	it('forwards captionsFinalsLog to the sr-only region independently of captionSegments', () => {
		render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [],
			view: 'gallery',
			captionsOn: true,
			captionSegments: [],
			captionsFinalsLog: [{ sid: 's9', identity: 'u:9', text: 'from the log', final: true }],
		});
		expect(screen.getByRole('log', { hidden: true }).textContent).toContain('from the log');
	});

	it('forwards captionsHideTranscript to CaptionsOverlay', () => {
		render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [],
			view: 'gallery',
			captionsOn: true,
			captionSegments: [{ sid: 's1', identity: 'u:1', text: 'visible?', final: true }],
			captionsHideTranscript: true,
		});
		expect(screen.queryByText('visible?')).toBeNull();
		expect(screen.getByText('Live captions on')).toBeTruthy();
	});
});

describe('MeetingRoom — local presence wiring (#740)', () => {
	it('never queries presence under a rounded or aliased member ID', async () => {
		getPresence.mockResolvedValue({ '2': false });
		render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: ['u:2', 'u:02', 'u:0', 'u:9007199254740993'].map(fakeParticipant),
		});
		expect(getPresence).toHaveBeenCalledExactlyOnceWith([1, 2]);
		await vi.waitFor(() => expect(screen.getByTestId('tile-u:2').querySelector('[data-presence="offline"]')).not.toBeNull());
		expect(screen.getByTestId('tile-u:02').querySelector('[data-presence="offline"]')).toBeNull();
	});

	it('drops departed presence even if roster refreshes fail while a member leaves and returns', async () => {
		getPresence.mockResolvedValueOnce({ '2': false, '3': false }).mockRejectedValue(new Error('offline'));
		const steady = fakeParticipant('u:3');
		const { rerender } = render(MeetingRoom, {
			localParticipant: local, remoteParticipants: [fakeParticipant('u:2'), steady],
		});
		const offline = (id: string) => screen.getByTestId('tile-' + id).querySelector('[data-presence="offline"]');
		await vi.waitFor(() => expect(offline('u:2')).not.toBeNull());
		await rerender({ localParticipant: local, remoteParticipants: [steady] });
		expect(screen.queryByTestId('tile-u:2')).toBeNull();
		await rerender({ localParticipant: local, remoteParticipants: [fakeParticipant('u:2'), steady] });
		expect(getPresence.mock.calls).toEqual([[[1, 2, 3]], [[1, 3]], [[1, 2, 3]]]);
		expect(offline('u:2')).toBeNull();
		expect(offline('u:3')).not.toBeNull();
	});

	it.each(['g:9', 'u:9'])('omits organization presence for a guest viewer %s', (identity) => {
		const viewer = {
			...fakeParticipant(identity),
			attributes: identity === 'u:9' ? { 'setjoin.external': 'true' } : {},
		} as unknown as Participant;
		const { container } = render(MeetingRoom, {
			localParticipant: viewer, remoteParticipants: [fakeParticipant('u:2')],
		});
		expect(getPresence).not.toHaveBeenCalled();
		expect(container.querySelector('[data-presence]')).toBeNull();
	});

	it('passes presence="available" to intra-org tiles in gallery and speaker views while omitting presence for guests and external participants', async () => {
		const orgRemote = fakeParticipant('u:2');
		orgRemote.name = 'Alice';
		const guestRemote = fakeParticipant('g:42');
		guestRemote.name = 'Guest Sam';
		const extRemote = {
			...fakeParticipant('u:99'),
			name: 'External Bob',
			attributes: { 'setjoin.external': 'true' },
		} as unknown as Participant;

		const { container, rerender } = render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [orgRemote, guestRemote, extRemote],
			view: 'gallery',
		});

		const localTile = container.querySelector('[data-testid="tile-u:1"]')!;
		const orgTile = container.querySelector('[data-testid="tile-u:2"]')!;
		const guestTile = container.querySelector('[data-testid="tile-g:42"]')!;
		const extTile = container.querySelector('[data-testid="tile-u:99"]')!;

		expect(localTile.querySelector('[data-presence="available"]')).not.toBeNull();
		expect(orgTile.querySelector('[data-presence="available"]')).not.toBeNull();
		expect(guestTile.querySelector('[data-presence]')).toBeNull();
		expect(extTile.querySelector('[data-presence]')).toBeNull();

		// Speaker view also wires presence="available" to stage & filmstrip tiles
		await rerender({
			localParticipant: local,
			remoteParticipants: [orgRemote, guestRemote],
			view: 'speaker',
			dominantSpeakerId: 'u:2',
		});

		const stage = container.querySelector('.meeting-room__stage')!;
		const filmstrip = container.querySelector('[data-testid="filmstrip"]')!;
		expect(stage.querySelector('[data-presence="available"]')).not.toBeNull();
		expect(filmstrip.querySelector('[data-testid="tile-u:1"] [data-presence="available"]')).not.toBeNull();
		expect(filmstrip.querySelector('[data-testid="tile-g:42"] [data-presence]')).toBeNull();
	});

	it('applies presenceByIdentity overrides, maps polled getPresence booleans, and skips getPresence for guests', async () => {
		const orgRemote = fakeParticipant('u:2');
		orgRemote.name = 'Alice';
		const extRemote = {
			...fakeParticipant('u:99'),
			name: 'External Bob',
			attributes: { 'setjoin.external': 'true' },
		} as unknown as Participant;
		const guestRemote = fakeParticipant('g:77');

		getPresence.mockResolvedValue({ '1': true, '2': false });
		const { container, rerender } = render(MeetingRoom, {
			localParticipant: local,
			remoteParticipants: [orgRemote, extRemote, guestRemote],
			view: 'gallery',
		});

		await vi.waitFor(() => {
			expect(getPresence).toHaveBeenCalledWith([1, 2]);
		});
		await vi.waitFor(() => {
			expect(container.querySelector('[data-testid="tile-u:1"] [data-presence="available"]')).not.toBeNull();
			expect(container.querySelector('[data-testid="tile-u:2"] [data-presence="offline"]')).not.toBeNull();
		});
		expect(container.querySelector('[data-testid="tile-u:99"] [data-presence]')).toBeNull();
		expect(container.querySelector('[data-testid="tile-g:77"] [data-presence]')).toBeNull();

		// Explicit presenceByIdentity takes precedence and skips polling
		getPresence.mockClear();
		await rerender({
			localParticipant: local,
			remoteParticipants: [orgRemote, extRemote],
			presenceByIdentity: { 'u:1': 'dnd', 'u:2': 'busy', 'u:99': 'available' },
			view: 'gallery',
		});
		expect(container.querySelector('[data-testid="tile-u:1"] [data-presence="dnd"]')).not.toBeNull();
		expect(container.querySelector('[data-testid="tile-u:2"] [data-presence="busy"]')).not.toBeNull();
		expect(container.querySelector('[data-testid="tile-u:99"] [data-presence]')).toBeNull();
		expect(getPresence).not.toHaveBeenCalled();

		// Guest local participant never polls getPresence
		getPresence.mockClear();
		render(MeetingRoom, {
			localParticipant: fakeParticipant('g:9'),
			remoteParticipants: [orgRemote],
			view: 'gallery',
		});
		await Promise.resolve();
		expect(getPresence).not.toHaveBeenCalled();
	});
});
