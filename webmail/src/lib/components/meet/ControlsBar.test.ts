// ControlsBar.test.ts — Meet B1 Task 16 named tests: host-only controls hide
// for a plain member, and end-for-all is the one destructive action that
// gates behind a confirm Dialog (Leave never does — design #18).
import { describe, it, expect, vi } from 'vitest';
import { render, screen, fireEvent } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import ControlsBar from './ControlsBar.svelte';
import type { MeetRoom } from '$lib/meet/room.svelte';
import { saveBlurPref } from '$lib/meet/blur';

vi.mock('$lib/meet/blur', () => ({ saveBlurPref: vi.fn() }));

function fakeRoom(): MeetRoom {
	return {
		localMuted: true,
		localCameraOff: true,
		screenSharing: false,
		raisedHandSelf: false,
		toggleMic: vi.fn(),
		toggleCamera: vi.fn(),
		toggleScreenShare: vi.fn(),
		toggleRaiseHand: vi.fn(),
		sendReaction: vi.fn(),
	} as unknown as MeetRoom;
}

const baseProps = {
	room: fakeRoom(),
	locked: false,
	view: 'gallery' as const,
	participants: [],
	onViewChange: vi.fn(),
	onLock: vi.fn(),
	onKick: vi.fn(),
	onSetRole: vi.fn(),
	onLeave: vi.fn(),
	onEndForAll: vi.fn(),
	onToggleWhiteboard: vi.fn(),
	whiteboardOpen: false,
	breakoutsEnabled: false,
	recordingEnabled: false,
	recordingState: 'idle' as const,
	onStartRecording: vi.fn(async () => undefined),
	onStopRecording: vi.fn(),
	onStartCaptions: vi.fn(async () => undefined),
	onStopCaptions: vi.fn(),
};

describe('ControlsBar', () => {
	it.each(['unmount', 'replacement'])('ignores a pending blur change after room %s', async (exit) => {
		vi.mocked(saveBlurPref).mockClear();
		const pending = Promise.withResolvers<void>();
		const toggleBlur = vi.fn(() => pending.promise);
		const room = Object.assign(fakeRoom(), { blurSupported: true, blurEnabled: false, toggleBlur });
		const props = { ...baseProps, room, selfRole: 'member' as const };
		const { rerender, unmount } = render(ControlsBar, props);
		const button = screen.getByRole('button', { name: /blur/i });
		await fireEvent.click(button);
		expect(button).toBeDisabled();
		await fireEvent.click(button);
		expect(toggleBlur).toHaveBeenCalledExactlyOnceWith(true);
		if (exit === 'replacement') {
			const next = Object.assign(fakeRoom(), { blurSupported: true, blurEnabled: true, toggleBlur: vi.fn() });
			await rerender({ ...props, room: next });
			const nextButton = screen.getByRole('button', { name: /blur/i });
			expect(nextButton).toBeEnabled();
			await fireEvent.click(nextButton);
			expect(saveBlurPref).toHaveBeenCalledExactlyOnceWith(true);
		} else {
			unmount();
		}
		pending.resolve();
		await pending.promise;
		expect(saveBlurPref).toHaveBeenCalledTimes(exit === 'replacement' ? 1 : 0);
	});

	it('toggles media once per keypress and ignores typing and unrelated shortcuts', async () => {
		const room = fakeRoom();
		const { container } = render(ControlsBar, { ...baseProps, room, selfRole: 'member' });
		const select = document.createElement('select');
		container.append(select);
		await fireEvent.keyDown(select, { key: 'm' });
		await fireEvent.keyDown(document.body, { key: 'm', ctrlKey: true });
		await fireEvent.keyDown(document.body, { key: 'm', isComposing: true });
		await fireEvent.keyDown(document.body, { key: 'M', shiftKey: true });
		await fireEvent.keyDown(document.body, { key: 'E', ctrlKey: true, shiftKey: true });
		await fireEvent.keyDown(document.body, { key: 'e', ctrlKey: true, metaKey: true });
		expect(room.toggleMic).not.toHaveBeenCalled();
		expect(room.toggleCamera).not.toHaveBeenCalled();
		for (const repeat of [false, true]) {
			await fireEvent.keyDown(document.body, { key: 'm', repeat });
			await fireEvent.keyDown(document.body, { key: 'e', ctrlKey: true, repeat });
		}
		expect(room.toggleMic).toHaveBeenCalledOnce();
		expect(room.toggleCamera).toHaveBeenCalledOnce();
	});

	it('hides host-only controls (lock, end-for-all) for a plain member and shows Leave instead', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member' });
		expect(screen.queryByLabelText('Lock meeting')).toBeNull();
		expect(screen.queryByTestId('end-for-all')).toBeNull();
		expect(screen.getByTestId('leave')).toBeTruthy();
	});

	it('shows host-only controls for the host', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host' });
		expect(screen.getByLabelText('Lock meeting')).toBeTruthy();
		expect(screen.getByTestId('end-for-all')).toBeTruthy();
	});

	it('end-for-all opens the confirm Dialog before calling onEndForAll', async () => {
		const onEndForAll = vi.fn();
		render(ControlsBar, { ...baseProps, selfRole: 'host', onEndForAll });
		await fireEvent.click(screen.getByTestId('end-for-all'));
		expect(screen.getByText('End meeting for everyone?')).toBeTruthy();
		expect(onEndForAll).not.toHaveBeenCalled(); // not yet — only the dialog opened
		await fireEvent.click(screen.getByTestId('end-for-all-confirm'));
		expect(onEndForAll).toHaveBeenCalled();
	});

	it.each(['end-for-all', 'start-recording', 'kick'])('retires the %s confirmation on room replacement', async (action) => {
		const props = {
			...baseProps, selfRole: 'host' as const, recordingEnabled: true,
			participants: [{ identity: 'u:2', displayName: 'Alice', role: 'member' as const }],
		};
		const { rerender } = render(ControlsBar, props);
		if (action === 'kick') {
			await fireEvent.click(screen.getByLabelText('Participants'));
			await fireEvent.click(screen.getByText('Remove'));
		} else if (action === 'start-recording') {
			await fireEvent.click(screen.getByLabelText('Start recording'));
		} else {
			await fireEvent.click(screen.getByTestId('end-for-all'));
		}
		expect(screen.getByTestId(action + '-confirm')).toBeTruthy();
		await rerender({ room: fakeRoom() });
		expect(screen.queryByTestId(action + '-confirm')).toBeNull();
	});

	it('isolates pending caption and recording starts across room replacement', async () => {
		const old = Promise.withResolvers<void>();
		const current = Promise.withResolvers<void>();
		const onStartRecording = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		const onStartCaptions = vi.fn().mockReturnValueOnce(old.promise).mockReturnValueOnce(current.promise);
		const { rerender } = render(ControlsBar, {
			...baseProps, selfRole: 'host', recordingEnabled: true, captionsEnabled: true,
			captionsConfigured: true, onStartRecording, onStartCaptions,
		});
		const captions = () => screen.getByLabelText('Turn on live captions');
		const recordButton = () => screen.getByTestId('start-recording-confirm');
		async function startBoth() {
			expect(captions()).toBeEnabled();
			await fireEvent.click(captions());
			await fireEvent.click(screen.getByLabelText('Start recording'));
			expect(recordButton()).toBeEnabled();
			await fireEvent.click(recordButton());
		}
		await startBoth();
		await rerender({ locked: true });
		expect(recordButton()).toBeDisabled();
		await rerender({ room: fakeRoom() });
		await startBoth();
		expect(onStartRecording).toHaveBeenCalledTimes(2);
		expect(onStartCaptions).toHaveBeenCalledTimes(2);
		old.resolve();
		await old.promise;
		await tick();
		expect(recordButton()).toBeDisabled();
		expect(captions()).toBeDisabled();
		current.resolve();
		await current.promise;
		await tick();
		expect(screen.queryByTestId('start-recording-confirm')).toBeNull();
		expect(captions()).toBeEnabled();
	});

	it('retires end-for-all confirmation when the host loses the role', async () => {
		const props = { ...baseProps, selfRole: 'host' as const, onEndForAll: vi.fn() };
		const { rerender } = render(ControlsBar, props);
		await fireEvent.click(screen.getByTestId('end-for-all'));
		expect(screen.getByTestId('end-for-all-confirm')).toBeTruthy();
		await rerender({ ...props, selfRole: 'cohost' });
		expect(screen.queryByTestId('end-for-all-confirm')).toBeNull();
		await rerender(props);
		expect(screen.queryByTestId('end-for-all-confirm')).toBeNull();
		expect(props.onEndForAll).not.toHaveBeenCalled();
	});

	it('retires a removal confirmation when the participant leaves', async () => {
		const props = {
			...baseProps, selfRole: 'host' as const, onKick: vi.fn(),
			participants: [{ identity: 'u:2', displayName: 'Alice', role: 'member' as const }],
		};
		const { rerender } = render(ControlsBar, props);
		await fireEvent.click(screen.getByLabelText('Participants'));
		await fireEvent.click(screen.getByText('Remove'));
		expect(screen.getByTestId('kick-confirm')).toBeTruthy();
		await rerender({ ...props, participants: [] });
		expect(screen.queryByTestId('kick-confirm')).toBeNull();
		expect(props.onKick).not.toHaveBeenCalled();
	});

	it('Leave calls onLeave immediately — no confirm dialog ever renders', async () => {
		const onLeave = vi.fn();
		render(ControlsBar, { ...baseProps, selfRole: 'member', onLeave });
		await fireEvent.click(screen.getByTestId('leave'));
		expect(onLeave).toHaveBeenCalled();
		expect(screen.queryByText('End meeting for everyone?')).toBeNull();
	});
});

// UX #12 (whole-pipeline review): (a) raw p.role rendered untranslated,
// (b) the whole toolbar's aria-label was scoped to "Participants", and
// (c) a guest got a doubled translated+raw badge.
describe('ControlsBar — participants sheet (whole-pipeline review UX #12)', () => {
	it('the toolbar has its own aria-label, distinct from the participants-sheet trigger', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member' });
		expect(document.querySelector('[role="toolbar"]')?.getAttribute('aria-label')).toBe('Meeting controls');
		// the sheet trigger button keeps its own, narrower label
		expect(screen.getByLabelText('Participants')).toBeTruthy();
	});

	it('renders a translated role badge for a member, not the raw enum value', async () => {
		render(ControlsBar, {
			...baseProps,
			selfRole: 'host',
			participants: [{ identity: '1', displayName: 'Alice', role: 'member' }],
		});
		await fireEvent.click(screen.getByLabelText('Participants'));
		expect(screen.getByText('Member')).toBeTruthy();
		expect(screen.queryByText('member')).toBeNull(); // the raw enum value must never render
	});

	it('renders exactly ONE badge for a guest — no doubled translated+raw badge', async () => {
		render(ControlsBar, {
			...baseProps,
			selfRole: 'host',
			participants: [{ identity: 'g:1', displayName: 'Bob', role: 'guest' }],
		});
		await fireEvent.click(screen.getByLabelText('Participants'));
		const row = screen.getByText('Bob').closest('li');
		expect(row?.querySelectorAll('.badge').length).toBe(1);
		expect(screen.getByText('Guest')).toBeTruthy();
		expect(screen.queryByText('guest')).toBeNull();
	});

	it('adds an External badge for an authenticated guest-account participant', async () => {
		render(ControlsBar, {
			...baseProps,
			selfRole: 'host',
			participants: [{ identity: 'u:9', displayName: 'Pat', role: 'member', external: true }],
		});
		await fireEvent.click(screen.getByLabelText('Participants'));
		expect(screen.getByText('Member')).toBeTruthy();
		expect(screen.getByText('External')).toBeTruthy();
	});
});

// B1 live-gate ledger fix 2: the re-admit affordance — no UI existed to
// clear a ban (host/cohost-only, confirm-free since it's reversible, the
// makeCohost precedent rather than kick's confirm-Dialog one).
describe('ControlsBar — banned/re-admit (B1 live-gate ledger fix 2)', () => {
	it('hides the Removed section entirely when nothing is banned', async () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', banned: [] });
		await fireEvent.click(screen.getByLabelText('Participants'));
		expect(screen.queryByText('Removed from this meeting')).toBeNull();
	});

	it('shows a banned row with a Re-admit action for host/cohost, and Re-admit calls onReAdmit with no confirmation', async () => {
		const onReAdmit = vi.fn();
		render(ControlsBar, {
			...baseProps,
			selfRole: 'host',
			banned: [{ identity: 'u:2', displayName: 'Bob' }],
			onReAdmit,
		});
		await fireEvent.click(screen.getByLabelText('Participants'));
		expect(screen.getByText('Removed from this meeting')).toBeTruthy();
		expect(screen.getByText('Bob')).toBeTruthy();

		await fireEvent.click(screen.getByText('Re-admit'));
		// confirm-free: no dialog interstitial, onReAdmit fires on the one click.
		expect(onReAdmit).toHaveBeenCalledWith('u:2');
	});

	it('hides the Removed section for a plain member even when banned is non-empty', async () => {
		render(ControlsBar, {
			...baseProps,
			selfRole: 'member',
			banned: [{ identity: 'u:2', displayName: 'Bob' }],
		});
		await fireEvent.click(screen.getByLabelText('Participants'));
		expect(screen.queryByText('Removed from this meeting')).toBeNull();
	});
});

describe('ControlsBar — recording (Meet B2 Task 10)', () => {
	it.each([
		{ selfRole: 'member' as const },
		{ recordingEnabled: false },
		{ recordingState: 'recording' as const },
	])('retires the start confirmation after a live change %j', async (change) => {
		const props = { ...baseProps, selfRole: 'cohost' as const, recordingEnabled: true, onStartRecording: vi.fn() };
		const { rerender } = render(ControlsBar, props);
		await fireEvent.click(screen.getByLabelText('Start recording'));
		expect(screen.getByTestId('start-recording-confirm')).toBeTruthy();
		await rerender({ ...props, ...change });
		expect(screen.queryByTestId('start-recording-confirm')).toBeNull();
		await rerender(props);
		expect(screen.queryByTestId('start-recording-confirm')).toBeNull();
		expect(props.onStartRecording).not.toHaveBeenCalled();
	});

	it('hides the record button for a host when recordingEnabled is false', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', recordingEnabled: false });
		expect(screen.queryByLabelText('Start recording')).toBeNull();
	});

	it('hides the record button for a plain member even when recordingEnabled is true', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member', recordingEnabled: true });
		expect(screen.queryByLabelText('Start recording')).toBeNull();
	});

	it('shows the record button for a host when recordingEnabled is true', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', recordingEnabled: true });
		expect(screen.getByLabelText('Start recording')).toBeTruthy();
	});

	it('clicking start opens a confirm Dialog naming the consent posture; confirming calls onStartRecording', async () => {
		const onStartRecording = vi.fn(async () => undefined);
		render(ControlsBar, { ...baseProps, selfRole: 'host', recordingEnabled: true, onStartRecording });
		await fireEvent.click(screen.getByLabelText('Start recording'));
		expect(
			screen.getByText(
				'Everyone in the meeting — and everyone who joins later — will see a recording notice and must agree before joining.',
			),
		).toBeTruthy();
		expect(onStartRecording).not.toHaveBeenCalled();
		await fireEvent.click(screen.getByTestId('start-recording-confirm'));
		expect(onStartRecording).toHaveBeenCalled();
	});

	it('the confirm button is disabled while the start POST is in flight', async () => {
		let resolveStart: () => void = () => {};
		const onStartRecording = vi.fn(
			() =>
				new Promise<void>((resolve) => {
					resolveStart = resolve;
				}),
		);
		render(ControlsBar, { ...baseProps, selfRole: 'host', recordingEnabled: true, onStartRecording });
		await fireEvent.click(screen.getByLabelText('Start recording'));
		await fireEvent.click(screen.getByTestId('start-recording-confirm'));

		expect((screen.getByTestId('start-recording-confirm') as HTMLButtonElement).disabled).toBe(true);
		resolveStart();
		// on success the confirm Dialog closes — the confirm button leaves the DOM.
		await vi.waitFor(() => expect(screen.queryByTestId('start-recording-confirm')).toBeNull());
	});

	it('while recordingActive, the button flips to stop -> onStopRecording', async () => {
		const onStopRecording = vi.fn();
		render(ControlsBar, { ...baseProps, selfRole: 'host', recordingEnabled: true, recordingState: 'recording', onStopRecording });
		expect(screen.queryByLabelText('Start recording')).toBeNull();
		await fireEvent.click(screen.getByLabelText('Stop recording'));
		expect(onStopRecording).toHaveBeenCalled();
	});

	it('while the latest recording is stopping, the control renders a disabled "stopping…" state', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', recordingEnabled: true, recordingState: 'stopping' });
		const btn = screen.getByLabelText('Recording is stopping…') as HTMLButtonElement;
		expect(btn.disabled).toBe(true);
		expect(screen.queryByLabelText('Start recording')).toBeNull();
		expect(screen.queryByLabelText('Stop recording')).toBeNull();
	});
});

// B3 Task 8: the Poll button — same visibility rule as the existing Chat
// button (onOpenChat), NOT host-gated: any member may create a poll
// (Composer's "+" menu poll option carries no role check, A3 Task 15).
describe('ControlsBar — Poll button (Meet B3 Task 8)', () => {
	it('hides the Poll button when onOpenPoll is not passed (chat panel unmountable)', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member' });
		expect(screen.queryByLabelText('Poll')).toBeNull();
	});

	it('shows the Poll button for a plain member and calls onOpenPoll on click', async () => {
		const onOpenPoll = vi.fn();
		render(ControlsBar, { ...baseProps, selfRole: 'member', onOpenPoll });
		await fireEvent.click(screen.getByLabelText('Poll'));
		expect(onOpenPoll).toHaveBeenCalled();
	});
});

// B3 Task 7: the Breakouts button — only host/cohost, only when the toggle-read
// signal (meeting_get's breakoutsEnabled) is on.
describe('ControlsBar — breakouts (Meet B3 Task 7)', () => {
	it('hides the Breakouts button for a host when breakoutsEnabled is false', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', breakoutsEnabled: false });
		expect(screen.queryByLabelText('Breakout rooms')).toBeNull();
	});

	it('hides the Breakouts button for a plain member even when breakoutsEnabled is true', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member', breakoutsEnabled: true });
		expect(screen.queryByLabelText('Breakout rooms')).toBeNull();
	});

	it('shows the Breakouts button for a cohost when breakoutsEnabled is true, and calls onOpenBreakouts', async () => {
		const onOpenBreakouts = vi.fn();
		render(ControlsBar, { ...baseProps, selfRole: 'cohost', breakoutsEnabled: true, onOpenBreakouts });
		await fireEvent.click(screen.getByLabelText('Breakout rooms'));
		expect(onOpenBreakouts).toHaveBeenCalled();
	});
});

// UX #9 (whole-pipeline review): the Lobby toggle button — host/cohost only
// like breakouts, but unconditional (no feature-toggle gate), with a
// pending-count badge.
describe('ControlsBar — Lobby toggle (whole-pipeline review UX #9)', () => {
	it('hides the Lobby button entirely when onOpenLobby is not provided (e.g. a plain member)', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member' });
		expect(screen.queryByLabelText('Waiting to join')).toBeNull();
	});

	it('shows the Lobby button for a host and calls onOpenLobby on click', async () => {
		const onOpenLobby = vi.fn();
		render(ControlsBar, { ...baseProps, selfRole: 'host', onOpenLobby });
		await fireEvent.click(screen.getByLabelText('Waiting to join'));
		expect(onOpenLobby).toHaveBeenCalled();
	});

	it('shows a pending-count badge in the label and visibly when pendingLobbyCount > 0', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', onOpenLobby: vi.fn(), pendingLobbyCount: 3 });
		expect(screen.getByLabelText('Waiting to join (3)')).toBeTruthy();
		expect(screen.getByText('3')).toBeTruthy();
	});

	it('renders no badge when pendingLobbyCount is 0', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', onOpenLobby: vi.fn(), pendingLobbyCount: 0 });
		expect(screen.getByLabelText('Waiting to join')).toBeTruthy();
		expect(screen.queryByText('0')).toBeNull();
	});
});

// B3 Task 9 (D2/DN6): the Whiteboard button — unconditional (no server
// toggle), never role-gated (any participant may open it).
describe('ControlsBar — whiteboard (Meet B3 Task 9)', () => {
	it('shows the Whiteboard button for a plain member (no gate) and calls onToggleWhiteboard on click', async () => {
		const onToggleWhiteboard = vi.fn();
		render(ControlsBar, { ...baseProps, selfRole: 'member', onToggleWhiteboard });
		await fireEvent.click(screen.getByLabelText('Whiteboard'));
		expect(onToggleWhiteboard).toHaveBeenCalled();
	});

	it('reflects whiteboardOpen as the button\'s active/pressed state', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member', whiteboardOpen: true });
		expect(screen.getByLabelText('Whiteboard')).toHaveAttribute('aria-pressed', 'true');
	});
});

// B3 Task 15: the captions toggle — host/cohost only, requires BOTH
// captionsEnabled (feature.meet_captions) and captionsConfigured (Task 14's
// join-envelope signal, the recordingEnabled genre).
describe('ControlsBar — captions (Meet B3 Task 15)', () => {
	it('hides the captions button when captionsEnabled is false', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', captionsEnabled: false, captionsConfigured: true });
		expect(screen.queryByLabelText('Turn on live captions')).toBeNull();
	});

	it('hides the captions button when captionsConfigured is false (no ASR sidecar deployed)', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'host', captionsEnabled: true, captionsConfigured: false });
		expect(screen.queryByLabelText('Turn on live captions')).toBeNull();
	});

	it('hides the captions button for a plain member even when both signals are true', () => {
		render(ControlsBar, { ...baseProps, selfRole: 'member', captionsEnabled: true, captionsConfigured: true });
		expect(screen.queryByLabelText('Turn on live captions')).toBeNull();
	});

	it('shows the captions button for a cohost when both signals are true, and calls onStartCaptions on click', async () => {
		const onStartCaptions = vi.fn(async () => undefined);
		render(ControlsBar, { ...baseProps, selfRole: 'cohost', captionsEnabled: true, captionsConfigured: true, onStartCaptions });
		await fireEvent.click(screen.getByLabelText('Turn on live captions'));
		expect(onStartCaptions).toHaveBeenCalled();
	});

	it('while captionsOn, the button flips to "off" wording and calls onStopCaptions on click', async () => {
		const onStopCaptions = vi.fn();
		render(ControlsBar, {
			...baseProps,
			selfRole: 'host',
			captionsEnabled: true,
			captionsConfigured: true,
			captionsOn: true,
			onStopCaptions,
		});
		expect(screen.queryByLabelText('Turn on live captions')).toBeNull();
		await fireEvent.click(screen.getByLabelText('Turn off live captions'));
		expect(onStopCaptions).toHaveBeenCalled();
	});

	it('allows Stop when live captions turn on before Start resolves', async () => {
		const pending = Promise.withResolvers<void>();
		const onStartCaptions = vi.fn(() => pending.promise);
		const onStopCaptions = vi.fn();
		const { rerender } = render(ControlsBar, {
			...baseProps, selfRole: 'host', captionsEnabled: true, captionsConfigured: true,
			captionsOn: false, onStartCaptions, onStopCaptions,
		});
		await fireEvent.click(screen.getByLabelText('Turn on live captions'));
		expect(onStartCaptions).toHaveBeenCalledOnce();
		await rerender({ captionsOn: true });
		const stop = screen.getByLabelText('Turn off live captions');
		expect(stop).toBeEnabled();
		await fireEvent.click(stop);
		expect(onStopCaptions).toHaveBeenCalledOnce();
		pending.resolve();
		await pending.promise;
	});

	it('disables the button while the start call is in flight — never a second START from a double-click', async () => {
		let resolveStart: () => void = () => {};
		const onStartCaptions = vi.fn(() => new Promise<void>((resolve) => (resolveStart = resolve)));
		render(ControlsBar, { ...baseProps, selfRole: 'host', captionsEnabled: true, captionsConfigured: true, onStartCaptions });
		const btn = screen.getByLabelText('Turn on live captions') as HTMLButtonElement;
		await fireEvent.click(btn);
		expect(btn.disabled).toBe(true);
		await fireEvent.click(btn); // ignored — still in flight
		expect(onStartCaptions).toHaveBeenCalledTimes(1);
		resolveStart();
		await vi.waitFor(() => expect(btn.disabled).toBe(false));
	});
});
