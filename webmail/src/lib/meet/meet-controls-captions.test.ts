import { cleanup, fireEvent, render, screen } from '@testing-library/svelte/svelte5';
import { tick } from 'svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import PresentationStage from '../components/meet/PresentationStage.svelte';
import { PresentationStageController } from '../components/meet/presentationStageController';
import type { PresentationCheckpoint } from './presentationCheckpoint';
import { createRemoteControl } from './remoteControl';
import { MeetStore } from './store.svelte';

afterEach(() => {
	cleanup();
	vi.restoreAllMocks();
});

const checkpoint: PresentationCheckpoint = {
	presentationId: 7, checkpointSeq: 5, presenterGeneration: 2, pageIndex: 0, status: 'ACTIVE',
	presenterParticipantId: 11, myParticipantId: 12, amPresenter: false,
	manifestGeneration: 1, manifestDigest: 'manifest', driveNodeId: 8, driveVersionId: 9,
};
const lease = {
	presentationId: 7, presenterGeneration: 2, holderParticipantId: 12,
	active: true, revoked: false, expiresAtMs: 100,
};

describe('remote presentation control', () => {
	it.each([{ myParticipantId: 13 }, { myParticipantId: null }, { status: 'ENDED' }])(
		'retires the grant on a committed change to %o', (change) => {
			const control = createRemoteControl(checkpoint, 2, lease, () => 50);
			const update = { ...checkpoint, ...change, pageIndex: 1 };
			control.pageChange({ ...update, checkpointSeq: 4 }, 2);
			expect(control.can('advance', 2)).toBe(true);

			control.pageChange({ ...update, checkpointSeq: 6 }, 2);
			expect(control.controlState).toBe('revoked');
			control.pageChange({ ...checkpoint, checkpointSeq: 7, pageIndex: 1 }, 2);
			control.revoke();
			expect(control.presenterGeneration).toBe(3);
			expect(control.localPageIndex).toBe(0);
			expect(control.presenterPageIndex).toBe(0);
			for (const generation of [2, 3]) {
				expect(control.can('request', generation)).toBe(false);
				expect(control.can('advance', generation)).toBe(false);
			}
		},
	);

	it('scopes arrow keys to the stage and removes the readable frame and navigation on revocation', async () => {
		const controller = new PresentationStageController(7, () => 50);
		const connection = controller.connection;
		const slides = [{ id: 1, lines: ['Opening'] }, { id: 2, lines: ['Results'] }];
		expect(controller.applyCheckpoint(connection, checkpoint, slides, lease)).toBe(true);
		const requests: number[][] = [];
		render(PresentationStage, {
			presentation: new MeetStore().presentation,
			controller,
			onOfficePage: (...args) => requests.push(args),
			onFallback: () => {},
		});
		const stage = screen.getByRole('region', { name: /.+/ });
		expect(stage.tabIndex).toBe(0);
		const editor = document.createElement('textarea');
		stage.append(editor);
		editor.focus();
		expect(await fireEvent.keyDown(editor, { key: 'ArrowRight' })).toBe(true);
		await fireEvent.keyDown(document.body, { key: 'ArrowRight' });
		stage.focus();
		expect(document.activeElement).toBe(stage);
		await fireEvent.keyDown(stage, { key: 'ArrowLeft' });
		expect(requests).toEqual([]);
		expect(await fireEvent.keyDown(stage, { key: 'ArrowRight' })).toBe(false);
		expect(requests).toEqual([[1, 2, 5]]);
		expect(screen.getByText('Opening')).toBeTruthy();
		expect(screen.queryByText('Results')).toBeNull();

		controller.revoke();
		expect(controller.applyCheckpoint(connection, checkpoint, slides, lease)).toBe(false);
		await tick();
		expect(screen.queryByText('Opening')).toBeNull();
		await fireEvent.keyDown(stage, { key: 'ArrowRight' });
		expect(requests).toEqual([[1, 2, 5]]);
	});
});

function liveStore() {
	const store = new MeetStore();
	store.meeting = {
		meetingId: 42, slug: 'design-review', title: 'Review', roomName: 'review', state: 'live',
		locked: true, guestAllowed: false, scheduledStart: null, scheduledEnd: null,
		chatChannelId: null, calendarEventId: null, ownerUserId: 1, createdAt: '2026-01-01T00:00:00Z',
		endedAt: null, myRole: 'member', pendingJoinRequests: [], attendance: [], banned: [],
		recordingEnabled: true, recordingActive: false, recordings: [],
		breakoutsEnabled: false, breakouts: [], myBreakoutId: null, captionsEnabled: true, captionsOn: false,
	};
	return store;
}

describe('recording, captions and admission consent', () => {
	const admission = { token: 'admission', wsPath: '/meet', expiresAt: '2030-01-01T00:00:00Z' };

	it('keeps caption pushes independent of recording transitions and ignores other meetings', () => {
		const store = liveStore();
		store.applyEvent({ event: 'captions_state', meetingId: 42, payload: { on: true } });
		store.applyEvent({ event: 'captions_state', meetingId: 43, payload: { on: false } });
		store.applyEvent({ event: 'recording_state', meetingId: 43, payload: { state: 'active' } });
		expect(store.captionsOn).toBe(true);
		expect(store.recordingSeededByPush).toBe(false);
		expect(store.controlsRecordingState).toBe('idle');

		for (const [state, expected] of [
			['requested', 'starting'], ['active', 'recording'], ['stopping', 'stopping'], ['stopped', 'idle'],
		]) {
			store.applyEvent({ event: 'recording_state', meetingId: 42, payload: { state } });
			expect(store.controlsRecordingState).toBe(expected);
			expect(store.captionsOn).toBe(true);
			store.applyEvent({ event: 'captions_state', meetingId: 42, payload: { on: false } });
			expect(store.captionsOn).toBe(false);
			expect(store.controlsRecordingState).toBe(expected);
			store.applyEvent({ event: 'captions_state', meetingId: 42, payload: { on: true } });
			expect(store.recordingConsented).toBe(false);
		}
	});

	it('admits a captions-only meeting without granting recording consent', () => {
		const store = liveStore();
		const connect = vi.spyOn(store, 'connectRoom').mockResolvedValue(undefined);
		store.handleKnockAdmitted(admission, false, true, 'cc:42');
		expect(store.captionsOn).toBe(true);
		expect(store.pendingAdmittedToken).toBeNull();
		expect(store.recordingConsented).toBe(false);
		expect(connect).toHaveBeenCalledTimes(1);
	});

	it('discards the pending admission when recording consent is declined', () => {
		const store = liveStore();
		const connect = vi.spyOn(store, 'connectRoom').mockResolvedValue(undefined);
		vi.spyOn(store, 'loadMeetings').mockResolvedValue(undefined);
		store.view = 'knocking';
		store.handleKnockAdmitted(admission, true, true, 'cc:42');
		expect(store.pendingAdmittedToken).toEqual(admission);
		store.declinePendingAdmission();
		expect(store.pendingAdmittedToken).toBeNull();
		expect(store.recordingConsented).toBe(false);
		expect(store.meeting).toBeNull();
		expect(store.view).toBe('landing');
		expect(connect).not.toHaveBeenCalled();
	});

	it.each([true, false])('requires explicit recording consent with captionsOn=%s', (captionsOn) => {
		const store = liveStore();
		const connect = vi.spyOn(store, 'connectRoom').mockResolvedValue(undefined);
		store.handleKnockAdmitted(admission, true, captionsOn, 'cc:42');
		expect(store.pendingAdmittedToken).toEqual(admission);
		expect(store.controlsRecordingState).toBe('recording');
		expect(store.captionsOn).toBe(captionsOn);
		store.applyEvent({ event: 'captions_state', meetingId: 42, payload: { on: !captionsOn } });
		expect(store.recordingConsented).toBe(false);
		expect(connect).not.toHaveBeenCalled();

		store.confirmPendingAdmission();
		expect(store.pendingAdmittedToken).toBeNull();
		expect(store.recordingConsented).toBe(true);
		expect(store.captionsOn).toBe(!captionsOn);
		store.confirmPendingAdmission();
		expect(connect).toHaveBeenCalledTimes(1);
		expect(connect).toHaveBeenCalledWith(admission.token, admission.wsPath, expect.any(Object));

		store.teardownLiveRoom();
		expect(store.recordingConsented).toBe(false);
		expect(store.controlsRecordingState).toBe('idle');
		expect(store.captionsOn).toBe(false);
	});
});
