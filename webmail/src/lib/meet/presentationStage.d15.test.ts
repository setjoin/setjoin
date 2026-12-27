import { get } from 'svelte/store';
import { describe, expect, it } from 'vitest';
import { PresentationStageController } from '../components/meet/presentationStageController';
import type { PresentationCheckpoint } from './presentationCheckpoint';
import { createRemoteControl } from './remoteControl';

const audience: PresentationCheckpoint = {
	presentationId: 7, checkpointSeq: 3, presenterGeneration: 2, pageIndex: 0, status: 'ACTIVE',
	presenterParticipantId: 11, myParticipantId: 12, amPresenter: false,
	manifestGeneration: 1, manifestDigest: 'manifest', driveNodeId: 8, driveVersionId: 9,
};
const presenter = { ...audience, myParticipantId: 11, amPresenter: true };
const slides = [
	{ id: 10, lines: ['Opening'], notes: 'Pause here' },
	{ id: 20, hidden: true, lines: ['Backup'], notes: 'Internal only' },
	{ id: 30, title: 'Results', elements: ['Summary'], notes: 'Ask for feedback' },
];
const opening = { pageIndex: 0, pageCount: 2, lines: ['Opening'] };
const results = { pageIndex: 1, pageCount: 2, lines: ['Results', 'Summary'] };

describe('presentation stage isolation and synchronization', () => {
	it('publishes only public frames throughout handoff, browsing and refollow', () => {
		const stage = new PresentationStageController(7);
		const views: unknown[] = [];
		const unsubscribe = stage.subscribe(view => views.push(view));
		expect(stage.applyCheckpoint(stage.connection, presenter, slides)).toBe(true);
		const handoff = {
			...presenter, checkpointSeq: 4, presenterGeneration: 3,
			presenterParticipantId: 12, amPresenter: false, pageIndex: 1,
		};
		expect(stage.applyCheckpoint(stage.connection, handoff, slides)).toBe(true);
		expect(stage.can('readNotes', 3)).toBe(false);
		stage.jumpLocal(0);
		stage.refollow();
		unsubscribe();

		const following = {
			role: 'audience', followPresenter: true, localPageIndex: 1, presenterPageIndex: 1, frame: results,
		};
		expect(views).toStrictEqual([
			{ role: 'revoked', followPresenter: true, localPageIndex: 0, presenterPageIndex: 0, frame: null },
			{ role: 'presenter', followPresenter: true, localPageIndex: 0, presenterPageIndex: 0, frame: opening },
			following,
			{ ...following, followPresenter: false, localPageIndex: 0, frame: opening },
			following,
		]);
	});

	it('clears private notes on advance and rejects late notes after a handoff', () => {
		const control = createRemoteControl(presenter, 2);
		control.bufferNotes('Pause here', 3);
		expect(control.readNotes()).toBe('Pause here');
		control.pageChange({ ...presenter, checkpointSeq: 4, pageIndex: 1 }, 2);
		control.bufferNotes('Delayed opening notes', 3);
		expect(control.readNotes()).toBeNull();
		control.bufferNotes('Ask for feedback', 4);
		expect(control.readNotes()).toBe('Ask for feedback');
		control.pageChange({ ...presenter, checkpointSeq: 5, presenterGeneration: 3, amPresenter: false }, 2);
		control.bufferNotes('Delayed results notes', 4);
		expect(control.readNotes()).toBeNull();
		expect(control.controlState).toBe('revoked');
		const viewer = createRemoteControl(audience, 2);
		viewer.bufferNotes('Pause here', 3);
		expect(viewer.readNotes()).toBeNull();
	});

	it('advances both stages only on commit and ignores a delayed earlier checkpoint', () => {
		const host = new PresentationStageController(7);
		const viewer = new PresentationStageController(7);
		expect(host.applyCheckpoint(host.connection, presenter, slides)).toBe(true);
		expect(viewer.applyCheckpoint(viewer.connection, audience, slides)).toBe(true);
		const requests: number[][] = [];
		const epoch = host.presenterEpoch;
		expect(host.pageForCommand(epoch, 2)).toBe(1);
		host.navigate(1, (...args) => requests.push(args));
		expect(requests).toStrictEqual([[1, 2, 3]]);
		for (const [stage, cp] of [[host, presenter], [viewer, audience]] as const) {
			expect(get(stage).frame).toStrictEqual(opening);
			const commit = { ...cp, checkpointSeq: 4, pageIndex: 1 };
			expect(stage.applyCheckpoint(stage.connection, commit, slides)).toBe(true);
			expect(get(stage)).toMatchObject({ localPageIndex: 1, presenterPageIndex: 1, frame: results });
			expect(stage.applyCheckpoint(stage.connection, cp, slides)).toBe(false);
			expect(stage.audienceFrame).toStrictEqual(results);
		}
		expect(host.pageForCommand(epoch, 0)).toBeNull();
		host.navigate(-1, (...args) => requests.push(args));
		expect(requests).toStrictEqual([[1, 2, 3], [0, 2, 4]]);
	});

	it('stops sending commands immediately on lease revocation even with a delayed grant', () => {
		const stage = new PresentationStageController(7, () => 50);
		const grant = {
			presentationId: 7, presenterGeneration: 2, holderParticipantId: 12,
			active: true, revoked: false, expiresAtMs: 100,
		};
		const requests: number[] = [];
		const request = (page: number) => requests.push(page);
		expect(stage.applyCheckpoint(stage.connection, audience, slides, grant)).toBe(true);
		stage.navigate(1, request);
		expect(requests).toEqual([1]);
		const next = { ...audience, checkpointSeq: 4 };
		expect(stage.applyCheckpoint(stage.connection, next, slides, { ...grant, revoked: true })).toBe(true);
		expect(stage.can('advance', 2)).toBe(false);
		stage.navigate(1, request);
		expect(stage.applyCheckpoint(stage.connection, audience, slides, grant)).toBe(false);
		stage.navigate(-1, request);
		expect(requests).toEqual([1]);
		expect(stage.presenterPageIndex).toBe(0);
		expect(stage.role).toBe('audience');
	});

	it('refuses hidden and invalid source slides without moving the shared frame', () => {
		const stage = new PresentationStageController(7);
		expect(stage.applyCheckpoint(stage.connection, presenter, slides)).toBe(true);
		const epoch = stage.presenterEpoch;
		expect(stage.pageForCommand(epoch, 2)).toBe(1);
		for (const index of [1, -1, slides.length, 0.5, NaN, Infinity]) {
			expect(stage.pageForCommand(epoch, index)).toBeNull();
		}
		stage.navigate(-1, () => { throw new Error('Requested a page before the beginning'); });
		expect(stage.audienceFrame).toStrictEqual(opening);
	});

	it.each([-1, 2, 0.5, NaN, Infinity])('retires the stage for invalid committed page %s', pageIndex => {
		const stage = new PresentationStageController(7);
		expect(stage.applyCheckpoint(stage.connection, presenter, slides)).toBe(true);
		const epoch = stage.presenterEpoch;
		const invalid = { ...presenter, checkpointSeq: 4, pageIndex };
		expect(stage.applyCheckpoint(stage.connection, invalid, slides)).toBe(false);
		expect(get(stage).frame).toBeNull();
		expect(stage.controlState).toBe('disconnected');
		expect(stage.can('advance', 2)).toBe(false);
		expect(stage.pageForCommand(epoch, 2)).toBeNull();
	});
});
