import { describe, expect, it } from 'vitest';
import type { PresentationCheckpoint } from '../../meet/presentationCheckpoint';
import { OfficeDeckBridge } from './OfficeDeckBridge';

const checkpoint: PresentationCheckpoint = {
	presentationId: 7, status: 'ACTIVE', checkpointSeq: 4, presenterGeneration: 2,
	presenterParticipantId: 11, myParticipantId: 11, amPresenter: true, pageIndex: 0,
	manifestGeneration: 1, manifestDigest: 'manifest', driveNodeId: 8, driveVersionId: 9,
};
const slides = [
	{ id: 1, hidden: true, lines: ['hidden opening'] },
	{ id: 'private-id', lines: ['public'], notes: 'secret', privateComments: ['review'], controlToken: 'token' },
	{ id: 3, hidden: true, lines: ['hidden middle'] },
	{ id: 'end', title: 'Closing', elements: ['Questions'], notes: 'private', layout: 'title' },
];

function start() {
	const bridge = new OfficeDeckBridge(7);
	expect(bridge.applyCheckpoint(bridge.connection, checkpoint, slides)).toBe(true);
	return bridge;
}

function expectBlank(bridge: OfficeDeckBridge) {
	expect(bridge.audienceFrame).toBeNull();
	expect(bridge.isolationReport).toBeNull();
	expect(bridge.presenterEpoch).toBeNull();
	expect(bridge.currentIndex).toBeNull();
}

describe('OfficeDeckBridge', () => {
	it('projects only visible text and maps console indices without moving ahead of Meet', () => {
		const bridge = start();
		expect(bridge.externalProtocolCompat).toBe(false);
		expect(bridge.isolationReport).toStrictEqual({
			hiddenSlidesExcluded: true, speakerNotesStripped: true, privateReviewCommentsWithheld: true,
		});
		expect(bridge.currentIndex).toBe(1);
		const epoch = bridge.presenterEpoch;
		expect(epoch).toEqual({ presentationId: 7, presenterGeneration: 2 });
		expect(bridge.pageForCommand(epoch, 1)).toBe(0);
		expect(bridge.pageForCommand(epoch, 3)).toBe(1);
		for (const index of [0, 2, -1, 4, 1.5, NaN]) expect(bridge.pageForCommand(epoch, index)).toBeNull();
		expect(bridge.audienceFrame).toStrictEqual({ pageIndex: 0, pageCount: 2, lines: ['public'] });
		bridge.applyCheckpoint(bridge.connection, { ...checkpoint, checkpointSeq: 5, pageIndex: 1 }, slides);
		expect(bridge.currentIndex).toBe(3);
		expect(bridge.audienceFrame).toStrictEqual({ pageIndex: 1, pageCount: 2, lines: ['Closing', 'Questions'] });
	});

	it('projects the same slide that passed the visibility check', () => {
		const bridge = start();
		const deck = [slides[1]];
		let reads = 0;
		Object.defineProperty(deck, 0, {
			get: () => reads++ === 0 ? slides[1] : slides[0]
		});
		expect(bridge.applyCheckpoint(bridge.connection, checkpoint, deck)).toBe(true);
		expect(bridge.audienceFrame?.lines).toEqual(['public']);
		expect(reads).toBe(1);
	});

	it('cannot restore a frame or presenter controls after revocation during a slide read', () => {
		const bridge = start();
		const deck = [{
			id: 1,
			get lines() {
				bridge.revoke();
				return ['withdrawn'];
			}
		}];
		expect(bridge.applyCheckpoint(bridge.connection, checkpoint, deck)).toBe(false);
		expectBlank(bridge);
		expect(bridge.reconnect()).toBeNull();
	});

	it('keeps a same-sequence viewer update received during a slide read', () => {
		const bridge = start();
		const viewer = { ...checkpoint, amPresenter: false };
		const deck = [{
			id: 1,
			get lines() {
				expect(bridge.applyCheckpoint(bridge.connection, viewer, slides)).toBe(true);
				return ['superseded'];
			}
		}];
		expect(bridge.applyCheckpoint(bridge.connection, checkpoint, deck)).toBe(false);
		expect(bridge.audienceFrame?.lines).toEqual(['public']);
		expect(bridge.presenterEpoch).toBeNull();
		expect(bridge.currentIndex).toBeNull();
	});

	it('keeps revocation terminal when another checkpoint arrives during the status read', () => {
		const bridge = start();
		const terminal = {
			...checkpoint,
			get status() {
				bridge.applyCheckpoint(bridge.connection, checkpoint, slides);
				return 'REVOKED';
			}
		};
		expect(bridge.applyCheckpoint(bridge.connection, terminal, slides)).toBe(false);
		expectBlank(bridge);
		expect(bridge.reconnect()).toBeNull();
	});

	it('detaches and freezes audience content', () => {
		const bridge = start();
		const lines = ['shown'];
		bridge.applyCheckpoint(bridge.connection, checkpoint, [{ id: 1, lines }]);
		lines.push('later private edit');
		expect(bridge.audienceFrame?.lines).toEqual(['shown']);
		expect(Object.isFrozen(bridge.audienceFrame)).toBe(true);
		expect(Object.isFrozen(bridge.audienceFrame?.lines)).toBe(true);
	});

	it('fences handoff, viewer commands, replay and a later return to the same presenter', () => {
		const bridge = start();
		const first = bridge.presenterEpoch;
		const viewer = { ...checkpoint, checkpointSeq: 5, presenterGeneration: 3,
			presenterParticipantId: 12, amPresenter: false, pageIndex: 1 };
		expect(bridge.applyCheckpoint(bridge.connection, viewer, slides)).toBe(true);
		expect(bridge.presenterEpoch).toBeNull();
		expect(bridge.currentIndex).toBeNull();
		expect(bridge.pageForCommand(null, 1)).toBeNull();
		expect(bridge.pageForCommand(first, 1)).toBeNull();
		for (const stale of [
			{ ...checkpoint, checkpointSeq: 6 },
			{ ...checkpoint, presenterGeneration: 4 },
			{ ...checkpoint, presentationId: 8 },
		]) expect(bridge.applyCheckpoint(bridge.connection, stale, slides)).toBe(false);
		expect(bridge.audienceFrame?.pageIndex).toBe(1);
		bridge.applyCheckpoint(bridge.connection, { ...checkpoint, checkpointSeq: 6, presenterGeneration: 4 }, slides);
		expect(bridge.pageForCommand(first, 1)).toBeNull();
		expect(bridge.pageForCommand(bridge.presenterEpoch, 1)).toBe(0);
	});

	it('requires both presenter role and identity and refuses conflicting grants', () => {
		const bridge = start();
		for (const change of [{ amPresenter: false }, { myParticipantId: 12 }]) {
			bridge.applyCheckpoint(bridge.connection, { ...checkpoint, ...change }, slides);
			expect(bridge.presenterEpoch).toBeNull();
		}
		expect(bridge.applyCheckpoint(bridge.connection, {
			...checkpoint, presenterParticipantId: 12, myParticipantId: 12,
		}, slides)).toBe(false);
		expectBlank(bridge);
	});

	it.each([0, 12])('keeps older reads fenced after rejecting presenter %s', presenterParticipantId => {
		const bridge = start();
		const connection = bridge.connection;
		const denied = { ...checkpoint, checkpointSeq: 6, presenterParticipantId };
		expect(bridge.applyCheckpoint(connection, denied, slides)).toBe(false);
		expectBlank(bridge);
		expect(bridge.applyCheckpoint(connection, { ...checkpoint, checkpointSeq: 5 }, slides)).toBe(false);
		expectBlank(bridge);
		expect(bridge.applyCheckpoint(connection, {
			...checkpoint, checkpointSeq: 7, presenterGeneration: 3,
		}, slides)).toBe(true);
		expect(bridge.currentIndex).toBe(1);
	});

	it('retains a new generation while waiting for its presenter identity', () => {
		const bridge = start();
		const next = { ...checkpoint, checkpointSeq: 5, presenterGeneration: 3 };
		expect(bridge.applyCheckpoint(bridge.connection, { ...next, presenterParticipantId: 0 }, slides)).toBe(false);
		expect(bridge.applyCheckpoint(bridge.connection, { ...checkpoint, checkpointSeq: 6 }, slides)).toBe(false);
		expectBlank(bridge);
		expect(bridge.applyCheckpoint(bridge.connection, { ...next, checkpointSeq: 7 }, slides)).toBe(true);
		expect(bridge.currentIndex).toBe(1);
	});

	it('requires a fresh read after reconnect even if Meet reuses the generation', () => {
		const bridge = start();
		const old = bridge.connection;
		const epoch = bridge.presenterEpoch;
		bridge.disconnect();
		expectBlank(bridge);
		expect(bridge.applyCheckpoint(bridge.connection, checkpoint, slides)).toBe(false);
		const fresh = bridge.reconnect();
		expect(bridge.applyCheckpoint(old, checkpoint, slides)).toBe(false);
		expectBlank(bridge);
		expect(bridge.applyCheckpoint(fresh, checkpoint, slides)).toBe(true);
		expect(bridge.pageForCommand(epoch, 1)).toBeNull();
		expect(bridge.pageForCommand(start().presenterEpoch, 1)).toBeNull();
		expect(bridge.pageForCommand(bridge.presenterEpoch, 1)).toBe(0);
		bridge.reconnect();
		expectBlank(bridge);
	});

	it.each(['direct', 'REVOKED', 'ENDED', 'FAILED', 'CANCELLED'])('permanently clears on %s', status => {
		const bridge = start();
		const epoch = bridge.presenterEpoch;
		const connection = bridge.connection;
		if (status === 'direct') bridge.revoke();
		else bridge.applyCheckpoint(connection, { ...checkpoint, status }, slides);
		expectBlank(bridge);
		expect(bridge.reconnect()).toBeNull();
		expect(bridge.applyCheckpoint(connection, checkpoint, slides)).toBe(false);
		expect(bridge.pageForCommand(epoch, 1)).toBeNull();
		expectBlank(bridge);
	});

	it('blanks invalid or unavailable projections instead of retaining the previous frame', () => {
		for (const deck of [null as unknown as typeof slides, {} as unknown as typeof slides,
			[], [slides[0]], [{ id: 1, lines: [{ notes: 'secret' } as unknown as string] }],
			[{ id: 1, lines: ['private'], hidden: 0 as unknown as boolean }], Array(501).fill(slides[1])]) {
			const bridge = start();
			expect(bridge.applyCheckpoint(bridge.connection, checkpoint, deck)).toBe(false);
			expectBlank(bridge);
		}
		for (const change of [
			{ pageIndex: 2 }, { pageIndex: -1 }, { status: 'DEGRADED' }, { myParticipantId: null },
			{ presenterGeneration: 0 }, { presenterGeneration: NaN }, { checkpointSeq: -1 },
		]) {
			const bridge = start();
			expect(bridge.applyCheckpoint(bridge.connection, { ...checkpoint, ...change }, slides)).toBe(false);
			expectBlank(bridge);
		}
	});
});
