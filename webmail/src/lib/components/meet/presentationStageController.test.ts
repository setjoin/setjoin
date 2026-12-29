import { describe, expect, it, vi } from 'vitest';
import { get } from 'svelte/store';
import { fireEvent, render } from '@testing-library/svelte/svelte5';
import type { PresentationCheckpoint } from '../../meet/presentationCheckpoint';
import type { PresentationStore } from '../../meet/presentationStore.svelte';
import PresentationStage from './PresentationStage.svelte';
import { PresentationStageController } from './presentationStageController';

const cp: PresentationCheckpoint = {
	presentationId: 7, checkpointSeq: 3, presenterGeneration: 2, pageIndex: 1, status: 'ACTIVE',
	presenterParticipantId: 11, myParticipantId: 12, amPresenter: false,
	manifestGeneration: 1, manifestDigest: 'manifest', driveNodeId: 8, driveVersionId: 9,
};
const lease = {
	presentationId: 7, presenterGeneration: 2, holderParticipantId: 12,
	active: true, revoked: false, expiresAtMs: 100,
};
const slides = [
	{ id: 'private-id', hidden: false, lines: ['Intro'], notes: 'secret', speakerNotes: ['private'] },
	{ id: 2, hidden: true, lines: ['hidden'], notes: 'secret' },
	{ id: 3, title: 'Main', elements: ['Body'], privateComments: ['private'], notes: 'secret' },
	{ id: 4, lines: ['End'], get notes(): string { throw new Error('read private notes'); } },
];

function start() {
	const stage = new PresentationStageController(7, () => 50);
	expect(stage.applyCheckpoint(stage.connection, cp, slides)).toBe(true);
	return stage;
}

describe('PresentationStageController', () => {
	it('keeps browsing local across commits, clamps on resize and snaps to the latest presenter', () => {
		const stage = start();
		const request = vi.fn();
		expect(stage.controlState).toBe('following');
		stage.navigate(-1, request);
		expect(request).not.toHaveBeenCalled();
		expect(stage.controlState).toBe('browsing');
		expect(stage.localPageIndex).toBe(0);
		stage.jumpLocal(-8);
		expect(stage.localPageIndex).toBe(0);
		stage.jumpLocal(99);
		expect(stage.audienceFrame).toStrictEqual({ pageIndex: 2, pageCount: 3, lines: ['End'] });
		stage.applyCheckpoint(stage.connection, { ...cp, checkpointSeq: 4, pageIndex: 0 }, slides);
		expect(stage.localPageIndex).toBe(2);
		expect(stage.presenterPageIndex).toBe(0);
		stage.applyCheckpoint(stage.connection, { ...cp, checkpointSeq: 5, pageIndex: 0 }, slides.slice(0, 3));
		expect(stage.localPageIndex).toBe(1);
		expect(stage.followPresenter).toBe(false);
		stage.refollow();
		expect(stage.followPresenter).toBe(true);
		expect(stage.audienceFrame?.lines).toEqual(['Intro']);
	});

	it('separates viewer, leased controller and presenter actions through handoffs', () => {
		const stage = start();
		const request = vi.fn();
		expect(stage.can('advance', 2)).toBe(false);
		stage.jumpLocal(2);
		stage.applyCheckpoint(stage.connection, cp, slides, lease);
		expect(stage.role).toBe('remote_controller');
		stage.jumpLocal(0);
		stage.navigate(1, request);
		expect(request).toHaveBeenCalledWith(2, 2, 3);
		expect(stage.localPageIndex).toBe(1);
		expect(stage.can('advance', 1)).toBe(false);
		for (const action of ['grant', 'revoke', 'readNotes'] as const) expect(stage.can(action, 2)).toBe(false);
		expect(stage.presenterEpoch).toBeNull();
		stage.applyCheckpoint(stage.connection, cp, slides, { ...lease, revoked: true });
		expect(stage.role).toBe('audience');
		const presenter = { ...cp, checkpointSeq: 4, presenterGeneration: 3, presenterParticipantId: 12, amPresenter: true };
		stage.applyCheckpoint(stage.connection, presenter, slides);
		const epoch = stage.presenterEpoch;
		expect(stage.role).toBe('presenter');
		expect(stage.can('grant', 3)).toBe(true);
		expect(stage.pageForCommand(epoch, 1)).toBeNull();
		expect(stage.pageForCommand(epoch, 3)).toBe(2);
		stage.jumpLocal(0);
		expect(stage.localPageIndex).toBe(1);
		stage.applyCheckpoint(stage.connection, { ...cp, checkpointSeq: 5, presenterGeneration: 4 }, slides, lease);
		expect(stage.role).toBe('audience');
		expect(stage.pageForCommand(epoch, 3)).toBeNull();
		expect(stage.applyCheckpoint(stage.connection, presenter, slides)).toBe(false);
		expect(stage.can('readNotes', 3)).toBe(false);
	});

	it('checks lease expiration at command time', () => {
		let now = 99;
		const stage = new PresentationStageController(7, () => now);
		stage.applyCheckpoint(stage.connection, cp, slides, lease);
		expect(stage.can('advance', 2)).toBe(true);
		now = 100;
		const request = vi.fn();
		stage.navigate(1, request);
		expect(request).not.toHaveBeenCalled();
		expect(stage.controlState).toBe('lease_expired');
	});

	it('clears local state and rejects delayed reads across disconnect and terminal revocation', () => {
		const stage = start();
		const old = stage.connection;
		stage.jumpLocal(2);
		stage.disconnect();
		expect(stage.controlState).toBe('disconnected');
		expect(get(stage)).toStrictEqual({
			role: 'revoked', followPresenter: true, localPageIndex: 0, presenterPageIndex: 0, frame: null,
		});
		const fresh = stage.reconnect();
		expect(stage.applyCheckpoint(old, cp, slides, lease)).toBe(false);
		expect(stage.applyCheckpoint(fresh, cp, slides, lease)).toBe(true);
		expect(stage.localPageIndex).toBe(1);
		stage.applyCheckpoint(fresh, { ...cp, status: 'REVOKED' }, slides);
		expect(stage.controlState).toBe('revoked');
		expect(stage.can('advance', 2)).toBe(false);
		expect(stage.audienceFrame).toBeNull();
		expect(stage.reconnect()).toBeNull();
		expect(stage.applyCheckpoint(fresh, cp, slides, lease)).toBe(false);
	});

	it('clears the previous frame on a missing or array-like deck without reading its length', () => {
		const read = vi.fn(() => 2);
		const malformed = { 0: slides[0], 1: slides[2], get length() { return read(); } };
		for (const deck of [null, malformed]) {
			const stage = start();
			expect(stage.applyCheckpoint(stage.connection, cp, deck as unknown as typeof slides)).toBe(false);
			expect(stage.audienceFrame).toBeNull();
			expect(stage.controlState).toBe('disconnected');
		}
		expect(read).not.toHaveBeenCalled();
	});

	it('rejects inconsistent presenter identity and accessor-backed public text', () => {
		const stage = start();
		expect(stage.applyCheckpoint(stage.connection, { ...cp, amPresenter: true }, slides)).toBe(false);
		expect(stage.presenterEpoch).toBeNull();
		const read = vi.fn(() => ['secret']);
		const slide = Object.defineProperty({ id: 5, lines: [] }, 'lines', { get: read });
		expect(stage.applyCheckpoint(stage.reconnect(), cp, [slides[0], slide])).toBe(false);
		expect(read).not.toHaveBeenCalled();
		expect(stage.audienceFrame).toBeNull();
	});

	it('publishes only detached allowlisted text in every role', () => {
		const stage = start();
		const lines = ['Intro'];
		stage.applyCheckpoint(stage.connection, cp, [{ ...slides[0], lines }, ...slides.slice(1)]);
		lines.push('secret');
		stage.jumpLocal(0);
		expect(get(stage).frame).toStrictEqual({ pageIndex: 0, pageCount: 3, lines: ['Intro'] });
		expect(Object.isFrozen(stage.audienceFrame?.lines)).toBe(true);
		for (const checkpoint of [cp, { ...cp, myParticipantId: 11, amPresenter: true }]) {
			stage.applyCheckpoint(stage.connection, checkpoint, slides, lease);
			expect(get(stage).frame).toStrictEqual({ pageIndex: 1, pageCount: 3, lines: ['Main', 'Body'] });
			expect(JSON.stringify(get(stage))).not.toMatch(/secret|private|hidden|notes/i);
		}
	});

	it('renders the Office frame and routes arrow keys locally without exposing the image rail', async () => {
		const controller = start();
		const presentation = { amPresenter: true, railOpen: true } as PresentationStore;
		const view = render(PresentationStage, { controller, presentation, onFallback: vi.fn() });
		const region = view.getByTestId('presentation-stage');
		expect(region.textContent).toContain('Main');
		await fireEvent.keyDown(region, { key: 'ArrowLeft' });
		expect(region.textContent).toContain('Intro');
		expect(region.textContent).not.toMatch(/secret|private|hidden/i);
		await fireEvent.click(view.getByText('Resync'));
		expect(region.textContent).toContain('Main');
		view.unmount();
	});
});
