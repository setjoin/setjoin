import { describe, expect, it } from 'vitest';
import { createRemoteControl, projectForAudience, remotePresentationCapabilities } from './remoteControl';

const cp = {
	presentationId: 5, presenterGeneration: 3, myParticipantId: 8, amPresenter: false,
	status: 'ACTIVE', pageIndex: 1, checkpointSeq: 10,
};
const lease = {
	presentationId: 5, presenterGeneration: 3, holderParticipantId: 8,
	active: true, revoked: false, expiresAtMs: 100,
};
const actions = ['request', 'advance', 'grant', 'revoke', 'readNotes'] as const;

describe('remote presentation', () => {
	it('keeps presenter privileges separate from local and leased navigation', () => {
		const audience = createRemoteControl(cp, 5);
		const presenter = createRemoteControl({ ...cp, amPresenter: true }, 5);
		const remote = createRemoteControl(cp, 5, lease, () => 99);
		expect(audience.role).toBe('audience');
		expect(presenter.role).toBe('presenter');
		expect(remote.role).toBe('remote_controller');
		for (const action of actions) {
			expect(audience.can(action, 3)).toBe(false);
			expect(presenter.can(action, 3)).toBe(true);
			expect(remote.can(action, 3)).toBe(action === 'request' || action === 'advance');
		}
		remote.bufferNotes('private', 10);
		expect(remote.readNotes()).toBeNull();
	});

	it.each([{ active: false }, { revoked: true }, { presenterGeneration: 2 },
		{ holderParticipantId: 7 }, { presentationId: 6 }, { expiresAtMs: Infinity }])(
		'denies an invalid lease %o', (patch) => {
			const view = createRemoteControl(cp, 5, { ...lease, ...patch }, () => 99);
			expect(view.can('advance', 3)).toBe(false);
			expect(view.can('request', 3)).toBe(false);
		},
	);

	it('rejects stale commands, expiry and clock rollback', () => {
		let now = 99;
		const remote = createRemoteControl(cp, 5, lease, () => now);
		expect(remote.can('advance', 2)).toBe(false);
		expect(remote.controlState).toBe('controlling');
		now = 100;
		expect(remote.can('advance', 3)).toBe(false);
		expect(remote.controlState).toBe('lease_expired');
		now = 99;
		expect(remote.can('request', 3)).toBe(false);
	});

	it('keeps jumps local, clamps both cursors on shrink and resumes following', () => {
		const view = createRemoteControl(cp, 5);
		const peer = createRemoteControl(cp, 5);
		view.jumpLocal(50);
		expect(view).toMatchObject({ localPageIndex: 4, presenterPageIndex: 1, followPresenter: false, controlState: 'browsing' });
		expect(peer.localPageIndex).toBe(1);
		view.pageChange({ ...cp, pageIndex: 0, checkpointSeq: 11 }, 3);
		expect(view.localPageIndex).toBe(2);
		view.jumpLocal(-2);
		view.pageChange({ ...cp, pageIndex: 9, checkpointSeq: 12 }, 2);
		expect(view.localPageIndex).toBe(0);
		view.refollow();
		expect(view).toMatchObject({ localPageIndex: 1, followPresenter: true, controlState: 'following' });
		view.pageChange({ ...cp, pageIndex: 0, checkpointSeq: 13 }, 2);
		view.pageChange(cp, 5);
		expect(view.localPageIndex).toBe(0);
	});

	it('freezes the safe page and requires fresh authorization after disconnect', () => {
		const remote = createRemoteControl(cp, 5, lease, () => 99);
		remote.disconnect();
		remote.pageChange({ ...cp, pageIndex: 3, checkpointSeq: 11 }, 5);
		expect(remote.controlState).toBe('disconnected');
		expect(remote.localPageIndex).toBe(1);
		expect(remote.can('advance', 3)).toBe(false);
		const audience = createRemoteControl(cp, 5);
		audience.jumpLocal(4);
		audience.disconnect();
		audience.refollow();
		expect(audience.localPageIndex).toBe(4);
	});

	it('drops old notes on page changes and retires all privileges on revoke', () => {
		const presenter = { ...cp, amPresenter: true };
		const view = createRemoteControl(presenter, 5);
		view.bufferNotes('first', 10);
		expect(view.readNotes()).toBe('first');
		expect(JSON.stringify(view)).not.toContain('first');
		view.pageChange({ ...presenter, checkpointSeq: 11, pageIndex: 2 }, 5);
		view.bufferNotes('late', 10);
		expect(view.readNotes()).toBeNull();
		view.bufferNotes('second', 11);
		view.revoke();
		view.bufferNotes('late', 11);
		view.jumpLocal(0);
		expect(view.readNotes()).toBeNull();
		expect(view).toMatchObject({ role: 'revoked', controlState: 'revoked',
			presenterGeneration: 4, localPageIndex: 2 });
		for (const action of actions) expect(view.can(action, 4)).toBe(false);
	});

	it('retires the lease on presenter replacement', () => {
		const view = createRemoteControl(cp, 5, lease, () => 99);
		view.pageChange({ ...cp, presenterGeneration: 4, checkpointSeq: 11 }, 5);
		expect(view.controlState).toBe('revoked');
		expect(view.can('advance', 4)).toBe(false);
	});

	it('rebuilds only visible public lines in dense order', () => {
		const extras = { notes: 'private', speakerNotes: 'private', privateComments: ['private'],
			presenterPreview: { lines: ['private'] }, controlToken: 'private', unknown: true, [Symbol()]: true };
		const lines = Object.assign(['public', extras, ['nested']], {
			[Symbol.iterator]: () => ['private'].values(),
		});
		const result = projectForAudience({ ...extras, slides: [
			{ hidden: true, lines: ['hidden'] },
			{ lines: ['unknown visibility'] },
			{ ...extras, hidden: false, lines },
		] });
		expect(result).toStrictEqual({ slides: [{ index: 0, lines: ['public'] }] });
	});

	it('requires independent literal opt-ins and never advertises protocol compatibility', () => {
		const off = { controlledBrowse: false, captions: false, cloudServices: false, externalProtocolCompat: false };
		expect(remotePresentationCapabilities()).toEqual(off);
		expect(remotePresentationCapabilities({ controlledBrowse: 1, captions: 'true', cloudServices: {}, externalProtocolCompat: true })).toEqual(off);
		for (const key of ['controlledBrowse', 'captions', 'cloudServices']) {
			expect(remotePresentationCapabilities({ [key]: true })).toEqual({ ...off, [key]: true });
		}
	});
});
