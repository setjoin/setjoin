import { describe, it, expect, beforeEach } from 'vitest';
import { get } from 'svelte/store';
import { composeStore, MAX_COMPOSE_SESSIONS } from './compose';

function sessions() {
	return get(composeStore).sessions;
}
function maximized() {
	return sessions().filter((s) => !s.minimized);
}

describe('composeStore — multi-compose sessions (QoL #18)', () => {
	beforeEach(() => composeStore.reset());

	it('open() creates one maximized session', () => {
		const id = composeStore.open({ to: 'a@x.test' });
		expect(id).not.toBeNull();
		expect(sessions()).toHaveLength(1);
		expect(sessions()[0].minimized).toBe(false);
		expect(sessions()[0].opts.to).toBe('a@x.test');
	});

	it('opening a second compose minimizes the first (swap) — one maximized invariant', () => {
		const a = composeStore.open({ to: 'a@x.test' })!;
		const b = composeStore.open({ to: 'b@x.test' })!;
		expect(sessions()).toHaveLength(2);
		expect(maximized()).toHaveLength(1);
		expect(sessions().find((s) => s.id === a)!.minimized).toBe(true);
		expect(sessions().find((s) => s.id === b)!.minimized).toBe(false);
	});

	it('restore() swaps symmetrically — restoring a minimized one minimizes the current maximized', () => {
		const a = composeStore.open()!;
		const b = composeStore.open()!; // a minimized, b maximized
		composeStore.restore(a);
		expect(maximized()).toHaveLength(1);
		expect(sessions().find((s) => s.id === a)!.minimized).toBe(false);
		expect(sessions().find((s) => s.id === b)!.minimized).toBe(true);
	});

	it('minimize() collapses the maximized window (no id → maximized one)', () => {
		const a = composeStore.open()!;
		composeStore.minimize(a);
		expect(maximized()).toHaveLength(0);
		expect(sessions()[0].minimized).toBe(true);
	});

	it('caps concurrent sessions at 3 — a 4th open() returns null and is a no-op', () => {
		composeStore.open();
		composeStore.open();
		composeStore.open();
		expect(sessions()).toHaveLength(MAX_COMPOSE_SESSIONS);
		const fourth = composeStore.open();
		expect(fourth).toBeNull();
		expect(sessions()).toHaveLength(MAX_COMPOSE_SESSIONS);
	});

	it('close(id) removes only that session', () => {
		const a = composeStore.open()!;
		const b = composeStore.open()!;
		composeStore.close(a);
		expect(sessions()).toHaveLength(1);
		expect(sessions()[0].id).toBe(b);
	});

	it('close() with no id closes the current maximized window', () => {
		const a = composeStore.open()!;
		composeStore.open()!; // b is maximized
		composeStore.close();
		expect(sessions().map((s) => s.id)).toEqual([a]);
	});

	it('sessions are isolated — distinct opts, setMeta touches only its own session', () => {
		const a = composeStore.open({ subject: 'A' })!;
		const b = composeStore.open({ subject: 'B' })!;
		composeStore.setMeta(a, { subject: 'draft A', recipient: 'a@x.test', saveError: true });
		const sa = sessions().find((s) => s.id === a)!;
		const sb = sessions().find((s) => s.id === b)!;
		expect(sa.subject).toBe('draft A');
		expect(sa.recipient).toBe('a@x.test');
		expect(sa.saveError).toBe(true);
		expect(sb.subject).toBe('');
		expect(sb.saveError).toBe(false);
	});

	it('setMeta returns the same array reference when nothing changed (no churn / no loop)', () => {
		const a = composeStore.open()!;
		composeStore.setMeta(a, { subject: 'x' });
		const before = get(composeStore).sessions;
		let notifications = 0;
		const stop = composeStore.subscribe(() => { notifications++; });
		try {
			composeStore.setMeta(a, { subject: 'x' });
			expect(get(composeStore).sessions).toBe(before);
			expect(notifications).toBe(1);
			composeStore.setMeta(a, { subject: 'y' });
			expect(notifications).toBe(2);
		} finally {
			stop();
		}
	});

	it('registerSnapshotReader captures live state for maximized and minimized sessions and unregisters cleanly', () => {
		const a = composeStore.open({ subject: 'initial A' })!;
		const b = composeStore.open({ subject: 'initial B' })!; // a is now minimized, b is maximized

		const unregA = composeStore.registerSnapshotReader(a, () => ({
			to: 'alice@example.test',
			cc: '',
			bcc: '',
			from: 'me@example.test',
			accountId: null,
			replyToAddr: '',
			subject: 'edited minimized A',
			body: '<p>Live A</p>',
			priority: 'normal',
			sensitivity: 'normal',
			categories: [],
			scheduledAt: '',
			readReceipt: false,
			useVoting: false,
			voteOptions: [''],
			voteResponse: '',
			editingDraftId: null
		}));
		const unregB = composeStore.registerSnapshotReader(b, () => ({
			to: 'bob@example.test',
			cc: 'cc@example.test',
			bcc: '',
			from: 'me@example.test',
			accountId: 'shared-1',
			replyToAddr: 'reply@example.test',
			subject: 'edited maximized B',
			body: '<p>Live B</p>',
			priority: 'high',
			sensitivity: 'confidential',
			categories: ['Urgent'],
			scheduledAt: '2026-12-03T10:00',
			readReceipt: true,
			useVoting: true,
			voteOptions: ['Yes', 'No'],
			voteResponse: '',
			editingDraftId: 'draft-42'
		}));

		const snapshots = composeStore.collectLiveSnapshots();
		expect(snapshots).toHaveLength(2);
		expect(snapshots[0].subject).toBe('edited minimized A');
		expect(snapshots[1].subject).toBe('edited maximized B');
		expect(snapshots[1].editingDraftId).toBe('draft-42');

		unregA();
		unregB();
		composeStore.close(a);
		composeStore.close(b);
		expect(composeStore.collectLiveSnapshots()).toEqual([]);
	});
});

describe('composeStore — requestClose with no mounted handler', () => {
	beforeEach(() => composeStore.reset());

	it('keeps and restores a minimized draft when no close handler is registered (lazy mount)', () => {
		const draft = composeStore.open({ subject: 'Lazy mount draft' })!;
		const other = composeStore.open({ subject: 'Other draft' })!;
		composeStore.requestClose(draft);
		const current = sessions();
		expect(current.some((s) => s.id === draft)).toBe(true);
		expect(current.find((s) => s.id === draft)!.minimized).toBe(false);
		expect(current.find((s) => s.id === other)!.minimized).toBe(true);
	});

	it('keeps and restores a draft after its close handler is disposed (stale disposer)', () => {
		const draft = composeStore.open({ subject: 'Disposed handler draft' })!;
		composeStore.open({ subject: 'Sibling' });
		let requests = 0;
		const dispose = composeStore.registerCloseRequest(draft, () => {
			requests += 1;
		});
		dispose();
		composeStore.requestClose(draft);
		const current = sessions();
		expect(requests).toBe(0);
		expect(current.some((s) => s.id === draft)).toBe(true);
		expect(current.find((s) => s.id === draft)!.minimized).toBe(false);
	});

	it('keeps and restores a recovered draft with a saved-error flag on no-handler close', () => {
		const draft = composeStore.open({ subject: 'Recovered draft', isRecoveredSnapshot: true })!;
		composeStore.open({ subject: 'Sibling' });
		composeStore.setMeta(draft, { saveError: true });
		composeStore.requestClose(draft);
		const current = sessions();
		expect(current.some((s) => s.id === draft)).toBe(true);
		expect(current.find((s) => s.id === draft)!.minimized).toBe(false);
		expect(current.find((s) => s.id === draft)!.saveError).toBe(true);
	});

	it('close(id) remains the direct acknowledged close even when a handler is registered', () => {
		const draft = composeStore.open({ subject: 'Direct close draft' })!;
		let requests = 0;
		composeStore.registerCloseRequest(draft, () => {
			requests += 1;
		});
		composeStore.close(draft);
		expect(requests).toBe(0);
		expect(sessions().some((s) => s.id === draft)).toBe(false);
	});
});
