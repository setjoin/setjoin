import { describe, expect, it } from 'vitest';
import {
	applyClassicPage, classicLiveVerification, classicRecovery, planClassicSend, startClassicSync,
	type ClassicDelta, type ClassicPage, type ClassicReplica
} from './classicSyncContract';

const initial = startClassicSync('mailbox-a', 'epoch-1');
const mail = {
	kind: 'message', id: 'm1', folderId: 'inbox', read: false, attachmentIds: ['file-1'], watermark: 3
} as const;
const seed: ClassicPage = {
	after: initial.cursor,
	highWatermark: 3,
	deltas: [
		{ kind: 'folder', id: 'inbox', name: 'Inbox', watermark: 1 },
		{ kind: 'folder', id: 'saved', name: 'Saved', watermark: 2 },
		mail
	]
};
const inbox = applyClassicPage(initial, seed).replica;
const read = { kind: 'read', id: 'm1', read: true, watermark: 4 } as const;
const move = { kind: 'move', id: 'm1', from: 'inbox', to: 'saved', watermark: 5 } as const;
const remove = { kind: 'tombstone', target: 'message', id: 'm1', watermark: 6 } as const;

function receive(replica: ClassicReplica, ...deltas: ClassicDelta[]) {
	return applyClassicPage(replica, {
		after: replica.cursor, highWatermark: replica.cursor.watermark + deltas.length, deltas
	});
}

describe('Classic synthetic incremental sync', () => {
	it('converges across different page boundaries without duplicating or reidentifying mail', () => {
		const changes = { after: inbox.cursor, highWatermark: 5, deltas: [read, move] };
		const first = applyClassicPage(inbox, changes);
		const second = applyClassicPage(receive(inbox, read).replica, changes);
		expect(first.issue).toBeNull();
		expect(second).toEqual(first);
		expect(first.replica.cursor.watermark).toBe(5);
		expect(first.replica.messages).toEqual([
			{ id: 'm1', folderId: 'saved', read: true, attachmentIds: ['file-1'] }
		]);
		expect(applyClassicPage(first.replica, changes).replica).toBe(first.replica);
		expect(inbox.messages[0]).toMatchObject({ read: false, folderId: 'inbox' });
	});

	it('keeps deletion evidence across reconnect and blocks resurrection in the same epoch', () => {
		const deleted = receive(inbox, read, move, remove,
			{ kind: 'tombstone', target: 'folder', id: 'saved', watermark: 7 });
		expect(deleted.issue).toBeNull();
		expect(deleted.replica.messages).toEqual([]);
		expect(deleted.replica.folders).toEqual([{ id: 'inbox', name: 'Inbox' }]);
		expect(deleted.replica.tombstones).toEqual([
			{ target: 'message', id: 'm1', watermark: 6 },
			{ target: 'folder', id: 'saved', watermark: 7 }
		]);
		expect(applyClassicPage(deleted.replica, seed).replica).toBe(deleted.replica);
		expect(receive(deleted.replica, { ...mail, watermark: 8 }).issue).toBe('conflict');
		expect(receive(deleted.replica, { ...remove, watermark: 8 }).replica.tombstones).toHaveLength(2);
	});

	it('stops before a failed item and resumes from the last complete watermark', () => {
		const interrupted = receive(inbox, read,
			{ kind: 'failed', failure: 'disconnected', retries: 1, watermark: 5 }, remove);
		expect(interrupted.issue).toEqual({ action: 'retry', delayMs: 2000 });
		expect(interrupted.replica.cursor.watermark).toBe(4);
		expect(interrupted.replica.messages[0]).toMatchObject({ folderId: 'inbox', read: true });
		expect(receive(interrupted.replica, move, remove)).toEqual(receive(inbox, read, move, remove));
		const other = startClassicSync('mailbox-b', 'epoch-1');
		const independent = applyClassicPage(other, { ...seed, after: other.cursor });
		expect(independent.replica.messages).toEqual(inbox.messages);
		expect(independent.replica.cursor.mailboxId).toBe('mailbox-b');
	});

	it('does not skip gaps, invalid ranges or conflicting changes', () => {
		expect(receive(inbox, move).issue).toBe('gap');
		const alreadyRead = receive(inbox, read).replica;
		expect(applyClassicPage(alreadyRead, {
			after: inbox.cursor, highWatermark: 5, deltas: [move, move]
		})).toEqual({ replica: alreadyRead, issue: 'gap' });
		expect(applyClassicPage(initial, { ...seed, highWatermark: 4 }).issue).toBe('invalid-range');
		expect(applyClassicPage(initial, { ...seed, after: inbox.cursor, highWatermark: 6 }).issue).toBe('gap');
		expect(receive(inbox, read, { ...move, from: 'saved' })).toEqual({
			replica: alreadyRead, issue: 'conflict'
		});
		expect(receive(inbox, { kind: 'tombstone', target: 'folder', id: 'inbox', watermark: 4 }))
			.toEqual({ replica: inbox, issue: 'conflict' });
	});

	it('fences mailbox and epoch before ignoring old pages, and distinguishes expiry causes', () => {
		expect(applyClassicPage(inbox, { ...seed, after: { ...initial.cursor, mailboxId: 'foreign' } }))
			.toEqual({ replica: inbox, issue: 'wrong-mailbox' });
		expect(applyClassicPage(startClassicSync('mailbox-a', 'epoch-2'), seed).issue).toBe('stale-epoch');
		expect(receive(inbox, { kind: 'failed', failure: 'session-expired', retries: 0, watermark: 4 }))
			.toEqual({ replica: inbox, issue: { action: 'reauthenticate' } });
		expect(receive(inbox, { kind: 'failed', failure: 'cursor-expired', retries: 0, watermark: 4 }))
			.toEqual({ replica: inbox, issue: { action: 'resync' } });
	});

	it('copies attachment identities and freezes the published snapshot', () => {
		const attachmentIds = ['file-2'];
		const result = receive(inbox, { ...mail, id: 'm2', attachmentIds, watermark: 4 });
		attachmentIds.push('file-3');
		const { messages, cursor } = result.replica;
		expect(messages[1].attachmentIds).toEqual(['file-2']);
		for (const value of [result, result.replica, cursor, messages, messages[1], messages[1].attachmentIds]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
	});
});

describe('Classic synthetic submission', () => {
	const request = { mailboxId: 'mailbox-a', key: 'send-1', payloadDigest: 'fixture-with-file-1' };

	it('reserves once, reconciles a lost reply and reuses the confirmed message identity', () => {
		const plan = planClassicSend(request, null);
		if (plan.action !== 'submit') throw new Error('Expected initial submission');
		expect(plan.delayMs).toBe(0);
		expect(Object.isFrozen(plan.reservation)).toBe(true);
		expect(planClassicSend(request, plan.reservation)).toEqual({ action: 'reconcile' });
		const receipt = { ...request, status: 'accepted', messageId: 'sent-1' } as const;
		expect(planClassicSend(request, receipt)).toEqual({ action: 'reuse', messageId: 'sent-1' });
		expect(planClassicSend({ ...request, payloadDigest: 'fixture-with-file-2' }, receipt).action).toBe('conflict');
		expect(planClassicSend({ ...request, mailboxId: 'mailbox-b' }, receipt).action).toBe('conflict');
		expect(planClassicSend({ ...request, key: '' }, null).action).toBe('conflict');
	});

	it('backs off with the same key only after confirmed non-acceptance, then stops', () => {
		const rejected = { ...request, status: 'not-accepted', failure: 'throttled' } as const;
		for (const [retries, delayMs] of [1000, 2000, 4000, 8000, 16000, 30000].entries()) {
			expect(planClassicSend(request, { ...rejected, retries })).toEqual({
				action: 'submit', delayMs, reservation: { ...request, status: 'unconfirmed' }
			});
		}
		for (const retries of [-1, 0.5, 6, NaN]) {
			expect(planClassicSend(request, { ...rejected, retries })).toEqual({ action: 'stop' });
		}
		expect(planClassicSend(request, { ...rejected, failure: 'session-expired', retries: 0 }))
			.toEqual({ action: 'reauthenticate' });
	});

	it('keeps synthetic outcomes separate from both pending direct-client comparisons', () => {
		expect(classicRecovery('admin-required', 0)).toEqual({ action: 'admin-required' });
		expect(classicRecovery('unsupported', 0)).toEqual({ action: 'unsupported' });
		expect(classicLiveVerification).toEqual({
			client: 'Windows Outlook Classic', existingProfile: 'pending', redownloadedCache: 'pending'
		});
	});
});
