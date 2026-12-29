import { describe, expect, it } from 'vitest';
import {
	createDirectGroupChat,
	reviewChatAudience,
	type ChatCommand,
	type ChatSnapshot,
	type DirectGroupChat,
} from './directGroupChat';

const me = {
	userId: 11, organizationId: 7, displayName: 'Sam', joinedVersion: 1, external: false, removed: false,
};
const alex = { ...me, userId: 22, displayName: 'Alex' };
const otherAlex = { ...alex, userId: 33 };
const dm: ChatSnapshot = {
	organizationId: 7, channelId: 91, kind: 'dm', actorId: me.userId, access: 'active',
	federated: false, membershipVersion: 1, participants: [me, alex],
};
const group: ChatSnapshot = {
	...dm, kind: 'group_dm', channelId: 92, participants: [otherAlex, me, alex],
};
const hidden = { link: null, summary: null, subscription: 'halted' };

function review(current: ChatSnapshot) {
	const audience = reviewChatAudience(current);
	if (!audience) throw new Error('Expected a valid synthetic audience');
	return audience;
}

function send(current: ChatSnapshot) {
	return { kind: 'send', requestId: 's-1', body: 'First line\nSecond line', audience: review(current) } as const;
}

function applied(chat: DirectGroupChat, current: ChatSnapshot, command: ChatCommand) {
	const result = chat.submit(current, command, 'online');
	if (result.status !== 'applied') throw new Error(`Expected success, got ${result.status}`);
	return result;
}

describe('G07 internal conversation review', () => {
	it('keeps namesakes distinct and requires review if a DM peer is replaced by their namesake', () => {
		const command = send(group);
		expect(command.audience.members.map(({ userId, displayName }) => [userId, displayName]))
			.toEqual([[11, 'Sam'], [22, 'Alex'], [33, 'Alex']]);
		const reordered = { ...group, participants: [me, alex, otherAlex] };
		const sent = applied(createDirectGroupChat(group), reordered, command);
		expect(sent.recipientIds).toEqual([22, 33]);
		const replaced = { ...dm, participants: [me, otherAlex] };
		expect(createDirectGroupChat(dm).submit(replaced, send(dm), 'online'))
			.toEqual({ status: 'review-required' });
	});

	it('rejects malformed or mixed rosters as a whole', () => {
		const invalid: readonly ChatSnapshot[] = [
			{ ...dm, participants: [me] },
			{ ...dm, participants: group.participants },
			{ ...group, participants: dm.participants },
			{ ...group, participants: [me, alex, alex] },
			{ ...group, participants: [me, alex, { ...otherAlex, external: true }] },
			{ ...dm, participants: [me, { ...alex, organizationId: 8 }] },
			{ ...dm, participants: [me, { ...alex, removed: true }] },
			{ ...dm, participants: [me, { ...alex, userId: Number.MAX_SAFE_INTEGER + 1 }] },
			{ ...dm, participants: [me, { ...alex, joinedVersion: 2 }] },
			{ ...dm, participants: [me, { ...alex, displayName: ' ' }] },
			{ ...dm, membershipVersion: 0 },
		];
		for (const snapshot of invalid) {
			expect(reviewChatAudience(snapshot)).toBeNull();
			expect(createDirectGroupChat(snapshot).submit(snapshot, send(dm), 'online')).toEqual({ status: 'halted' });
		}
	});

	it('halts even a known retry and conceals links, summaries and subscriptions on access loss', () => {
		const command = send(dm);
		const { chat } = applied(createDirectGroupChat(dm), dm, command);
		const denied: readonly ChatSnapshot[] = [
			{ ...dm, access: 'revoked' },
			{ ...dm, actorId: otherAlex.userId },
			{ ...dm, participants: [alex, otherAlex] },
			{ ...dm, federated: true },
			{ ...dm, participants: [me, { ...alex, external: true }] },
			{ ...dm, channelId: 92 },
			{ ...dm, organizationId: 8, participants: dm.participants.map((p) => ({ ...p, organizationId: 8 })) },
		];
		for (const current of denied) {
			expect(chat.submit(current, command, 'online')).toEqual({ status: 'halted' });
			expect(chat.project(current, 1)).toEqual(hidden);
		}
		expect(chat.project(dm, 999)).toEqual(hidden);
	});
});

describe('G07 synthetic transitions', () => {
	it('resumes offline sends once, replays the receipt after a lost acknowledgment and scopes keys by actor', () => {
		const initial = createDirectGroupChat(dm);
		const command = send(dm);
		expect(initial.submit(dm, command, 'offline')).toEqual({ status: 'offline' });
		const first = applied(initial, dm, command);
		expect(initial.project(dm, 1)).toEqual(hidden);
		expect(first.receipt).toEqual({ outcome: 'sent', messageId: 1, revision: 1 });
		expect(first.recipientIds).toEqual([22]);
		const peer = { ...dm, actorId: alex.userId };
		expect(first.chat.project(peer, 1)).toEqual({
			link: { messageId: 1, authorId: 11, revision: 1, body: command.body },
			summary: 'First line', subscription: 'active',
		});
		expect(first.chat.submit(dm, command, 'online')).toEqual({
			status: 'duplicate', chat: first.chat, receipt: first.receipt, recipientIds: [],
		});
		expect(first.chat.submit(dm, { ...command, body: 'Changed' }, 'online')).toEqual({ status: 'key-conflict' });
		expect(first.chat.submit(peer, command, 'online')).toEqual({ status: 'review-required' });
		const reply = applied(first.chat, peer, send(peer));
		expect(reply.receipt.messageId).toBe(2);
		expect(reply.recipientIds).toEqual([11]);
		expect(reply.chat.submit(dm, command, 'online')).toMatchObject({ status: 'duplicate', recipientIds: [] });
	});

	it('requires a fresh review after a leave and join, without expanding the original message audience', () => {
		const initial = createDirectGroupChat(group);
		const sent = applied(initial, group, send(group));
		const pending = { ...send(group), requestId: 'pending' };
		expect(sent.chat.submit(group, pending, 'offline')).toEqual({ status: 'offline' });
		const newcomer = { ...me, userId: 44, displayName: 'Lee', joinedVersion: 3 };
		const changed = { ...group, membershipVersion: 3, participants: [me, alex, newcomer] };
		expect(sent.chat.submit(changed, pending, 'online')).toEqual({ status: 'review-required' });
		expect(sent.chat.submit(changed, send(changed), 'online')).toEqual({ status: 'key-conflict' });
		const next = applied(sent.chat, changed, { ...pending, audience: review(changed) });
		expect(next.recipientIds).toEqual([22, 44]);
		const edited = applied(next.chat, changed, {
			kind: 'edit', messageId: 1, expectedRevision: 1, body: 'Update', requestId: 'e', audience: review(changed),
		});
		expect(edited.recipientIds).toEqual([22]);
		const joined = { ...changed, actorId: 44 };
		expect(edited.chat.project(joined, 1)).toEqual(hidden);
		expect(edited.chat.project(joined, 2).link?.body).toBe(pending.body);
		expect(edited.chat.project({ ...changed, actorId: 33 }, 1)).toEqual(hidden);
		expect(edited.chat.project(group, 1)).toEqual(hidden);
	});

	it('fences a leave and re-entry even with identical IDs and names', () => {
		const initial = createDirectGroupChat(dm);
		const { chat } = applied(initial, dm, send(dm));
		const rejoined = { ...dm, membershipVersion: 3, participants: [{ ...me, joinedVersion: 3 }, alex] };
		expect(chat.submit(rejoined, send(dm), 'online')).toEqual({ status: 'review-required' });
		expect(chat.project(rejoined, 1)).toEqual(hidden);
		expect(chat.submit(rejoined, {
			kind: 'delete', requestId: 'd', audience: review(rejoined), messageId: 1, expectedRevision: 1,
		}, 'online')).toEqual({ status: 'unavailable' });
	});

	it('cannot restore a previous join by pairing it with a current roster version', () => {
		const first = applied(createDirectGroupChat(dm), dm, send(dm));
		const rejoined = { ...dm, membershipVersion: 3, participants: [{ ...me, joinedVersion: 3 }, alex] };
		const { chat } = applied(first.chat, rejoined, { ...send(rejoined), requestId: 'after' });
		for (const membershipVersion of [3, 4]) {
			const stale = { ...dm, membershipVersion };
			expect(chat.project(stale, 1)).toStrictEqual(hidden);
			expect(chat.submit(stale, { ...send(stale), requestId: 'late' }, 'online'))
				.toStrictEqual({ status: 'halted' });
		}
		expect(chat.project(rejoined, 1)).toStrictEqual(hidden);
		expect(chat.project(rejoined, 2).link?.messageId).toBe(2);
		expect(chat.project({ ...rejoined, actorId: alex.userId }, 1).link?.messageId).toBe(1);
	});

	it('rejects an unversioned departure or a backdated return after an applied roster change', () => {
		const first = applied(createDirectGroupChat(group), group, send(group));
		const fourth = { ...me, userId: 44, joinedVersion: 2 };
		const expanded = { ...group, membershipVersion: 2, participants: [...group.participants, fourth] };
		const next = applied(first.chat, expanded, { ...send(expanded), requestId: 'expanded' });
		expect(next.chat.project({ ...group, membershipVersion: 2 }, 1)).toStrictEqual(hidden);
		const reduced = { ...group, membershipVersion: 3 };
		const { chat } = applied(next.chat, reduced, { ...send(reduced), requestId: 'reduced' });
		const stale = { ...expanded, actorId: fourth.userId, membershipVersion: 4 };
		expect(chat.project(stale, 2)).toStrictEqual(hidden);
	});

	it('enforces author and revision checks and never revives deleted content on retry', () => {
		const initial = createDirectGroupChat(dm);
		const { chat } = applied(initial, dm, send(dm));
		const peer = { ...dm, actorId: 22 };
		const edit = {
			kind: 'edit', requestId: 'e', audience: review(dm), messageId: 1, expectedRevision: 1, body: 'Updated',
		} as const;
		const remove = {
			kind: 'delete', requestId: 'd', audience: review(dm), messageId: 1, expectedRevision: 2,
		} as const;
		for (const action of [edit, remove]) {
			expect(chat.submit(peer, { ...action, audience: review(peer) }, 'online')).toEqual({ status: 'unavailable' });
		}
		const edited = applied(chat, dm, edit);
		expect(edited.receipt).toEqual({ outcome: 'edited', messageId: 1, revision: 2 });
		expect(edited.chat.project(peer, 1)).toMatchObject({ link: { body: 'Updated', revision: 2 }, summary: 'Updated' });
		expect(edited.chat.submit(dm, edit, 'online')).toMatchObject({ status: 'duplicate', recipientIds: [] });
		expect(edited.chat.submit(dm, { ...edit, messageId: 2 }, 'online')).toEqual({ status: 'key-conflict' });
		expect(edited.chat.submit(dm, { ...remove, expectedRevision: 1 }, 'online')).toEqual({ status: 'stale' });
		const deleted = applied(edited.chat, dm, remove);
		expect(deleted.receipt).toEqual({ outcome: 'deleted', messageId: 1, revision: 3 });
		for (const action of [send(dm), edit, remove]) {
			expect(deleted.chat.submit(dm, action, 'online')).toMatchObject({ status: 'duplicate', recipientIds: [] });
		}
		expect(deleted.chat.submit(dm, { ...edit, requestId: 'late' }, 'online')).toEqual({ status: 'unavailable' });
		expect(deleted.chat.project(dm, 1)).toEqual(hidden);
		expect(deleted.chat.project(peer, 1)).toEqual(hidden);
	});

	it('rejects empty text and invalid keys, and returns frozen snapshots detached from input', () => {
		const chat = createDirectGroupChat(dm);
		const command = { ...send(dm), body: 'Original' };
		expect(chat.submit(dm, { ...command, body: ' \n' }, 'online')).toEqual({ status: 'invalid' });
		expect(chat.submit(dm, { ...command, requestId: '' }, 'online')).toEqual({ status: 'invalid' });
		const first = applied(chat, dm, command);
		const projection = first.chat.project(dm, 1);
		for (const value of [chat, command.audience, command.audience.members, ...command.audience.members,
			first, first.receipt, first.recipientIds, first.chat, projection, projection.link]) {
			expect(Object.isFrozen(value)).toBe(true);
		}
		command.body = 'Mutated';
		expect(first.chat.project(dm, 1).link?.body).toBe('Original');
		expect(first.chat.submit(dm, command, 'online')).toEqual({ status: 'key-conflict' });
	});
});
