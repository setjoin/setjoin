import { describe, expect, it } from 'vitest';
import {
	guestHistoryScope,
	guestInviteStatus,
	type GuestContext,
	type GuestInvite,
	type GuestMembership,
	type GuestTarget,
} from './guestHistoryScope';

const start = Date.parse('2024-06-15T00:00:00Z');
const accepted = start + 1000;
const joined = start + 2000;
const now = start + 3000;
const end = start + 4000;
const binding = { tenantId: 1, teamId: 2, guestUserId: 3, inviteId: '9007199254740993' } as const;
const invite: GuestInvite = {
	...binding, state: 'accepted', startsAtMs: start, expiresAtMs: end,
	acceptedAtMs: accepted, channelIds: [10, 20],
};
const current: GuestContext = {
	...binding, nowMs: now, accountMatches: 1, account: 'active', invite,
};
const membership: GuestMembership = {
	...binding, channelId: 10, membershipId: 42, state: 'active',
	joinedAtMs: joined, expiresAtMs: end + 1000,
};
const target: GuestTarget = {
	tenantId: 1, teamId: 2, channelId: 10, membershipId: 42,
	visibility: 'guest-eligible', sourceAtMs: joined,
};
const live: GuestTarget = { ...target, sourceAtMs: null };
const denied = {
	evict: true, history: false, files: false, search: false, realtime: false, meetings: false,
} as const;

function expectEviction(context: GuestContext, grant: GuestMembership | null) {
	for (const request of [target, live]) {
		const result = guestHistoryScope(context, grant, request);
		expect(result).toStrictEqual(denied);
		expect(Object.isFrozen(result)).toBe(true);
	}
}

describe('guest invitation and channel membership', () => {
	it('allows acceptance only inside the explicit window and never treats it as membership', () => {
		const pending: GuestContext = {
			...current, account: 'invited', nowMs: start,
			invite: { ...invite, state: 'pending', acceptedAtMs: null },
		};
		expect(guestInviteStatus({ ...pending, nowMs: start - 1 })).toBe('denied');
		expect(guestInviteStatus(pending)).toBe('can-accept');
		expect(guestInviteStatus({ ...pending, nowMs: end })).toBe('denied');
		expectEviction(pending, membership);
		expect(guestInviteStatus(current)).toBe('accepted');
		expectEviction(current, null);
	});

	it('rejects missing, terminal or inconsistent invitations even with a matching active membership', () => {
		expectEviction({ ...current, invite: null }, membership);
		for (const state of ['expired', 'revoked', 'superseded', 'unknown', 'pending'] as const) {
			const context = { ...current, invite: { ...invite, state } };
			expect(guestInviteStatus(context)).toBe('denied');
			expectEviction(context, membership);
		}
		for (const acceptedAtMs of [null, start - 1, now + 1, NaN]) {
			expectEviction({ ...current, invite: { ...invite, acceptedAtMs } }, membership);
		}
	});

	it('fails closed on ambiguous accounts, reused local IDs and stale invitation receipts', () => {
		for (const accountMatches of [0, 2]) expectEviction({ ...current, accountMatches }, membership);
		for (const account of ['member', 'disabled', 'expired'] as const) {
			expectEviction({ ...current, account }, membership);
		}
		for (const change of [
			{ tenantId: 9 }, { teamId: 9 }, { guestUserId: 9 }, { inviteId: '9007199254740992' },
		]) {
			expectEviction({ ...current, ...change }, membership);
			expectEviction({ ...current, ...change, invite: { ...invite, ...change } }, membership);
		}
	});

	it('never enumerates channels or distinguishes internal, unlisted and mismatched channels', () => {
		expect(guestHistoryScope(current, membership, { ...target, visibility: 'internal' })).toStrictEqual(denied);
		for (const change of [{ tenantId: 9 }, { teamId: 9 }, { channelId: 20 }]) {
			expect(guestHistoryScope(current, membership, { ...target, ...change })).toStrictEqual(denied);
		}
		const other = { ...membership, channelId: 30 };
		expect(guestHistoryScope(current, other, { ...target, channelId: 30 })).toStrictEqual(denied);
		for (const channelIds of [[], [0, 10], [10, Number.MAX_SAFE_INTEGER + 1]]) {
			expectEviction({ ...current, invite: { ...invite, channelIds } }, membership);
		}
	});
});

describe('guest history and immediate eviction', () => {
	it('uses the original message time for history, attachments, search and realtime replay', () => {
		for (const sourceAtMs of [joined, now]) {
			const result = guestHistoryScope(current, membership, { ...target, sourceAtMs });
			expect(result).toStrictEqual({
				evict: false, history: true, files: true, search: true, realtime: true, meetings: false,
			});
			expect(Object.isFrozen(result)).toBe(true);
		}
		for (const sourceAtMs of [joined - 1, now + 1, NaN, Infinity, joined + 0.5]) {
			expect(guestHistoryScope(current, membership, { ...target, sourceAtMs }))
				.toStrictEqual({ ...denied, evict: false });
		}
		expect(guestHistoryScope(current, membership, live)).toStrictEqual({
			...denied, evict: false, realtime: true, meetings: true,
		});
	});

	it('stops all surfaces at the first expiry or immediately on removal', () => {
		expect(guestHistoryScope({ ...current, nowMs: end - 1 }, membership, live).meetings).toBe(true);
		expectEviction({ ...current, nowMs: end }, membership);
		expectEviction(current, { ...membership, expiresAtMs: now });
		expectEviction(current, { ...membership, state: 'revoked' });
		expectEviction(current, { ...membership, state: 'left' });
	});

	it('denies malformed bounds and joins outside the accepted interval', () => {
		for (const expiresAtMs of [0, start, NaN, Infinity, Number.MAX_SAFE_INTEGER + 1]) {
			expectEviction({ ...current, invite: { ...invite, expiresAtMs } }, membership);
			expectEviction(current, { ...membership, expiresAtMs });
		}
		expectEviction({ ...current, nowMs: NaN }, membership);
		expectEviction({ ...current, invite: { ...invite, startsAtMs: NaN } }, membership);
		for (const joinedAtMs of [accepted - 1, now + 1, NaN]) {
			expectEviction(current, { ...membership, joinedAtMs });
		}
	});

	it('rejects old sessions and resets history on rejoining the same channel', () => {
		const rejoined = { ...membership, membershipId: 43, joinedAtMs: now };
		expectEviction(current, rejoined);
		const request = { ...target, membershipId: 43 };
		expect(guestHistoryScope(current, rejoined, request)).toStrictEqual({ ...denied, evict: false });
		expect(guestHistoryScope(current, rejoined, { ...request, sourceAtMs: now }).history).toBe(true);
	});
});
