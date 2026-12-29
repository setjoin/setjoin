import { describe, expect, it } from 'vitest';
import {
	canUseRoomMaterial,
	planBreakoutAssignment,
	planRoomMedia,
	projectRoomPoll,
	type CollaborationAccess,
	type MaterialGrant,
	type RoomMaterial,
	type RoomPoll,
} from './breakoutPollsWhiteboard';

const room = { meetingId: 12, sessionId: 5, breakoutId: 1 } as const;
const seat = { ...room, userId: 41, generation: 7 } as const;
const member: CollaborationAccess = { ...seat, enabled: true, role: 'member', status: 'live' };
const host: CollaborationAccess = { ...member, userId: 99, role: 'host' };
const destination = { ...room, breakoutId: 2, open: true } as const;
const board: RoomMaterial = { ...room, kind: 'whiteboard', materialId: 8 };
const grant: MaterialGrant = {
	...seat, kind: 'whiteboard', materialId: 8, phase: 'live',
	read: true, edit: true, share: true, export: true,
};
const anonymous = {
	...room, pollId: 6, phase: 'published', identity: 'anonymous', audience: 'room', counts: [3, 0, 4],
} as const satisfies RoomPoll;

describe('G15 room assignment and teardown', () => {
	it('lets live hosts direct members from main without granting themselves access', () => {
		const mainHost = { ...host, breakoutId: null };
		const proposal = planBreakoutAssignment(mainHost, member, destination);
		expect(proposal).toEqual({ kind: 'assign', member: seat, breakoutId: 2 });
		if (proposal.kind !== 'assign') throw new Error('Expected a proposed assignment');
		expect(Object.isFrozen(proposal)).toBe(true);
		expect(Object.isFrozen(proposal.member)).toBe(true);
		expect(planRoomMedia(seat, member)).toEqual({ kind: 'stay' });
		expect(projectRoomPoll(mainHost, mainHost, anonymous)).toBeNull();
		expect(planBreakoutAssignment(host, member, { ...room, open: true })).toEqual({ kind: 'unchanged' });
		const cohost = { ...host, role: 'cohost' } as const;
		expect(planBreakoutAssignment(cohost, member, { ...destination, breakoutId: null })).toEqual({
			kind: 'assign', member: seat, breakoutId: null,
		});
	});

	it('rejects unauthorized actors, invalid targets and closed or foreign rooms', () => {
		for (const actor of [
			{ ...host, role: 'member' }, { ...host, status: 'revoked' }, { ...host, enabled: false },
			{ ...host, userId: seat.userId }, { ...host, sessionId: 8 },
		] as const) {
			expect(planBreakoutAssignment(actor, member, destination).kind).toBe('denied');
		}
		for (const target of [
			{ ...member, role: 'guest' }, { ...member, status: 'left' }, { ...member, meetingId: 4 },
		] as const) {
			expect(planBreakoutAssignment(host, target, destination).kind).toBe('denied');
		}
		for (const change of [{ open: false }, { meetingId: 3 }, { sessionId: 6 }, { breakoutId: 0 }]) {
			expect(planBreakoutAssignment(host, member, { ...destination, ...change }).kind).toBe('denied');
		}
	});

	it('requires disconnect before joining and observes a superseding assignment during teardown', () => {
		const moved = { ...member, breakoutId: 2, generation: 8 };
		const leave = planRoomMedia(seat, moved);
		expect(leave).toEqual({
			kind: 'leave', steps: ['detach-listeners', 'clear-whiteboard', 'clear-poll', 'disconnect-media'],
		});
		if (leave.kind !== 'leave') throw new Error('Expected teardown');
		expect(Object.isFrozen(leave.steps)).toBe(true);
		const latest = { ...member, breakoutId: null, generation: 9 };
		expect(planRoomMedia(seat, latest)).toEqual(leave);
		expect(planRoomMedia(null, { ...latest, status: 'revoked' })).toEqual({ kind: 'idle' });
		const join = planRoomMedia(null, latest);
		expect(join).toEqual({ kind: 'join', seat: { ...seat, breakoutId: null, generation: 9 } });
		if (join.kind !== 'join') throw new Error('Expected fresh seat');
		expect(Object.isFrozen(join.seat)).toBe(true);
		expect(planRoomMedia(join.seat, latest)).toEqual({ kind: 'stay' });
	});

	it('defaults off and retires a connection even if the current observation disappears', () => {
		const off: CollaborationAccess = { ...seat, role: 'member', status: 'live' };
		for (const current of [null, off, { ...member, status: 'ended' }, { ...member, status: 'left' }] as const) {
			expect(planRoomMedia(seat, current).kind).toBe('leave');
			expect(planRoomMedia(null, current).kind).toBe('idle');
		}
	});

	it('fences polls and materials on the same changes that retire media', () => {
		const changes: readonly Partial<CollaborationAccess>[] = [
			{ enabled: false }, { status: 'revoked' }, { status: 'left' }, { role: 'guest' },
			{ meetingId: 13 }, { sessionId: 6 }, { breakoutId: 2 }, { userId: 42 }, { generation: 9 },
			{ generation: 0 }, { userId: Number.NaN }, { breakoutId: Number.MAX_SAFE_INTEGER + 1 },
		];
		for (const change of changes) {
			const current = { ...member, ...change };
			expect(planRoomMedia(seat, current).kind).toBe('leave');
			expect(projectRoomPoll(seat, current, anonymous)).toBeNull();
			expect(canUseRoomMaterial(seat, current, board, 'export', grant)).toBe(false);
		}
	});
});

describe('poll publication', () => {
	it('discloses the rules before voting and withholds intermediate results even from hosts', () => {
		const open = { ...anonymous, phase: 'open' } as const;
		expect(projectRoomPoll(seat, member, open)).toEqual({
			pollId: 6, identity: 'anonymous', audience: 'room', phase: 'open',
			canVote: true, canClose: false, canPublish: false, results: null,
		});
		expect(projectRoomPoll(host, host, open)).toMatchObject({ canClose: true, results: null });
		const closed = { ...anonymous, phase: 'closed' } as const;
		expect(projectRoomPoll(host, host, closed)).toMatchObject({
			canVote: false, canClose: false, canPublish: true, results: null,
		});
		expect(projectRoomPoll(seat, member, closed)?.canPublish).toBe(false);
	});

	it('only exposes named voters to the published audience and rejects duplicate votes', () => {
		const voters = [[41, 42], [43]];
		const poll = {
			...room, pollId: 3, identity: 'named', phase: 'published', audience: 'hosts', votersByOption: voters,
		} as const satisfies RoomPoll;
		expect(projectRoomPoll(seat, member, poll)?.results).toBeNull();
		const named = projectRoomPoll(host, host, poll)?.results;
		expect(named).toEqual({ identity: 'named', votersByOption: voters });
		if (named?.identity !== 'named') throw new Error('Expected named results');
		expect(Object.isFrozen(named.votersByOption)).toBe(true);
		expect(Object.isFrozen(named.votersByOption[0])).toBe(true);
		expect(projectRoomPoll(seat, member, { ...poll, audience: 'room' })?.results).toEqual(named);
		voters[1].push(41);
		expect(named.votersByOption).toEqual([[41, 42], [43]]);
		expect(projectRoomPoll(host, host, poll)?.results).toBeNull();
	});

	it('withholds all named results if a voter list is missing', () => {
		const votersByOption = [[41]];
		votersByOption.length = 2;
		const poll = { ...room, pollId: 3, identity: 'named', phase: 'published', audience: 'room', votersByOption } as const;
		expect(projectRoomPoll(seat, member, poll)?.results).toBeNull();
	});

	it('whitelists only fixed-order anonymous counts, including for hosts', () => {
		const counts = [3, 0, 4];
		const extra = { ...anonymous, counts, votersByOption: [[41]], audit: { userId: 41 }, votedAt: '2024-06-15' };
		const view = projectRoomPoll(host, host, extra);
		expect(view).toEqual(projectRoomPoll(seat, member, anonymous));
		counts[0] = 10;
		expect(view).toEqual({
			pollId: 6, identity: 'anonymous', audience: 'room', phase: 'published',
			canVote: false, canClose: false, canPublish: false,
			results: { identity: 'anonymous', counts: [3, 0, 4] },
		});
		if (view?.results?.identity !== 'anonymous') throw new Error('Expected aggregate');
		expect(Object.isFrozen(view)).toBe(true);
		expect(Object.isFrozen(view.results)).toBe(true);
		expect(Object.isFrozen(view.results.counts)).toBe(true);
	});

	it('suppresses the whole distribution for small cells, unanimity and invalid counts', () => {
		for (const counts of [
			[], [0, 0], [8, 0], [1, 8], [4, 2, 4], [-1, 5, 5], [3.5, 3], [3, Infinity], [Number.MAX_SAFE_INTEGER, 3],
		]) {
			expect(projectRoomPoll(host, host, { ...anonymous, counts })?.results).toBeNull();
		}
	});
});

describe('whiteboard and meeting material rights', () => {
	it('separates collaborative editing, host sharing and export', () => {
		expect(canUseRoomMaterial(seat, member, board, 'edit', grant)).toBe(true);
		expect(canUseRoomMaterial(seat, member, board, 'share', grant)).toBe(false);
		const hostGrant = { ...grant, userId: host.userId };
		expect(canUseRoomMaterial(host, host, board, 'share', hostGrant)).toBe(true);
		expect(canUseRoomMaterial(host, host, board, 'share', { ...hostGrant, share: false })).toBe(false);
		expect(canUseRoomMaterial(host, host, board, 'export', null)).toBe(false);
		expect(canUseRoomMaterial(seat, member, board, 'export', grant)).toBe(true);
		expect(canUseRoomMaterial(seat, member, board, 'export', { ...grant, export: false })).toBe(false);
	});

	it('rechecks the reader, assignment and exact resource at export time', () => {
		for (const change of [
			{ read: false }, { userId: 42 }, { generation: 6 }, { materialId: 7 },
			{ kind: 'file' }, { meetingId: 1 }, { sessionId: 2 }, { breakoutId: null },
		] as const) {
			expect(canUseRoomMaterial(seat, member, board, 'export', { ...grant, ...change })).toBe(false);
		}
		expect(canUseRoomMaterial(seat, member, { ...board, breakoutId: 2 }, 'read', grant)).toBe(false);
	});

	it('requires new post-meeting rights for both whiteboards and files', () => {
		const ended = { ...member, status: 'ended' } as const;
		for (const kind of ['whiteboard', 'file'] as const) {
			const material = { ...board, kind };
			const live = { ...grant, kind };
			const reader = { ...live, phase: 'ended' } as const;
			expect(canUseRoomMaterial(seat, ended, material, 'read', live)).toBe(false);
			expect(canUseRoomMaterial(seat, ended, material, 'read', reader)).toBe(true);
			expect(canUseRoomMaterial(seat, ended, material, 'edit', reader)).toBe(false);
			expect(canUseRoomMaterial(seat, ended, material, 'export', reader)).toBe(true);
			expect(canUseRoomMaterial(seat, ended, material, 'export', { ...reader, read: false })).toBe(false);
		}
	});
});
