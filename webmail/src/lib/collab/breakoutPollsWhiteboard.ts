// G15 Stage 0. Synthetic observations only. A server would have to recheck
// each operation and enforce eviction, publication and export atomically.
import { SvelteSet } from 'svelte/reactivity';
import type { MeetingRole } from '../meet/api';

export interface RoomScope {
	readonly meetingId: number;
	/** One occurrence of the meeting. null breakoutId denotes its main room. */
	readonly sessionId: number;
	readonly breakoutId: number | null;
}

export interface RoomSeat extends RoomScope {
	readonly userId: number;
	/** Replaced on access changes, including reassignment back to the same room. */
	readonly generation: number;
}

/** Fresh actor-specific observation, independent of the seat captured by a client. */
export interface CollaborationAccess extends RoomSeat {
	readonly enabled?: boolean;
	readonly role: MeetingRole;
	readonly status: 'live' | 'left' | 'revoked' | 'ended';
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function sameSession(a: RoomScope, b: RoomScope): boolean {
	return a.meetingId === b.meetingId && a.sessionId === b.sessionId;
}

function sameRoom(a: RoomScope, b: RoomScope): boolean {
	return sameSession(a, b) && a.breakoutId === b.breakoutId;
}

function sameSeat(a: RoomSeat, b: RoomSeat): boolean {
	return sameRoom(a, b) && a.userId === b.userId && a.generation === b.generation;
}

function isHost(access: CollaborationAccess): boolean {
	return access.role === 'host' || access.role === 'cohost';
}

function admitted(access: CollaborationAccess): boolean {
	return access.enabled === true && (isHost(access) || access.role === 'member')
		&& positive(access.meetingId) && positive(access.sessionId)
		&& (access.breakoutId === null || positive(access.breakoutId))
		&& positive(access.userId) && positive(access.generation);
}

function capture({ meetingId, sessionId, breakoutId, userId, generation }: RoomSeat): RoomSeat {
	return Object.freeze({ meetingId, sessionId, breakoutId, userId, generation });
}

/** Hosts can direct members across rooms. This proposal never grants room access. */
export function planBreakoutAssignment(
	host: CollaborationAccess,
	member: CollaborationAccess,
	destination: RoomScope & { readonly open: boolean },
) {
	if (!admitted(host) || host.status !== 'live' || !isHost(host)
		|| !admitted(member) || member.status !== 'live' || member.role !== 'member'
		|| host.userId === member.userId || !sameSession(host, member)
		|| !sameSession(host, destination) || destination.open !== true
		|| (destination.breakoutId !== null && !positive(destination.breakoutId))) {
		return Object.freeze({ kind: 'denied' as const });
	}
	if (sameRoom(member, destination)) return Object.freeze({ kind: 'unchanged' as const });
	return Object.freeze({ kind: 'assign' as const, member: capture(member), breakoutId: destination.breakoutId });
}

/** Keep passing the old seat until disconnect completes. Only a new observation
 * after teardown can yield a join, including when a move is superseded. */
export function planRoomMedia(connected: RoomSeat | null, current: CollaborationAccess | null) {
	const live = current && current.status === 'live' && admitted(current) ? current : null;
	if (connected) {
		if (live && sameSeat(connected, live)) return Object.freeze({ kind: 'stay' as const });
		return Object.freeze({
			kind: 'leave' as const,
			steps: Object.freeze(['detach-listeners', 'clear-whiteboard', 'clear-poll', 'disconnect-media'] as const),
		});
	}
	if (!live) return Object.freeze({ kind: 'idle' as const });
	return Object.freeze({ kind: 'join' as const, seat: capture(live) });
}

/** Single choice, in fixed option order. The anonymous branch accepts only
 * one final aggregate from a trusted tally, never a chat voter list. */
export type RoomPoll = RoomScope & {
	readonly pollId: number;
	readonly audience: 'hosts' | 'room';
} & (
	| { readonly phase: 'open' | 'closed'; readonly identity: 'anonymous' | 'named' }
	| { readonly phase: 'published'; readonly identity: 'anonymous'; readonly counts: readonly number[] }
	| { readonly phase: 'published'; readonly identity: 'named'; readonly votersByOption: readonly (readonly number[])[] }
);

// Synthetic suppression rule. Hide the entire distribution if a small cell
// or unanimity would identify a choice. Do not emit partial totals or deltas.
const minimumCellSize = 3;

function publishedResults(poll: RoomPoll) {
	if (poll.phase !== 'published') return null;
	if (poll.identity === 'anonymous') {
		if (!Array.isArray(poll.counts)) return null;
		const counts = [...poll.counts];
		let total = 0;
		let populated = 0;
		for (const count of counts) {
			if (!Number.isSafeInteger(count) || count < 0 || (count > 0 && count < minimumCellSize)) return null;
			if (count > 0) populated++;
			total += count;
		}
		if (populated < 2 || !Number.isSafeInteger(total)) return null;
		return Object.freeze({ identity: 'anonymous' as const, counts: Object.freeze(counts) });
	}
	if (poll.identity !== 'named' || !Array.isArray(poll.votersByOption) || poll.votersByOption.length < 2) return null;
	const seen = new SvelteSet<number>();
	const options: (readonly number[])[] = [];
	for (const ids of poll.votersByOption) {
		if (!Array.isArray(ids)) return null;
		for (const id of ids) {
			if (!positive(id) || seen.has(id)) return null;
			seen.add(id);
		}
		options.push(Object.freeze([...ids]));
	}
	return Object.freeze({ identity: 'named' as const, votersByOption: Object.freeze(options) });
}

export function projectRoomPoll(seat: RoomSeat, current: CollaborationAccess, poll: RoomPoll) {
	if (!admitted(current) || current.status !== 'live' || !sameSeat(seat, current)
		|| !sameRoom(current, poll) || !positive(poll.pollId)
		|| (poll.identity !== 'anonymous' && poll.identity !== 'named')
		|| (poll.audience !== 'room' && poll.audience !== 'hosts')
		|| (poll.phase !== 'open' && poll.phase !== 'closed' && poll.phase !== 'published')) return null;
	const host = isHost(current);
	return Object.freeze({
		pollId: poll.pollId,
		identity: poll.identity,
		audience: poll.audience,
		phase: poll.phase,
		canVote: poll.phase === 'open',
		canClose: host && poll.phase === 'open',
		canPublish: host && poll.phase === 'closed',
		results: poll.audience === 'room' || host ? publishedResults(poll) : null,
	});
}

export interface RoomMaterial extends RoomScope {
	readonly kind: 'whiteboard' | 'file';
	readonly materialId: number;
}

/** A fresh decision for one reader, resource and meeting phase. */
export interface MaterialGrant extends RoomSeat {
	readonly kind: RoomMaterial['kind'];
	readonly materialId: number;
	readonly phase: 'live' | 'ended';
	readonly read: boolean;
	readonly edit: boolean;
	readonly share: boolean;
	readonly export: boolean;
}

/** Repeat at use time, including export completion. Ending the meeting retires
 * live grants. An explicit post-meeting reader can only read or export. */
export function canUseRoomMaterial(
	seat: RoomSeat,
	current: CollaborationAccess,
	material: RoomMaterial,
	action: 'read' | 'edit' | 'share' | 'export',
	grant: MaterialGrant | null,
): boolean {
	if (!admitted(current) || (current.status !== 'live' && current.status !== 'ended')
		|| !sameSeat(seat, current) || !sameRoom(current, material)
		|| !grant || !sameSeat(current, grant) || grant.phase !== current.status
		|| !positive(material.materialId) || material.materialId !== grant.materialId
		|| (material.kind !== 'whiteboard' && material.kind !== 'file')
		|| material.kind !== grant.kind || grant.read !== true) return false;
	if (action === 'read') return true;
	if (action === 'export') return grant.export === true;
	if (current.status !== 'live' || material.kind !== 'whiteboard') return false;
	if (action === 'edit') return grant.edit === true;
	return action === 'share' && isHost(current) && grant.share === true;
}
