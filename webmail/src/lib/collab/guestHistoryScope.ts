// G17 Stage 0. Synthetic observations only. Re-evaluate with fresh server facts
// for each operation, including reconnects. A result is never a reusable grant.
import type { GuestInviteState } from '../admin/guests';

interface GuestBinding {
	readonly tenantId: number;
	readonly teamId: number;
	readonly guestUserId: number;
	readonly inviteId: string;
}

export interface GuestInvite extends GuestBinding {
	readonly state: GuestInviteState;
	readonly startsAtMs: number;
	readonly expiresAtMs: number;
	readonly acceptedAtMs: number | null;
	readonly channelIds: readonly number[];
}

/** Current account and invitation for this team, resolved independently of the offer. */
export interface GuestContext extends GuestBinding {
	readonly nowMs: number;
	readonly accountMatches: number;
	readonly account: 'invited' | 'active' | 'disabled' | 'expired' | 'member';
	readonly invite: GuestInvite | null;
}

export interface GuestMembership extends GuestBinding {
	readonly channelId: number;
	/** Each rejoin requires a fresh ID and join time. */
	readonly membershipId: number;
	readonly state: 'active' | 'left' | 'revoked';
	readonly joinedAtMs: number;
	readonly expiresAtMs: number;
}

/** One resolved channel and the membership generation used by the caller. */
export interface GuestTarget {
	readonly tenantId: number;
	readonly teamId: number;
	readonly channelId: number;
	readonly visibility: 'guest-eligible' | 'internal';
	readonly membershipId: number;
	/** Original message time for history, attachments, hits and replay. Null for live sessions only. */
	readonly sourceAtMs: number | null;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function sameBinding(a: GuestBinding, b: GuestBinding): boolean {
	return a.tenantId === b.tenantId && a.teamId === b.teamId
		&& a.guestUserId === b.guestUserId && a.inviteId === b.inviteId;
}

/** Acceptance alone conveys no channel access. Never return the offered channel list. */
export function guestInviteStatus(current: GuestContext): 'can-accept' | 'accepted' | 'denied' {
	const { invite, nowMs } = current;
	if (!invite || current.accountMatches !== 1 || !positive(current.tenantId) || !positive(current.teamId)
		|| !positive(current.guestUserId) || typeof current.inviteId !== 'string'
		|| !/^[1-9][0-9]*$/.test(current.inviteId) || !sameBinding(current, invite)
		|| !positive(nowMs) || !positive(invite.startsAtMs) || !positive(invite.expiresAtMs)
		|| nowMs < invite.startsAtMs || nowMs >= invite.expiresAtMs
		|| !Array.isArray(invite.channelIds) || invite.channelIds.length === 0) {
		return 'denied';
	}
	for (const id of invite.channelIds) {
		if (!positive(id)) return 'denied';
	}
	if (invite.state === 'pending' && invite.acceptedAtMs === null && current.account === 'invited') {
		return 'can-accept';
	}
	const accepted = invite.acceptedAtMs;
	return invite.state === 'accepted' && current.account === 'active'
		&& accepted !== null && positive(accepted) && accepted >= invite.startsAtMs && accepted <= nowMs
		? 'accepted' : 'denied';
}

// The same response covers unknown, internal and inaccessible channels.
const evicted = Object.freeze({
	evict: true,
	history: false,
	files: false,
	search: false,
	realtime: false,
	meetings: false,
});

/** Scope eligibility only. Independent file and meeting permissions still apply. */
export function guestHistoryScope(
	current: GuestContext,
	membership: GuestMembership | null,
	target: GuestTarget,
) {
	const { invite, nowMs } = current;
	if (!invite || guestInviteStatus(current) !== 'accepted' || invite.acceptedAtMs === null
		|| !membership || membership.state !== 'active' || !sameBinding(current, membership)
		|| target.tenantId !== current.tenantId || target.teamId !== current.teamId
		|| target.visibility !== 'guest-eligible' || !invite.channelIds.includes(target.channelId)
		|| target.channelId !== membership.channelId || !positive(membership.membershipId)
		|| target.membershipId !== membership.membershipId
		|| !positive(membership.joinedAtMs) || membership.joinedAtMs < invite.acceptedAtMs
		|| membership.joinedAtMs > nowMs || !positive(membership.expiresAtMs)
		|| nowMs >= membership.expiresAtMs) {
		return evicted;
	}

	const { sourceAtMs } = target;
	const visible = sourceAtMs !== null && positive(sourceAtMs)
		&& sourceAtMs >= membership.joinedAtMs && sourceAtMs <= nowMs;
	return Object.freeze({
		evict: false,
		history: visible,
		files: visible,
		search: visible,
		realtime: sourceAtMs === null || visible,
		meetings: sourceAtMs === null,
	});
}
