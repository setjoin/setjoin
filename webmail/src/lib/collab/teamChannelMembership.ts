// G05 static design. Replay one synthetic team's complete timeline from creation.
// IDs stand for internal users. No session, entitlement or live content is consulted.
import { SvelteMap } from 'svelte/reactivity';

export type MembershipChange = { readonly actorId: number } & (
	| { readonly kind: 'create-standard'; readonly channelId: number; readonly discoverable?: boolean }
	| { readonly kind: 'create-private'; readonly channelId: number }
	| {
			readonly kind: 'add-member' | 'remove-member' | 'reassign-member' | 'transfer-team';
			readonly userId: number;
	  }
	| {
			readonly kind: 'grant-private' | 'revoke-private' | 'transfer-private';
			readonly channelId: number;
			readonly userId: number;
	  }
);

export interface TeamScenario {
	readonly enabled?: boolean;
	readonly creatorId: number;
	readonly changes: readonly MembershipChange[];
}

type Role = 'owner' | 'member';
type History = 'authorized-retained' | 'current-join-only';

export interface ChannelView {
	readonly channelId: number;
	readonly kind: 'standard' | 'private';
	readonly role: Role | null;
	readonly history: History | 'none';
	readonly canReadAttachments: false;
}

export type MembershipView =
	| { readonly kind: 'disabled' | 'blocked' }
	| {
			readonly kind: 'ready';
			readonly teamRole: Role | 'removed' | null;
			readonly channels: readonly ChannelView[];
	  };

// These maps live only inside one replay. A removed seat remembers prior admission
// without carrying forward a role or a private grant.
type Seat = { readonly role: Role; readonly history: History } | 'removed';
type Roster = Map<number, Seat>;
type Channel =
	| { readonly kind: 'standard'; readonly discoverable: boolean }
	| { readonly kind: 'private'; readonly roster: Roster };

function validId(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function newRoster(ownerId: number): Roster {
	return new SvelteMap<number, Seat>([[ownerId, { role: 'owner', history: 'authorized-retained' }]]);
}

function active(roster: Roster, userId: number) {
	const seat = roster.get(userId);
	return seat === 'removed' ? undefined : seat;
}

function admit(roster: Roster, userId: number): boolean {
	if (active(roster, userId)) return false;
	const history = roster.has(userId) ? 'current-join-only' : 'authorized-retained';
	roster.set(userId, { role: 'member', history });
	return true;
}

function transfer(roster: Roster, actorId: number, userId: number): boolean {
	const owner = active(roster, actorId);
	const successor = active(roster, userId);
	if (owner?.role !== 'owner' || successor?.role !== 'member') return false;
	roster.set(actorId, { ...owner, role: 'member' });
	roster.set(userId, { ...successor, role: 'owner' });
	return true;
}

function applyChange(team: Roster, channels: Map<number, Channel>, change: MembershipChange): boolean {
	const { actorId } = change;
	const actor = active(team, actorId);
	if (!actor) return false;

	switch (change.kind) {
		case 'grant-private':
		case 'revoke-private':
		case 'transfer-private': {
			const channel = channels.get(change.channelId);
			if (channel?.kind !== 'private' || !active(team, change.userId)) return false;
			const { roster } = channel;
			if (active(roster, actorId)?.role !== 'owner') return false;
			if (change.kind === 'grant-private') return admit(roster, change.userId);
			if (change.kind === 'transfer-private') return transfer(roster, actorId, change.userId);
			if (active(roster, change.userId)?.role !== 'member') return false;
			roster.set(change.userId, 'removed');
			return true;
		}
	}

	if (actor.role !== 'owner') return false;
	switch (change.kind) {
		case 'create-standard':
		case 'create-private':
			if (!validId(change.channelId) || channels.has(change.channelId)) return false;
			channels.set(change.channelId, change.kind === 'create-standard'
				? { kind: 'standard', discoverable: change.discoverable === true }
				: { kind: 'private', roster: newRoster(actorId) });
			return true;
		case 'add-member':
			return validId(change.userId) && admit(team, change.userId);
		case 'transfer-team':
			return transfer(team, actorId, change.userId);
		case 'remove-member':
		case 'reassign-member': {
			const { userId } = change;
			if (active(team, userId)?.role !== 'member') return false;
			// A job change keeps team membership but drops all prior private grants.
			// Require an explicit handoff before either operation can orphan a channel.
			for (const channel of channels.values()) {
				if (channel.kind !== 'private') continue;
				const seat = active(channel.roster, userId);
				if (seat?.role === 'owner') return false;
				if (seat) channel.roster.set(userId, 'removed');
			}
			if (change.kind === 'remove-member') team.set(userId, 'removed');
			return true;
		}
		default:
			return false;
	}
}

/** Reject the entire scenario on a denied step. Never publish an intermediate roster. */
export function modelTeamMembership(scenario: TeamScenario, viewerId: number): MembershipView {
	if (scenario.enabled !== true) return Object.freeze({ kind: 'disabled' });
	const blocked = Object.freeze({ kind: 'blocked' } as const);
	if (!validId(scenario.creatorId) || !validId(viewerId)) return blocked;

	const team = newRoster(scenario.creatorId);
	const channels = new SvelteMap<number, Channel>();
	for (const change of scenario.changes) {
		if (!change || !applyChange(team, channels, change)) return blocked;
	}

	const member = active(team, viewerId);
	const removed = team.get(viewerId) === 'removed';
	const visible: ChannelView[] = [];
	for (const [channelId, channel] of channels) {
		const seat = channel.kind === 'standard' ? member : active(channel.roster, viewerId);
		if (removed || (!seat && (channel.kind === 'private' || !channel.discoverable))) continue;
		visible.push(Object.freeze({
			channelId,
			kind: channel.kind,
			role: seat?.role ?? null,
			history: seat?.history ?? 'none',
			canReadAttachments: false,
		}));
	}
	return Object.freeze({
		kind: 'ready',
		teamRole: removed ? 'removed' : member?.role ?? null,
		channels: Object.freeze(visible),
	});
}
