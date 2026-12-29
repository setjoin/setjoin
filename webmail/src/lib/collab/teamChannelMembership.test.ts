import { describe, expect, it } from 'vitest';
import { modelTeamMembership, type MembershipChange } from './teamChannelMembership';

const owner = 1;
const invited = 2;
const ordinary = 3;
const outside = 4;
const initial = [
	{ kind: 'create-standard', actorId: owner, channelId: 10, discoverable: true },
	{ kind: 'add-member', actorId: owner, userId: invited },
	{ kind: 'create-private', actorId: owner, channelId: 20 },
	{ kind: 'grant-private', actorId: owner, channelId: 20, userId: invited },
	{ kind: 'add-member', actorId: owner, userId: ordinary },
	{ kind: 'create-standard', actorId: owner, channelId: 30 },
] as const satisfies readonly MembershipChange[];

function replay(viewerId: number, ...steps: readonly MembershipChange[]) {
	return modelTeamMembership({
		enabled: true,
		creatorId: owner,
		changes: [...initial, ...steps],
	}, viewerId);
}

function view(viewerId: number, ...steps: readonly MembershipChange[]) {
	const result = replay(viewerId, ...steps);
	if (result.kind !== 'ready') throw new Error(result.kind);
	return result;
}

const remove = { kind: 'remove-member', actorId: owner, userId: invited } as const;
const readmit = { kind: 'add-member', actorId: owner, userId: invited } as const;
const regrant = { kind: 'grant-private', actorId: owner, channelId: 20, userId: invited } as const;
const handoff = { kind: 'transfer-team', actorId: owner, userId: ordinary } as const;
const privateHandoff = {
	kind: 'transfer-private', actorId: owner, channelId: 20, userId: invited,
} as const;

describe('G05 synthetic team membership', () => {
	it('defaults off and returns no membership details while disabled', () => {
		const scenario = { creatorId: owner, changes: initial };
		for (const input of [scenario, { ...scenario, enabled: false }]) {
			const result = modelTeamMembership(input, owner);
			expect(result).toEqual({ kind: 'disabled' });
			expect(Object.isFrozen(result)).toBe(true);
		}
	});

	it('derives both standard rosters from the team and requires a separate private grant', () => {
		for (const [id, role, ids] of [
			[owner, 'owner', [10, 20, 30]],
			[invited, 'member', [10, 20, 30]],
			[ordinary, 'member', [10, 30]],
		] as const) {
			const result = view(id);
			expect(result.teamRole).toBe(role);
			expect(result.channels).toEqual(ids.map(channelId => ({
				channelId,
				kind: channelId === 20 ? 'private' : 'standard',
				role,
				history: 'authorized-retained',
				canReadAttachments: false,
			})));
		}
	});

	it('shows only public metadata to a nonmember, with no hint of private channels', () => {
		expect(view(outside)).toEqual({
			kind: 'ready',
			teamRole: null,
			channels: [{
				channelId: 10, kind: 'standard', role: null, history: 'none', canReadAttachments: false,
			}],
		});
		expect(view(outside, { kind: 'create-private', actorId: owner, channelId: 40 }))
			.toEqual(view(outside));
	});

	it('rejects self-admission, out-of-scope grants and attempts to override a standard roster', () => {
		const denied: readonly MembershipChange[] = [
			{ kind: 'add-member', actorId: outside, userId: outside },
			{ kind: 'add-member', actorId: ordinary, userId: outside },
			{ kind: 'create-private', actorId: ordinary, channelId: 40 },
			{ kind: 'grant-private', actorId: ordinary, channelId: 20, userId: ordinary },
			{ kind: 'grant-private', actorId: invited, channelId: 20, userId: ordinary },
			{ kind: 'grant-private', actorId: owner, channelId: 20, userId: outside },
			{ kind: 'revoke-private', actorId: owner, channelId: 10, userId: invited },
			{ kind: 'remove-member', actorId: invited, userId: ordinary },
			{ kind: 'transfer-team', actorId: invited, userId: ordinary },
		];
		for (const step of denied) {
			expect(replay(step.actorId, step)).toEqual({ kind: 'blocked' });
		}
	});

	it('drops every private grant on reassignment but preserves standard membership', () => {
		const result = view(invited,
			{ kind: 'create-private', actorId: owner, channelId: 40 },
			{ ...regrant, channelId: 40 },
			{ kind: 'reassign-member', actorId: owner, userId: invited },
		);
		expect(result.teamRole).toBe('member');
		expect(result.channels.map(channel => channel.channelId)).toEqual([10, 30]);
	});

	it('revokes private access independently and limits a new grant to the current join', () => {
		const revoke = { ...regrant, kind: 'revoke-private' } as const;
		expect(view(invited, revoke).channels.map(channel => channel.channelId)).toEqual([10, 30]);
		expect(view(invited, revoke, regrant).channels.map(channel => channel.history))
			.toEqual(['authorized-retained', 'current-join-only', 'authorized-retained']);
	});

	it('removes all access and never resurrects a prior private grant on team re-entry', () => {
		expect(view(invited, remove)).toEqual({ kind: 'ready', teamRole: 'removed', channels: [] });
		expect(replay(owner, remove, regrant)).toEqual({ kind: 'blocked' });
		expect(replay(owner, remove, privateHandoff)).toEqual({ kind: 'blocked' });
		expect(replay(owner, remove, { ...handoff, userId: invited })).toEqual({ kind: 'blocked' });
		const rejoined = view(invited, remove, readmit);
		expect(rejoined.channels.map(channel => channel.channelId)).toEqual([10, 30]);
		expect(rejoined.channels.map(channel => channel.history))
			.toEqual(['current-join-only', 'current-join-only']);
		expect(view(invited, remove, readmit, regrant, privateHandoff).channels[1])
			.toMatchObject({ channelId: 20, role: 'owner', history: 'current-join-only' });
	});

	it('separates team ownership from private ownership and retires former owner powers', () => {
		const next = view(ordinary, handoff);
		expect(next.teamRole).toBe('owner');
		expect(next.channels.map(channel => [channel.channelId, channel.role]))
			.toEqual([[10, 'owner'], [30, 'owner']]);
		expect(view(owner, handoff).channels.map(channel => channel.role))
			.toEqual(['member', 'owner', 'member']);
		expect(replay(owner, handoff, remove)).toEqual({ kind: 'blocked' });
		expect(replay(ordinary, handoff, { ...regrant, actorId: ordinary, userId: ordinary }))
			.toEqual({ kind: 'blocked' });
		expect(replay(owner, privateHandoff, { ...regrant, userId: ordinary }))
			.toEqual({ kind: 'blocked' });
		const retire = { kind: 'remove-member', actorId: ordinary, userId: owner } as const;
		expect(replay(ordinary, handoff, retire)).toEqual({ kind: 'blocked' });
		expect(view(owner, handoff, privateHandoff, retire).teamRole).toBe('removed');
		expect(view(invited, handoff, privateHandoff, retire).channels[1].role).toBe('owner');
	});

	it('requires a distinct active successor in the affected roster before the owner can leave', () => {
		expect(replay(owner, { ...remove, userId: owner })).toEqual({ kind: 'blocked' });
		expect(replay(owner, { ...handoff, userId: owner })).toEqual({ kind: 'blocked' });
		expect(replay(owner, { ...handoff, userId: outside })).toEqual({ kind: 'blocked' });
		expect(replay(owner, { ...privateHandoff, userId: ordinary })).toEqual({ kind: 'blocked' });
		expect(replay(owner, { ...regrant, kind: 'revoke-private', userId: owner }))
			.toEqual({ kind: 'blocked' });
		expect(replay(owner, privateHandoff, { ...remove, kind: 'reassign-member' }))
			.toEqual({ kind: 'blocked' });
	});

	it('rejects invalid identities and duplicate channel IDs without returning partial state', () => {
		for (const id of [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
			expect(replay(id)).toEqual({ kind: 'blocked' });
			expect(replay(owner, { ...readmit, userId: id })).toEqual({ kind: 'blocked' });
		}
		const result = replay(owner, { kind: 'create-standard', actorId: owner, channelId: 20 });
		expect(result).toEqual({ kind: 'blocked' });
		expect(Object.isFrozen(result)).toBe(true);
	});

	it('blocks an incomplete replay after a private grant without publishing the partial roster', () => {
		const changes: MembershipChange[] = [...initial];
		changes.length += 1;
		expect(modelTeamMembership({ enabled: true, creatorId: owner, changes }, invited))
			.toStrictEqual({ kind: 'blocked' });
	});

	it('freezes the entire projection and isolates independent replays', () => {
		const result = view(invited);
		expect(Object.isFrozen(result)).toBe(true);
		expect(Object.isFrozen(result.channels)).toBe(true);
		for (const channel of result.channels) expect(Object.isFrozen(channel)).toBe(true);
		expect(view(invited, remove).channels).toEqual([]);
		expect(view(invited)).toEqual(result);
	});
});
