// G07 Stage 0. Synthetic snapshots stand in for fresh, authoritative observations.
// Each transition returns a new model. Only project() exposes message content.
import { SvelteMap, SvelteSet } from 'svelte/reactivity';

type Conversation = Readonly<{
	organizationId: number;
	channelId: number;
	kind: 'dm' | 'group_dm';
}>;

type Participant = Readonly<{
	userId: number;
	displayName: string;
	organizationId: number;
	external: boolean;
	removed: boolean;
	/** Changes on every re-entry, even if the same user ID returns. */
	joinedVersion: number;
}>;

export type ChatSnapshot = Conversation & Readonly<{
	actorId: number;
	access: 'active' | 'revoked';
	federated: boolean;
	membershipVersion: number;
	participants: readonly Participant[];
}>;

type Member = Pick<Participant, 'userId' | 'displayName' | 'joinedVersion'>;
type Audience = Conversation & Readonly<{
	actorId: number;
	membershipVersion: number;
	members: readonly Member[];
}>;

type Target = Readonly<{ messageId: number; expectedRevision: number }>;
type Operation =
	| Readonly<{ kind: 'send'; body: string }>
	| (Target & Readonly<{ kind: 'edit'; body: string }>)
	| (Target & Readonly<{ kind: 'delete' }>);

export type ChatCommand = Operation & Readonly<{ requestId: string; audience: Audience }>;

type Receipt = Readonly<{
	outcome: 'sent' | 'edited' | 'deleted';
	messageId: number;
	revision: number;
}>;

type Result =
	| Readonly<{ status: 'halted' | 'review-required' | 'invalid' | 'offline'
		| 'key-conflict' | 'unavailable' | 'stale' }>
	| Readonly<{
			status: 'applied' | 'duplicate';
			receipt: Receipt;
			recipientIds: readonly number[];
			chat: DirectGroupChat;
	  }>;

const hidden = Object.freeze({ link: null, summary: null, subscription: 'halted' } as const);
type Projection = typeof hidden | Readonly<{
	link: Readonly<{ messageId: number; authorId: number; revision: number; body: string }>;
	summary: string;
	subscription: 'active';
}>;

export interface DirectGroupChat {
	readonly submit: (current: ChatSnapshot, command: ChatCommand, connection: 'online' | 'offline') => Result;
	readonly project: (current: ChatSnapshot, messageId: number) => Projection;
}

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

/** Review the whole active roster, including self. Names are labels, IDs select recipients. */
export function reviewChatAudience(current: ChatSnapshot): Audience | null {
	const { organizationId, channelId, kind, actorId, membershipVersion, participants } = current;
	if (current.access !== 'active' || current.federated !== false || !positive(organizationId)
		|| !positive(channelId) || !positive(actorId) || !positive(membershipVersion)
		|| !Array.isArray(participants) || (kind !== 'dm' && kind !== 'group_dm')
		|| (kind === 'dm' ? participants.length !== 2 : participants.length < 3)) return null;

	const seen = new SvelteSet<number>();
	const members: Member[] = [];
	for (const row of participants) {
		if (!row || row.organizationId !== organizationId || row.external !== false || row.removed !== false
			|| !positive(row.userId) || seen.has(row.userId) || !positive(row.joinedVersion)
			|| row.joinedVersion > membershipVersion || typeof row.displayName !== 'string'
			|| !row.displayName.trim()) return null;
		const { userId, displayName, joinedVersion } = row;
		seen.add(userId);
		members.push(Object.freeze({ userId, displayName, joinedVersion }));
	}
	if (!seen.has(actorId)) return null;
	members.sort((a, b) => a.userId - b.userId);
	return Object.freeze({
		organizationId, channelId, kind, actorId, membershipVersion, members: Object.freeze(members),
	});
}

function sameConversation(a: Conversation, b: Conversation): boolean {
	return a.organizationId === b.organizationId && a.channelId === b.channelId && a.kind === b.kind;
}

function sameAudience(a: Audience, b: Audience): boolean {
	return !!b && sameConversation(a, b) && a.actorId === b.actorId && a.membershipVersion === b.membershipVersion
		&& a.members.length === b.members?.length && a.members.every((member, index) => {
			const other = b.members[index];
			return member.userId === other?.userId && member.joinedVersion === other.joinedVersion
				&& member.displayName === other.displayName;
		});
}

type Message = Readonly<{
	messageId: number;
	revision: number;
	original: Audience;
	body: string | null;
}>;

type Entry = Readonly<{ command: ChatCommand; receipt: Receipt }>;

function sameOperation(a: Operation, b: Operation): boolean {
	if (a.kind === 'send' || b.kind === 'send') {
		return a.kind === 'send' && b.kind === 'send' && a.body === b.body;
	}
	return a.messageId === b.messageId && a.expectedRevision === b.expectedRevision
		&& ((a.kind === 'delete' && b.kind === 'delete')
			|| (a.kind === 'edit' && b.kind === 'edit' && a.body === b.body));
}

/** A new join never inherits earlier messages, including edits to them. */
function participates(original: Audience, member: Member): boolean {
	return original.members.some((m) => m.userId === member.userId && m.joinedVersion === member.joinedVersion);
}

export function createDirectGroupChat(scope: Conversation): DirectGroupChat {
	const { organizationId, channelId, kind } = scope;
	return model(Object.freeze({ organizationId, channelId, kind }), [], []);
}

function model(scope: Conversation, messages: readonly Message[], history: readonly Entry[]): DirectGroupChat {
	function inspect(current: ChatSnapshot): Audience | null {
		if (!sameConversation(scope, current)) return null;
		const last = history.at(-1)?.command.audience;
		if (last && current.membershipVersion < last.membershipVersion) return null;
		const audience = reviewChatAudience(current);
		if (!last || !audience) return audience;
		// A newer snapshot cannot backdate a join or restore a superseded one.
		if (audience.membershipVersion === last.membershipVersion && audience.members.length !== last.members.length) {
			return null;
		}
		const priorJoins = new SvelteMap(last.members.map(m => [m.userId, m.joinedVersion] as const));
		for (const member of audience.members) {
			if (member.joinedVersion <= last.membershipVersion
				&& priorJoins.get(member.userId) !== member.joinedVersion) return null;
		}
		return audience;
	}

	function visibleMessage(audience: Audience, messageId: number) {
		const message = messages[messageId - 1];
		if (!message || message.messageId !== messageId || message.body === null) return null;
		const actor = audience.members.find((member) => member.userId === audience.actorId);
		if (!actor || !participates(message.original, actor)) return null;
		return { ...message, body: message.body };
	}

	function project(current: ChatSnapshot, messageId: number): Projection {
		const audience = inspect(current);
		const message = audience && visibleMessage(audience, messageId);
		if (!message) return hidden;
		const { revision, body, original } = message;
		const link = Object.freeze({ messageId, authorId: original.actorId, revision, body });
		return Object.freeze({ link, summary: body.split('\n', 1)[0], subscription: 'active' });
	}

	const submit: DirectGroupChat['submit'] = (current, command, connection) => {
		const audience = inspect(current);
		if (!audience) return Object.freeze({ status: 'halted' });
		if (!sameAudience(audience, command.audience)) return Object.freeze({ status: 'review-required' });
		const { actorId } = audience;
		const { requestId, kind } = command;
		if (typeof requestId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(requestId)
			|| (kind !== 'send' && kind !== 'edit' && kind !== 'delete')
			|| (kind !== 'delete' && (typeof command.body !== 'string' || !command.body.trim()))
			|| (kind !== 'send' && (!positive(command.messageId) || !positive(command.expectedRevision)))) {
			return Object.freeze({ status: 'invalid' });
		}
		// Offline callers keep their original command and resubmit against a fresh snapshot.
		if (connection !== 'online') return Object.freeze({ status: 'offline' });
		const prior = history.find((entry) =>
			entry.command.audience.actorId === actorId && entry.command.requestId === requestId);
		if (prior) {
			if (!sameAudience(audience, prior.command.audience) || !sameOperation(command, prior.command)) {
				return Object.freeze({ status: 'key-conflict' });
			}
			return Object.freeze({
				status: 'duplicate', receipt: prior.receipt, recipientIds: Object.freeze([]), chat,
			});
		}

		let message: Message;
		if (kind === 'send') {
			message = { messageId: messages.length + 1, revision: 1, original: audience, body: command.body };
		} else {
			const target = visibleMessage(audience, command.messageId);
			if (!target || target.original.actorId !== actorId) {
				return Object.freeze({ status: 'unavailable' });
			}
			if (target.revision !== command.expectedRevision) return Object.freeze({ status: 'stale' });
			message = { ...target, revision: target.revision + 1, body: kind === 'delete' ? null : command.body };
		}
		const receipt: Receipt = Object.freeze({
			outcome: kind === 'send' ? 'sent' : kind === 'edit' ? 'edited' : 'deleted',
			messageId: message.messageId, revision: message.revision,
		});
		const entry = { command: Object.freeze({ ...command, audience }), receipt };
		const next = [...messages];
		next[message.messageId - 1] = Object.freeze(message);
		const recipientIds = audience.members
			.filter((member) => member.userId !== actorId && participates(message.original, member))
			.map((member) => member.userId);
		return Object.freeze({
			status: 'applied', receipt, recipientIds: Object.freeze(recipientIds),
			chat: model(scope, next, [...history, entry]),
		});
	};
	const chat: DirectGroupChat = Object.freeze({ submit, project });
	return chat;
}
