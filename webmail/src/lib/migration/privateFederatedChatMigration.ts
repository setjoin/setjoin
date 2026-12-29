// H12 Stage 0. One synthetic conversation snapshot, with no message bodies or file data.
type Identity = Readonly<{ organizationId: number; userId: number }>;

type Participant = Identity & Readonly<{
	confirmed: boolean;
	authorized: boolean;
	/** An existing principal in the isolated target. Null means no mapping. */
	existingTargetId: number | null;
	/** Null after exit. Rejoining replaces the previous admission sequence. */
	currentJoinSeq: number | null;
}>;

type SourceRecord = Readonly<{
	approved: boolean;
	readers: readonly Identity[];
}>;

type Message = SourceRecord & Readonly<{
	chatId: number;
	messageId: number;
	sentSeq: number;
	attachments: readonly (SourceRecord & Readonly<{ attachmentId: number }>)[];
}>;

export type PrivateChatMigrationSnapshot = Readonly<{
	chatId: number;
	kind: 'dm' | 'group_dm' | 'channel';
	homeOrganizationId: number;
	throughSeq: number;
	privateChatApproved?: boolean;
	/** Separate approval for this exact set of organizations and participants. */
	federationApproved?: boolean;
	sourceReadOnlyApproved?: boolean;
	participants: readonly Participant[];
	messages: readonly Message[];
}>;

type HistoryItem = Readonly<{ messageId: number; attachmentIds: readonly number[] }>;
type ReviewedParticipant = Identity & Readonly<{
	targetId: number;
	currentJoinSeq: number | null;
	history: HistoryItem[];
}>;

type RosterIssue = 'invalid-roster'
	| 'participant-unconfirmed' | 'participant-unauthorized' | 'federation-off'
	| 'unmapped-external' | 'unmapped-internal' | 'ambiguous-mapping';
type StopReason = RosterIssue | 'channel' | 'private-approval-required'
	| 'invalid-history' | 'excluded-records';

const effects = Object.freeze({ targetWrites: 0, shadowMembers: 0, newMessages: 0 } as const);

function positive(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

const isArray: (value: unknown) => value is readonly unknown[] = Array.isArray;

function validReaders(record: SourceRecord): boolean {
	return isArray(record.readers) && [...record.readers].every(reader =>
		reader && positive(reader.organizationId) && positive(reader.userId));
}

function sourceKey({ organizationId, userId }: Identity): string {
	return `${organizationId}:${userId}`;
}

function reviewRoster(snapshot: PrivateChatMigrationSnapshot): RosterIssue | readonly ReviewedParticipant[] {
	const { kind, participants, homeOrganizationId, chatId, throughSeq } = snapshot;
	if (!positive(homeOrganizationId) || !positive(chatId) || !positive(throughSeq)
		|| (kind !== 'dm' && kind !== 'group_dm') || !isArray(participants)
		|| (kind === 'dm' ? participants.length !== 2 : participants.length < 3)
		|| ![...participants].every(Boolean)
		|| !participants.some((p) => p.organizationId === homeOrganizationId)) return 'invalid-roster';

	const sources = new Set<string>();
	const targets = new Set<number>();
	const reviewed: ReviewedParticipant[] = [];
	for (const participant of participants) {
		const { organizationId, userId, existingTargetId, currentJoinSeq } = participant;
		if (!positive(organizationId) || !positive(userId) || sources.has(sourceKey(participant))
			|| (currentJoinSeq !== null && (!positive(currentJoinSeq) || currentJoinSeq > throughSeq))) {
			return 'invalid-roster';
		}
		if (participant.confirmed !== true) return 'participant-unconfirmed';
		if (participant.authorized !== true) return 'participant-unauthorized';
		const external = organizationId !== homeOrganizationId;
		if (external && snapshot.federationApproved !== true) return 'federation-off';
		if (existingTargetId === null || !positive(existingTargetId)) {
			return external ? 'unmapped-external' : 'unmapped-internal';
		}
		if (targets.has(existingTargetId)) return 'ambiguous-mapping';
		sources.add(sourceKey(participant));
		targets.add(existingTargetId);
		reviewed.push({ organizationId, userId, targetId: existingTargetId, currentJoinSeq, history: [] });
	}
	return reviewed;
}

function canRead(record: SourceRecord, participant: Identity): boolean {
	return record.approved === true && record.readers.some((reader) =>
		reader.organizationId === participant.organizationId && reader.userId === participant.userId);
}

/** Operator review only. Even a complete preview grants no live access. */
export function previewPrivateFederatedChatMigration(snapshot: PrivateChatMigrationSnapshot) {
	function stop(reason: StopReason) {
		const integrityFailure = reason === 'invalid-roster' || reason === 'invalid-history';
		const disposition: 'out-of-scope' | 'source-read-only' | 'blocked' = reason === 'channel'
			? 'out-of-scope'
			: !integrityFailure && snapshot.sourceReadOnlyApproved === true ? 'source-read-only' : 'blocked';
		return Object.freeze({ disposition, reason, participants: Object.freeze([]), effects });
	}

	if (snapshot.kind === 'channel') return stop('channel');
	if (snapshot.privateChatApproved !== true) return stop('private-approval-required');
	const roster = reviewRoster(snapshot);
	if (typeof roster === 'string') return stop(roster);
	if (!isArray(snapshot.messages)) return stop('invalid-history');

	const seen = new Set<number>();
	let excludedMessages = 0;
	let excludedAttachments = 0;
	for (const message of snapshot.messages) {
		if (!message || !validReaders(message)) return stop('invalid-history');
		const { messageId, sentSeq, attachments } = message;
		if (message.chatId !== snapshot.chatId || !positive(messageId) || seen.has(messageId)
			|| !positive(sentSeq) || sentSeq > snapshot.throughSeq
			|| !isArray(attachments)
			|| [...attachments].some((file) => !file || !positive(file.attachmentId) || !validReaders(file))
			|| new Set(attachments.map((file) => file.attachmentId)).size !== attachments.length) {
			return stop('invalid-history');
		}
		seen.add(messageId);
		let visible = false;
		const visibleFiles = new Set<number>();
		for (const participant of roster) {
			const { currentJoinSeq, history } = participant;
			if (currentJoinSeq === null || sentSeq < currentJoinSeq
				|| !canRead(message, participant)) continue;

			visible = true;
			const attachmentIds = attachments.filter((file) => canRead(file, participant))
				.map((file) => file.attachmentId);
			for (const id of attachmentIds) visibleFiles.add(id);
			history.push(Object.freeze({ messageId, attachmentIds: Object.freeze(attachmentIds) }));
		}
		if (!visible) excludedMessages++;
		excludedAttachments += attachments.length - visibleFiles.size;
	}

	const partial = excludedMessages > 0 || excludedAttachments > 0;
	if (partial && (snapshot.sourceReadOnlyApproved !== true || excludedMessages === seen.size)) {
		return stop('excluded-records');
	}
	const participants = roster.map(({ organizationId, userId, targetId, history }) => Object.freeze({
		organizationId, userId, targetId, history: Object.freeze(history),
	}));
	return Object.freeze({
		disposition: partial ? 'partial' as const : 'preview' as const,
		reason: partial ? 'excluded-records' as const : 'ready' as const,
		excludedMessages, excludedAttachments, participants: Object.freeze(participants), effects,
	});
}
