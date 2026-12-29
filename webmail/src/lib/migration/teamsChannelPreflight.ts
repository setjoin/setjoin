import { SvelteSet } from 'svelte/reactivity';

/** H03 Stage 0. IDs and sequence positions belong to a synthetic source inventory. */
export type TeamsChannelKind = 'standard' | 'private' | 'shared';

export interface TeamsMembership {
	readonly userId: number;
	readonly joinedSeq: number;
	/** Exclusive. A rejoin starts a separate interval. */
	readonly leftSeq: number | null;
}

export interface TeamsAttachment {
	readonly fileId: number;
	readonly state: 'available' | 'missing' | 'external';
	/** Null means unknown. An empty list explicitly admits no readers. */
	readonly sourceReaderIds: readonly number[] | null;
	readonly proposedReaderIds: readonly number[] | null;
}

export interface TeamsMessage {
	readonly messageId: number;
	readonly authorId: number | null;
	readonly postedSeq: number;
	readonly editedSeq: number | null;
	readonly deletedSeq: number | null;
	/** Local links resolve only within this channel, including retained tombstones. */
	readonly parentId: number | null;
	readonly quotedId: number | null;
	readonly externalReferenceIds: readonly number[];
	readonly attachments: readonly TeamsAttachment[];
}

export type TeamsHistory =
	| { readonly status: 'unreadable' | 'not-collected' }
	| { readonly status: 'partial' | 'complete'; readonly messages: readonly TeamsMessage[] };

export interface TeamsChannel {
	readonly channelId: number;
	readonly kind: TeamsChannelKind;
	/** Effective channel roster, including past membership. Never infer it from another channel. */
	readonly memberships: readonly TeamsMembership[] | null;
	/** Independent controlled inventory, including replies and deletions. */
	readonly sourceMessageIds: readonly number[] | null;
	readonly history: TeamsHistory;
	/** Synthetic estimates and budgets allocated to this channel only. */
	readonly estimatedBytes: number | null;
	readonly availableBytes: number | null;
	readonly requestsPerMinute: number | null;
	readonly requestLimitPerMinute: number | null;
}

export interface TeamsPreflightInput {
	readonly teamId: number;
	readonly channels: readonly TeamsChannel[];
}

type Finding =
	| 'ambiguous-channel' | 'unknown-channel-kind' | 'membership-unconfirmed' | 'history-incomplete'
	| 'invalid-message' | 'author-unconfirmed' | 'unresolved-thread' | 'unresolved-quote'
	| 'external-reference' | 'missing-attachment' | 'unknown-attachment-state'
	| 'readers-unconfirmed' | 'reader-expansion'
	| 'capacity-risk' | 'rate-risk';

function positive(value: number): boolean {
	return Number.isSafeInteger(value) && value > 0;
}

function uniqueIds(ids: readonly number[]): boolean {
	return Array.isArray(ids) && [...ids].every(positive) && new SvelteSet(ids).size === ids.length;
}

function budget(estimate: number | null, limit: number | null) {
	const valid = estimate !== null && limit !== null
		&& Number.isSafeInteger(estimate) && estimate >= 0
		&& Number.isSafeInteger(limit) && limit >= 0;
	return Object.freeze({
		estimate,
		limit,
		status: !valid ? 'unknown' : estimate > limit ? 'exceeded' : 'within-limit',
	} as const);
}

function reviewAttachment(file: TeamsAttachment) {
	const { fileId, state: rawState, sourceReaderIds, proposedReaderIds } = file;
	const state = rawState === 'available' || rawState === 'missing' || rawState === 'external'
		? rawState : 'unknown';
	const findings: Finding[] = [];
	if (state === 'unknown') findings.push('unknown-attachment-state');
	if (state === 'external') findings.push('external-reference');
	if (state === 'missing' || !positive(fileId)) findings.push('missing-attachment');
	if (!sourceReaderIds || !proposedReaderIds
		|| !uniqueIds(sourceReaderIds) || !uniqueIds(proposedReaderIds)) {
		findings.push('readers-unconfirmed');
	} else {
		const source = new Set(sourceReaderIds);
		if (proposedReaderIds.some((id) => !source.has(id))) findings.push('reader-expansion');
	}
	// Preserve the original restriction for review. A proposed audience is never a grant.
	return Object.freeze({
		fileId,
		state,
		sourceReaderIds: sourceReaderIds && Object.freeze([...sourceReaderIds]),
		findings: Object.freeze(findings),
	} as const);
}

function reviewMemberships(memberships: readonly TeamsMembership[] | null) {
	if (!memberships) return null;
	const byUser = new Map<number, TeamsMembership[]>();
	for (const interval of memberships) {
		const { userId, joinedSeq, leftSeq } = interval;
		if (!positive(userId) || !positive(joinedSeq)
			|| (leftSeq !== null && (!positive(leftSeq) || leftSeq <= joinedSeq))) return null;
		const periods = byUser.get(userId) ?? [];
		periods.push(interval);
		byUser.set(userId, periods);
	}
	for (const periods of byUser.values()) {
		periods.sort((a, b) => a.joinedSeq - b.joinedSeq);
		let end = 0;
		for (const period of periods) {
			if (period.joinedSeq < end) return null;
			end = period.leftSeq ?? Infinity;
		}
	}
	return byUser;
}

function reviewMessage(
	row: TeamsMessage,
	index: ReadonlyMap<number, TeamsMessage | null>,
	byUser: ReadonlyMap<number, readonly TeamsMembership[]> | null,
) {
	const { messageId, authorId, postedSeq, editedSeq, deletedSeq, parentId, quotedId } = row;
	const findings = new Set<Finding>();
	const validPost = positive(postedSeq);
	if (!index.get(messageId) || !validPost
		|| (editedSeq !== null && (!positive(editedSeq) || editedSeq < postedSeq))
		|| (deletedSeq !== null && (!positive(deletedSeq) || deletedSeq < (editedSeq ?? postedSeq)))) {
		findings.add('invalid-message');
	}
	const periods = authorId === null ? undefined : byUser?.get(authorId);
	if (!validPost || !periods?.some(({ joinedSeq, leftSeq }) =>
		joinedSeq <= postedSeq && (leftSeq === null || postedSeq < leftSeq))) {
		findings.add('author-unconfirmed');
	}
	const postedEarlier = (target: TeamsMessage) =>
		validPost && positive(target.postedSeq) && target.postedSeq < postedSeq;
	if (parentId !== null) {
		const parent = index.get(parentId);
		if (!parent || parent.parentId !== null || !postedEarlier(parent)) {
			findings.add('unresolved-thread');
		}
	}
	if (quotedId !== null) {
		const quote = index.get(quotedId);
		if (!quote || !postedEarlier(quote)) findings.add('unresolved-quote');
	}
	if (row.externalReferenceIds.length > 0) findings.add('external-reference');
	const attachments = row.attachments.map(reviewAttachment);
	for (const file of attachments) {
		for (const finding of file.findings) findings.add(finding);
	}
	return Object.freeze({
		messageId, authorId, postedSeq, editedSeq, deletedSeq, parentId, quotedId,
		externalReferenceIds: Object.freeze([...row.externalReferenceIds]),
		attachments: Object.freeze(attachments),
		findings: Object.freeze([...findings]),
	});
}

function reviewChannel(channel: TeamsChannel, ambiguous: boolean) {
	const { channelId, kind: rawKind, memberships, history, sourceMessageIds } = channel;
	const kind = rawKind === 'standard' || rawKind === 'private' || rawKind === 'shared'
		? rawKind : 'unknown';
	const findings = new Set<Finding>();
	if (ambiguous) findings.add('ambiguous-channel');
	if (kind === 'unknown') findings.add('unknown-channel-kind');
	const byUser = reviewMemberships(memberships);
	if (!byUser) findings.add('membership-unconfirmed');

	const rows = history.status === 'complete' || history.status === 'partial' ? history.messages : [];
	const index = new Map<number, TeamsMessage | null>();
	for (const row of rows) {
		const id = row.messageId;
		index.set(id, positive(id) && !index.has(id) ? row : null);
	}
	const confirmed = !ambiguous && kind !== 'unknown'
		&& history.status === 'complete' && sourceMessageIds !== null
		&& uniqueIds(sourceMessageIds) && sourceMessageIds.length === rows.length
		&& sourceMessageIds.every((id) => index.get(id));
	if (!confirmed) findings.add('history-incomplete');
	const historyStatus = history.status !== 'complete' ? history.status
		: !confirmed ? 'partial' : rows.length === 0 ? 'confirmed-empty' : 'complete';

	const messages = rows.map((row) => reviewMessage(row, index, byUser));
	for (const message of messages) {
		for (const finding of message.findings) findings.add(finding);
	}

	const capacityBytes = budget(channel.estimatedBytes, channel.availableBytes);
	const requestsPerMinute = budget(channel.requestsPerMinute, channel.requestLimitPerMinute);
	if (capacityBytes.status !== 'within-limit') findings.add('capacity-risk');
	if (requestsPerMinute.status !== 'within-limit') findings.add('rate-risk');
	return Object.freeze({
		channelId,
		kind,
		memberships: memberships && Object.freeze(memberships.map(({ userId, joinedSeq, leftSeq }) =>
			Object.freeze({ userId, joinedSeq, leftSeq }))),
		sourceMessageIds: sourceMessageIds && Object.freeze([...sourceMessageIds]),
		historyStatus,
		messageCount: confirmed ? rows.length : null,
		messages: Object.freeze(messages),
		capacityBytes,
		requestsPerMinute,
		findings: Object.freeze([...findings]),
		disposition: findings.size ? 'retain-at-source' : 'inventory-only',
	} as const);
}

/** Owner review metadata only. No account mapping, content replay or permission changes. */
export function teamsChannelPreflight({ teamId, channels }: TeamsPreflightInput) {
	const validTeam = positive(teamId);
	const seen = new Set<number>();
	const duplicates = new Set<number>();
	for (const { channelId } of channels) {
		if (seen.has(channelId)) duplicates.add(channelId);
		seen.add(channelId);
	}
	const reports = channels.map((channel) => reviewChannel(channel,
		!validTeam || !positive(channel.channelId) || duplicates.has(channel.channelId)));
	const group = (kind: TeamsChannelKind | 'unknown') =>
		Object.freeze(reports.filter((row) => row.kind === kind));
	return Object.freeze({
		teamId,
		blocked: !validTeam || reports.some((row) => row.disposition === 'retain-at-source'),
		standard: group('standard'),
		private: group('private'),
		shared: group('shared'),
		unknown: group('unknown'),
		liveScan: 'pending',
		comparison: 'pending',
		targetWrites: false,
		canSendAsAuthor: false,
		readOnlyDestination: 'approval-required',
	} as const);
}
