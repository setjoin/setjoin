import {
	channelHistoryWindow,
	type ChannelHistoryMessage,
	type ChannelHistorySnapshot,
	type ChannelMembershipInterval,
} from '../collab/channelHistoryWindow';

// H06 Stage 0. One synthetic source channel per archive. Original positions
// share the membership ledger's sequence, independent of import order.
interface SourceChannel {
	readonly sourceId: string;
	readonly teamId: number;
	readonly channelId: number;
}

export interface HistoricalMessage extends ChannelHistoryMessage {
	readonly originalAuthorId: number;
	readonly sentAt: string;
	readonly editedAt: string | null;
	readonly deletedAt: string | null;
	readonly body: string | null;
}

interface HistoryBatch extends SourceChannel {
	readonly messages: readonly HistoricalMessage[];
}

/** Admin-only synthetic state. Attachment references carry no read permission. */
export interface ChannelHistoryArchive extends HistoryBatch {
	readonly kind: 'imported-history';
	readonly suppressNotifications: true;
}

export interface ChannelHistoryImportRequest extends HistoryBatch {
	readonly enabled?: boolean;
	readonly channelAdminApproved?: boolean;
	readonly mode: 'preview' | 'restore';
	readonly isolatedTarget?: boolean;
	readonly suppressNotifications?: boolean;
}

const notifications = Object.freeze({ push: 0, email: 0, mention: 0 } as const);
type BlockReason = 'disabled' | 'approval-required' | 'suppression-required'
	| 'isolation-required' | 'invalid-source' | 'message-conflict';

export type ChannelHistoryImportResult = Readonly<{ notifications: typeof notifications }> & (
	| Readonly<{ status: 'blocked'; reason: BlockReason }>
	| Readonly<{ status: 'preview'; wouldCreate: number; duplicates: number }>
	| Readonly<{
			status: 'restored';
			created: number;
			duplicates: number;
			archive: ChannelHistoryArchive;
	  }>
);

function blocked(reason: BlockReason): ChannelHistoryImportResult {
	return Object.freeze({ status: 'blocked', reason, notifications });
}

function sameChannel(a: SourceChannel, b: SourceChannel): boolean {
	return a.sourceId === b.sourceId && a.teamId === b.teamId && a.channelId === b.channelId;
}

function positive(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function validChannel({ sourceId, teamId, channelId }: SourceChannel): boolean {
	return typeof sourceId === 'string' && sourceId.length > 0 && sourceId === sourceId.trim()
		&& positive(teamId) && positive(channelId);
}

// Accept calendar dates and UTC instants without normalizing the source text.
function timestamp(value: string): number {
	if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}(?:T\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?Z)?$/.test(value)) {
		return NaN;
	}
	const time = Date.parse(value);
	return Number.isFinite(time) && new Date(time).toISOString().slice(0, 10) === value.slice(0, 10)
		? time : NaN;
}

function copyMessage(row: HistoricalMessage, channelId: number): HistoricalMessage | null {
	if (!row || row.channelId !== channelId || !positive(row.messageId)
		|| !positive(row.seq) || !positive(row.originalAuthorId)) return null;
	const { messageId, seq, originalAuthorId, sentAt, editedAt, deletedAt, body,
		parentMessageId, quotedMessageId, attachmentIds } = row;
	for (const link of [parentMessageId, quotedMessageId]) {
		if (link !== null && (!positive(link) || link === messageId)) return null;
	}
	const sent = timestamp(sentAt);
	const edited = editedAt === null ? sent : timestamp(editedAt);
	const deleted = deletedAt === null ? edited : timestamp(deletedAt);
	if (!(sent <= edited && edited <= deleted) || !Array.isArray(attachmentIds)
		|| ![...attachmentIds].every(positive) || (deletedAt === null && typeof body !== 'string')) {
		return null;
	}
	// Allowlist historical data. Never replay sender, delivery or mention instructions.
	return Object.freeze({
		channelId, messageId, seq, originalAuthorId, sentAt, editedAt, deletedAt,
		parentMessageId, quotedMessageId,
		body: deletedAt === null ? body : null,
		attachmentIds: Object.freeze(deletedAt === null ? [...new Set<number>(attachmentIds)] : []),
	});
}

/** Replay against the last restored archive. Preview and refusal return no target state. */
export function channelHistoryImportSilent(
	request: ChannelHistoryImportRequest,
	previous?: ChannelHistoryArchive,
): ChannelHistoryImportResult {
	if (request.enabled !== true) return blocked('disabled');
	if (request.channelAdminApproved !== true) return blocked('approval-required');
	if (request.suppressNotifications !== true || (previous && previous.suppressNotifications !== true)) {
		return blocked('suppression-required');
	}
	if (request.mode !== 'preview' && (request.mode !== 'restore' || request.isolatedTarget !== true)) {
		return blocked('isolation-required');
	}
	const { sourceId, teamId, channelId } = request;
	if (!validChannel(request) || !Array.isArray(request.messages)
		|| (previous && (previous.kind !== 'imported-history' || !sameChannel(previous, request)
			|| !Array.isArray(previous.messages)))) {
		return blocked('invalid-source');
	}

	const records = new Map<number, HistoricalMessage>();
	const positions = new Set<number>();
	for (const row of previous?.messages ?? []) {
		const message = copyMessage(row, channelId);
		if (!message || records.has(message.messageId) || positions.has(message.seq)) {
			return blocked('invalid-source');
		}
		records.set(message.messageId, message);
		positions.add(message.seq);
	}
	const initialSize = records.size;
	for (const row of request.messages) {
		const message = copyMessage(row, channelId);
		if (!message) return blocked('invalid-source');
		const existing = records.get(message.messageId);
		// Compare only the fixed fields in copyMessage, including the original position.
		if (existing) {
			if (JSON.stringify(existing) !== JSON.stringify(message)) return blocked('message-conflict');
			continue;
		}
		if (positions.has(message.seq)) return blocked('message-conflict');
		records.set(message.messageId, message);
		positions.add(message.seq);
	}
	const created = records.size - initialSize;
	const duplicates = request.messages.length - created;
	if (request.mode === 'preview') {
		return Object.freeze({ status: 'preview', wouldCreate: created, duplicates, notifications });
	}
	const messages = Object.freeze([...records.values()].sort((a, b) => a.seq - b.seq || a.messageId - b.messageId));
	const archive = Object.freeze({
		kind: 'imported-history', suppressNotifications: true, sourceId, teamId, channelId, messages,
	} as const);
	return Object.freeze({ status: 'restored', created, duplicates, archive, notifications });
}

export interface ChannelHistoryReader extends SourceChannel, ChannelHistorySnapshot {
	readonly intervals: readonly ChannelMembershipInterval[] | null;
	/** Existing permissions for this reader in this channel, checked on every read. */
	readonly sourceReadableAttachmentIds?: readonly number[];
	readonly targetReadableAttachmentIds?: readonly number[];
}

type VisibleMessage = HistoricalMessage & Readonly<{ sourceId: string }>;

/** Only the current membership window can supply content or thread targets. */
export function readImportedChannelHistory(
	archive: ChannelHistoryArchive,
	reader: ChannelHistoryReader,
): readonly VisibleMessage[] {
	if (archive.kind !== 'imported-history' || archive.suppressNotifications !== true
		|| !validChannel(archive) || !sameChannel(archive, reader)) return Object.freeze([]);
	const visible = channelHistoryWindow(reader, reader.intervals, archive.messages);
	const byId = new Map(visible.map((row) => [row.messageId, row]));
	const source = new Set(reader.sourceReadableAttachmentIds);
	const target = new Set(reader.targetReadableAttachmentIds);
	const result: VisibleMessage[] = [];
	for (const original of archive.messages) {
		const row = byId.get(original.messageId);
		if (!row || original.channelId !== reader.channelId) continue;
		result.push(Object.freeze({
			...row,
			sourceId: archive.sourceId,
			originalAuthorId: original.originalAuthorId,
			sentAt: original.sentAt,
			editedAt: original.editedAt,
			deletedAt: original.deletedAt,
			body: original.deletedAt === null ? original.body : null,
			attachmentIds: Object.freeze(original.deletedAt === null
				? row.attachmentIds.filter((id) => source.has(id) && target.has(id)) : []),
		}));
	}
	return Object.freeze(result);
}
