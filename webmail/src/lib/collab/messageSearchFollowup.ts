// G12 Stage 0. Synthetic observations only. The server owns access and writes.
import { SvelteMap } from 'svelte/reactivity';
import type { ChatMessage, ChatSearchFilters } from '../chat/api';

interface Viewer {
	readonly userId: number;
	readonly sessionGeneration: number;
}

export interface ChannelAccess {
	readonly channelId: number;
	/** Changes on every rejoin, even if the history policy is unchanged. */
	readonly membershipGeneration: number;
	readonly canRead: boolean;
	readonly canPin: boolean;
	readonly historyFloorSeq: number | null;
	readonly joinedAtMs: number;
}

export interface MessageAccess extends Viewer {
	readonly channels: readonly ChannelAccess[];
}

export interface MessageReference extends Viewer {
	readonly channelId: number;
	readonly membershipGeneration: number;
	readonly messageId: number;
	readonly seq: number;
}

export interface SearchMessage extends Readonly<Pick<ChatMessage,
	'messageId' | 'channelId' | 'seq' | 'authorId' | 'parentMessageId' | 'body' | 'deletedAt'
>> {
	readonly membershipGeneration: number;
	readonly createdAtMs: number;
	readonly readable: boolean;
	readonly spamQuarantined: boolean;
	readonly quotedMessageId: number | null;
	readonly hasAttachment: boolean;
	readonly pinned: boolean;
	/** Personal observations belong exclusively to the snapshot viewer. */
	readonly flagged: boolean;
	readonly notified: boolean;
}

export interface MessageSnapshot extends Viewer {
	readonly messages: readonly SearchMessage[];
}

export interface MessageQuery extends Readonly<ChatSearchFilters> {
	readonly keyword: string;
}

interface MessageLocation {
	readonly target: MessageReference;
	readonly replyTo: MessageReference | null;
	readonly quote: MessageReference | null;
}

export interface MessageHit extends MessageLocation {
	readonly snippet: readonly { readonly text: string; readonly highlighted: boolean }[];
}

interface VisibleMessage {
	readonly row: SearchMessage;
	readonly target: MessageReference;
	readonly canPin: boolean;
}

function positive(id: number): boolean {
	return Number.isSafeInteger(id) && id > 0;
}

function sameViewer(a: Viewer, b: Viewer): boolean {
	return a.userId === b.userId && a.sessionGeneration === b.sessionGeneration;
}

function readable(row: SearchMessage, channel: ChannelAccess): boolean {
	const floor = channel.historyFloorSeq;
	return channel.canRead === true && row.readable === true &&
		positive(row.membershipGeneration) && row.membershipGeneration === channel.membershipGeneration &&
		positive(row.channelId) && positive(row.messageId) && positive(row.seq) &&
		row.deletedAt === null && row.spamQuarantined === false &&
		(floor === null || (Number.isSafeInteger(floor) && floor >= 0 && row.seq > floor &&
			Number.isSafeInteger(channel.joinedAtMs) && Number.isSafeInteger(row.createdAtMs) &&
			row.createdAtMs >= channel.joinedAtMs));
}

function visibleMessages(access: MessageAccess | null, snapshot: MessageSnapshot) {
	const visible = new SvelteMap<number, VisibleMessage>();
	if (!access || !positive(access.userId) || !Number.isSafeInteger(access.sessionGeneration) ||
		access.sessionGeneration < 0 || !sameViewer(access, snapshot)) return visible;

	const channels = new SvelteMap<number, ChannelAccess | null>();
	for (const channel of access.channels) {
		if (!channel) return visible;
		channels.set(channel.channelId, channels.has(channel.channelId) ? null : channel);
	}

	// Search keys by global ID, while a Chat jump uses (channelId, seq).
	// Both must be unique among admitted rows before inspecting a body.
	const candidates = new SvelteMap<number, SearchMessage | null>();
	const positions = new SvelteMap<string, number>();
	for (const row of snapshot.messages) {
		if (!row) return visible;
		const channel = channels.get(row.channelId);
		if (!channel || !readable(row, channel)) continue;
		const position = `${row.channelId}:${row.seq}`;
		const previous = positions.get(position);
		if (previous !== undefined) candidates.set(previous, null);
		positions.set(position, row.messageId);
		candidates.set(row.messageId, previous !== undefined || candidates.has(row.messageId) ? null : row);
	}

	// Process parents before replies, independently of search scope and input order.
	const rows = [...candidates.values()].filter((row): row is SearchMessage => row !== null);
	for (const row of rows.sort((a, b) => a.seq - b.seq)) {
		if (row.parentMessageId !== null) {
			const parent = visible.get(row.parentMessageId);
			if (!parent || parent.row.channelId !== row.channelId || parent.row.seq >= row.seq) continue;
		}
		const { channelId, membershipGeneration, messageId, seq } = row;
		const target = Object.freeze({
			userId: access.userId, sessionGeneration: access.sessionGeneration,
			channelId, membershipGeneration, messageId, seq,
		});
		visible.set(messageId, { row, target, canPin: channels.get(channelId)?.canPin === true });
	}
	return visible;
}

function resolve(visible: ReadonlyMap<number, VisibleMessage>, ref: MessageReference) {
	const current = visible.get(ref.messageId);
	if (!current || !sameViewer(current.target, ref) || current.target.channelId !== ref.channelId ||
		current.target.membershipGeneration !== ref.membershipGeneration || current.target.seq !== ref.seq) return null;
	return current;
}

function location(visible: ReadonlyMap<number, VisibleMessage>, message: VisibleMessage): MessageLocation {
	const { row, target } = message;
	const quote = row.quotedMessageId === null ? null : visible.get(row.quotedMessageId);
	return Object.freeze({
		target,
		replyTo: row.parentMessageId === null ? null : visible.get(row.parentMessageId)?.target ?? null,
		quote: quote && quote.row.channelId === row.channelId && quote.row.seq < row.seq ? quote.target : null,
	});
}

function snippet(body: string, pattern: RegExp) {
	const first = pattern.exec(body);
	if (!first) return null;
	const end = first.index + first[0].length;
	// Keep the first match whole and avoid splitting surrogate pairs at either edge.
	const left = body.slice(Math.max(0, first.index - 48), first.index).replace(/^[\uDC00-\uDFFF]/, '');
	const right = body.slice(end, end + 48).replace(/[\uD800-\uDBFF]$/, '');
	const parts = (left + first[0] + right).split(pattern);
	return Object.freeze(parts.map((text, index) => Object.freeze({
		text, highlighted: index % 2 === 1,
	})).filter(part => part.text.length > 0));
}

/** Replace the entire view on refresh. Selection from every entry point is rechecked. */
export function projectMessageFollowup(
	access: MessageAccess | null,
	snapshot: MessageSnapshot,
	query: MessageQuery,
	selection: MessageReference | null = null,
) {
	const visible = visibleMessages(access, snapshot);
	const messages = [...visible.values()].sort((a, b) => b.row.messageId - a.row.messageId);
	const selected = selection && resolve(visible, selection);
	const keyword = query.keyword.trim();
	const escaped = keyword.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	const pattern = keyword ? new RegExp(`(${escaped})`, 'iu') : null;
	const hits: MessageHit[] = [];
	const flags: MessageReference[] = [];
	const pins: MessageReference[] = [];
	const notifications: MessageReference[] = [];
	for (const message of messages) {
		const { row, target } = message;
		if (row.flagged === true) flags.push(target);
		if (row.pinned === true) pins.push(target);
		if (row.notified === true) notifications.push(target);
		if (!pattern || (query.in !== undefined && query.in !== row.channelId) ||
			(query.from !== undefined && query.from !== row.authorId) ||
			(query.before !== undefined && (!positive(query.before) || row.messageId >= query.before)) ||
			(query.has !== undefined && (query.has !== 'attachment' || row.hasAttachment !== true))) continue;
		const parts = snippet(row.body, pattern);
		if (parts) hits.push(Object.freeze({ ...location(visible, message), snippet: parts }));
	}
	return Object.freeze({
		total: hits.length, hits: Object.freeze(hits),
		flags: Object.freeze(flags), pins: Object.freeze(pins), notifications: Object.freeze(notifications),
		selected: selected ? location(visible, selected) : null,
	});
}

/** A proposed change only. Both setting and removing a mark require current access. */
export function planMessageMark(
	access: MessageAccess | null,
	snapshot: MessageSnapshot,
	ref: MessageReference,
	kind: 'flag' | 'pin',
	active: boolean,
) {
	const current = resolve(visibleMessages(access, snapshot), ref);
	if (!current) return null;
	const { target } = current;
	if (kind === 'flag') return Object.freeze({ kind, ownerId: target.userId, target, active });
	if (kind === 'pin' && current.canPin) return Object.freeze({ kind, channelId: target.channelId, target, active });
	return null;
}
