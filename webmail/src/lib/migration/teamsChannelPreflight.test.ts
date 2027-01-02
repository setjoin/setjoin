import { describe, expect, it } from 'vitest';
import {
	teamsChannelPreflight,
	type TeamsAttachment,
	type TeamsChannel,
	type TeamsMessage,
} from './teamsChannelPreflight';

const invalidIds = [0, -1, 1.5, Number.NaN, Number.MAX_SAFE_INTEGER + 1] as const;
const member = { userId: 7, joinedSeq: 10, leftSeq: null } as const;
const file: TeamsAttachment = {
	fileId: 40,
	state: 'available',
	sourceReaderIds: [7],
	proposedReaderIds: [7],
};

function message(messageId: number, changes: Partial<TeamsMessage> = {}): TeamsMessage {
	return {
		messageId,
		authorId: 7,
		postedSeq: 10,
		editedSeq: null,
		deletedSeq: null,
		parentId: null,
		quotedId: null,
		externalReferenceIds: [],
		attachments: [],
		...changes,
	};
}

function channel(messages: readonly TeamsMessage[], changes: Partial<TeamsChannel> = {}): TeamsChannel {
	return {
		channelId: 1,
		kind: 'standard',
		memberships: [member],
		sourceMessageIds: messages.map((row) => row.messageId),
		history: { status: 'complete', messages },
		estimatedBytes: 100,
		availableBytes: 100,
		requestsPerMinute: 5,
		requestLimitPerMinute: 5,
		...changes,
	};
}

function standard(input: TeamsChannel) {
	const [result] = teamsChannelPreflight({ teamId: 3, channels: [input] }).standard;
	if (!result) throw new Error('Expected a standard channel');
	return result;
}

function expectFrozen(value: unknown): void {
	if (value === null || typeof value !== 'object') return;
	expect(Object.isFrozen(value)).toBe(true);
	for (const child of Object.values(value)) expectFrozen(child);
}

describe('Teams channel preflight (#1046)', () => {
	it('keeps channel rosters and references local and never enables live operations', () => {
		const reply = message(2, { postedSeq: 12, parentId: 1, quotedId: 1 });
		const report = teamsChannelPreflight({
			teamId: 3,
			channels: [
				channel([message(1)]),
				channel([reply], { channelId: 2, kind: 'private', memberships: [{ ...member, userId: 8 }] }),
				channel([], { channelId: 3, kind: 'shared', memberships: null }),
			],
		});
		expect(report).toMatchObject({
			teamId: 3,
			liveScan: 'pending',
			comparison: 'pending',
			targetWrites: false,
			canSendAsAuthor: false,
			readOnlyDestination: 'approval-required',
			standard: [{ channelId: 1, disposition: 'inventory-only', findings: [] }],
			private: [{
				channelId: 2,
				disposition: 'retain-at-source',
				findings: ['author-unconfirmed', 'unresolved-thread', 'unresolved-quote'],
			}],
			shared: [{ channelId: 3, disposition: 'retain-at-source', findings: ['membership-unconfirmed'] }],
		});
	});

	it('requires a complete capture and a matching independent inventory to confirm zero', () => {
		const cases = [
			channel([], { history: { status: 'unreadable' } }),
			channel([], { history: { status: 'not-collected' } }),
			channel([], { history: { status: 'partial', messages: [] } }),
			channel([], { sourceMessageIds: null }),
			channel([], { sourceMessageIds: [9] }),
			channel([]),
		];
		expect(cases.map(standard).map(({ historyStatus, messageCount, disposition }) =>
			[historyStatus, messageCount, disposition])).toEqual([
			['unreadable', null, 'retain-at-source'],
			['not-collected', null, 'retain-at-source'],
			['partial', null, 'retain-at-source'],
			['partial', null, 'retain-at-source'],
			['partial', null, 'retain-at-source'],
			['confirmed-empty', 0, 'inventory-only'],
		]);
	});

	it('retains partial evidence without substituting visible counts or matching by count alone', () => {
		for (const input of [
			channel([message(1)], { sourceMessageIds: [2] }),
			channel([message(1)], { history: { status: 'partial', messages: [message(1)] } }),
			channel([message(1), message(1)], { sourceMessageIds: [1, 2] }),
			channel([message(1), message(2)], { sourceMessageIds: [1, 1] }),
		]) {
			const result = standard(input);
			expect(result.historyStatus).toBe('partial');
			expect(result.messageCount).toBeNull();
			expect(result.messages.length).toBeGreaterThan(0);
			expect(result.findings).toContain('history-incomplete');
			expect(result.disposition).toBe('retain-at-source');
		}
	});

	it('requires an actual ID at every inventory and attachment reader position', () => {
		const missing = Array<number>(1);
		expect(standard(channel([message(1)], { sourceMessageIds: missing }))).toMatchObject({
			historyStatus: 'partial', messageCount: null, disposition: 'retain-at-source',
			findings: ['history-incomplete'],
		});
		for (const patch of [{ sourceReaderIds: missing }, { proposedReaderIds: missing }]) {
			const row = message(1, { attachments: [{ ...file, ...patch }] });
			expect(standard(channel([row]))).toMatchObject({
				disposition: 'retain-at-source', findings: ['readers-unconfirmed'],
			});
		}
	});

	it('validates the team even when there are no channels', () => {
		const empty = teamsChannelPreflight({ teamId: 3, channels: [] });
		expect(empty).toMatchObject({ blocked: false, standard: [], private: [], shared: [], unknown: [] });
		expectFrozen(empty);
		for (const teamId of invalidIds) {
			expect(teamsChannelPreflight({ teamId, channels: [] }).blocked).toBe(true);
			expect(teamsChannelPreflight({ teamId, channels: [channel([])] })).toMatchObject({
				blocked: true,
				standard: [{
					disposition: 'retain-at-source', historyStatus: 'partial', messageCount: null,
					findings: ['ambiguous-channel', 'history-incomplete'],
				}],
			});
		}
	});

	it('blocks invalid channel IDs while preserving valid channel reports', () => {
		for (const channelId of invalidIds) {
			const report = teamsChannelPreflight({
				teamId: 3, channels: [channel([], { channelId }), channel([])],
			});
			expect(report.blocked).toBe(true);
			expect(report.standard).toMatchObject([
				{
					channelId, disposition: 'retain-at-source', historyStatus: 'partial', messageCount: null,
					findings: ['ambiguous-channel', 'history-incomplete'],
				},
				{ channelId: 1, disposition: 'inventory-only', findings: [] },
			]);
		}
	});

	it('keeps an unrecognized runtime kind visible and blocked outside the known groups', () => {
		const input = channel([], { channelId: 2 });
		Reflect.set(input, 'kind', 'future-kind');
		const report = teamsChannelPreflight({ teamId: 3, channels: [channel([]), input] });
		expect(report).toMatchObject({
			blocked: true,
			standard: [{ channelId: 1, disposition: 'inventory-only' }],
			private: [],
			shared: [],
			unknown: [{
				channelId: 2, kind: 'unknown', disposition: 'retain-at-source',
				historyStatus: 'partial', messageCount: null,
				findings: ['unknown-channel-kind', 'history-incomplete'],
			}],
		});
		expectFrozen(report);
	});

	it('rejects ambiguous channel identities even across different channel kinds', () => {
		const result = teamsChannelPreflight({
			teamId: 3,
			channels: [channel([]), channel([], { kind: 'shared' })],
		});
		for (const row of [...result.standard, ...result.shared]) {
			expect(row.findings).toContain('ambiguous-channel');
			expect(row.messageCount).toBeNull();
		}
	});

	it('reconciles out-of-order replies, edits, deletions and files against original authorship', () => {
		const root = message(1, { editedSeq: 11, deletedSeq: 15, attachments: [file] });
		const reply = message(2, { postedSeq: 12, quotedId: 1, parentId: 1 });
		const result = standard(channel([reply, root], {
			sourceMessageIds: [1, 2],
			memberships: [{ ...member, leftSeq: 14 }, { ...member, userId: 8 }],
		}));
		expect(result).toMatchObject({
			historyStatus: 'complete',
			messageCount: 2,
			findings: [],
			messages: [
				{ messageId: 2, quotedId: 1, parentId: 1 },
				{ messageId: 1, authorId: 7, editedSeq: 11, deletedSeq: 15,
					attachments: [{ fileId: 40, sourceReaderIds: [7] }] },
			],
		});
	});

	it('requires valid posting positions on both ends of threads and quotes', () => {
		for (const postedSeq of [Number.NaN, 10.5]) {
			const result = standard(channel([
				message(1),
				message(2, { postedSeq, parentId: 1, quotedId: 1 }),
				message(3, { postedSeq }),
				message(4, { postedSeq: 12, parentId: 3, quotedId: 3 }),
			]));
			expect(result.messages.map((row) => row.findings)).toEqual([
				[],
				['invalid-message', 'author-unconfirmed', 'unresolved-thread', 'unresolved-quote'],
				['invalid-message', 'author-unconfirmed'],
				['unresolved-thread', 'unresolved-quote'],
			]);
			expect(result.disposition).toBe('retain-at-source');
		}
	});

	it('checks the posting position against each membership including exit and rejoin boundaries', () => {
		const rows = [9, 10, 20, 29, 30].map((postedSeq) => message(postedSeq, { postedSeq }));
		const result = standard(channel(rows, {
			memberships: [{ ...member, joinedSeq: 30 }, { ...member, leftSeq: 20 }],
		}));
		expect(result.messages.map((row) => row.findings)).toEqual([
			['author-unconfirmed'], [], ['author-unconfirmed'], ['author-unconfirmed'], [],
		]);
		expect(result.disposition).toBe('retain-at-source');
	});

	it('flags overlapping membership, unknown authors, edits after deletion and self-links', () => {
		const result = standard(channel([
			message(1, { authorId: null, editedSeq: 15, deletedSeq: 14, parentId: 1, quotedId: 1 }),
		], { memberships: [member, { ...member, joinedSeq: 16 }] }));
		expect(result.findings).toEqual([
			'membership-unconfirmed', 'invalid-message', 'author-unconfirmed',
			'unresolved-thread', 'unresolved-quote',
		]);
	});

	it('preserves source reader restrictions and locates external, missing and unverified files', () => {
		const result = standard(channel([message(1, {
			externalReferenceIds: [88],
			attachments: [
				{ ...file, proposedReaderIds: [7, 8] },
				{ ...file, fileId: 41, state: 'missing' },
				{ ...file, fileId: 42, state: 'external' },
				{ ...file, fileId: 43, sourceReaderIds: null },
				{ ...file, fileId: 44, sourceReaderIds: [] },
				{ ...file, fileId: 45, proposedReaderIds: [] },
			],
		})]));
		expect(result.messages).toMatchObject([{
			externalReferenceIds: [88],
			attachments: [
				{ sourceReaderIds: [7], findings: ['reader-expansion'] },
				{ findings: ['missing-attachment'] },
				{ findings: ['external-reference'] },
				{ sourceReaderIds: null, findings: ['readers-unconfirmed'] },
				{ sourceReaderIds: [], findings: ['reader-expansion'] },
				{ sourceReaderIds: [7], findings: [] },
			],
		}]);
		expect(result.disposition).toBe('retain-at-source');
		expect(result.findings).toEqual([
			'external-reference', 'reader-expansion', 'missing-attachment', 'readers-unconfirmed',
		]);
	});

	it('blocks unknown attachment states even when the file ID and readers are valid', () => {
		const attachment = { ...file };
		Reflect.set(attachment, 'state', 'processing');
		const result = standard(channel([message(1, { attachments: [attachment] })]));
		expect(result).toMatchObject({
			disposition: 'retain-at-source',
			findings: ['unknown-attachment-state'],
			messages: [{ attachments: [{ state: 'unknown', findings: ['unknown-attachment-state'] }] }],
		});
		expectFrozen(result);
	});

	it('distinguishes exact, over-limit and unconfirmed channel budgets', () => {
		const exact = standard(channel([]));
		expect(exact.capacityBytes.status).toBe('within-limit');
		expect(exact.requestsPerMinute.status).toBe('within-limit');
		const over = standard(channel([], { estimatedBytes: 101, requestsPerMinute: 6 }));
		expect(over.capacityBytes.status).toBe('exceeded');
		expect(over.requestsPerMinute.status).toBe('exceeded');
		expect(over.findings).toEqual(['capacity-risk', 'rate-risk']);
		for (const value of [null, -1, Number.NaN, Number.MAX_SAFE_INTEGER + 1]) {
			const result = standard(channel([], { availableBytes: value, requestsPerMinute: value }));
			expect(result.capacityBytes.status).toBe('unknown');
			expect(result.requestsPerMinute.status).toBe('unknown');
			expect(result.disposition).toBe('retain-at-source');
		}
	});

	it('freezes detached metadata without freezing the input or copying arbitrary content', () => {
		const readers = [7];
		const row = {
			...message(1, { attachments: [{ ...file, sourceReaderIds: readers }] }),
			body: 'synthetic body',
		};
		const input = { teamId: 3, channels: [channel([row])] };
		const report = teamsChannelPreflight(input);
		expectFrozen(report);
		expect(report).toEqual(teamsChannelPreflight(input));
		readers.push(8);
		expect(report.standard.flatMap((item) => item.messages)).toEqual([{
			...message(1),
			attachments: [{ fileId: 40, state: 'available', sourceReaderIds: [7], findings: [] }],
			findings: [],
		}]);
	});
});
