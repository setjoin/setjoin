import { describe, expect, it } from 'vitest';
import {
	indexMeetingRecapSources,
	readMeetingRecap,
	type MeetingRecapContext,
	type MeetingRecapSource,
} from './meetingRecapSearch';

const processing = { location: 'on-premises', processorId: 'fixture-local' } as const;
const approval = { ...processing, organizationId: 1, authorizationId: 'approval-24' } as const;
const context: MeetingRecapContext = {
	syntheticEnabled: true,
	organizationId: 1,
	meetingId: 24,
	memberId: 7,
	approvedMemberIds: [7, 8],
	nowMs: Date.parse('2024-06-15T00:00:00Z'),
	consent: { recording: true, transcript: true, ai: true },
	processing,
	organizationApproval: approval,
};
const recording: MeetingRecapSource = {
	organizationId: 1,
	meetingId: 24,
	kind: 'recording',
	sourceId: 10,
	versionId: 3,
	readableBy: [7],
	retainUntilMs: Date.parse('2024-06-16T00:00:00Z'),
	excerpt: 'Review the launch plan.',
};
const transcript: MeetingRecapSource = {
	...recording,
	kind: 'transcript',
	excerpt: 'Launch date pending. 待确认',
	retainUntilMs: Date.parse('2024-06-17T00:00:00Z'),
};
const sources = [recording, transcript] as const;
const index = indexMeetingRecapSources(context, sources);

describe('G24 synthetic meeting recap and search', () => {
	it('binds generated extracts and all-term matches to exact versions and a review-only result', () => {
		const first = { kind: 'recording', sourceId: 10, versionId: 3 };
		const second = { ...first, kind: 'transcript' };
		expect(index).toEqual({
			organizationId: 1, meetingId: 24, memberId: 7, sources: [first, second],
		});
		const result = readMeetingRecap(context, sources, index, '  LAUNCH   待确认 ');
		const match = { citation: second, excerpt: transcript.excerpt };
		expect(result).toEqual({
			organizationId: 1,
			meetingId: 24,
			processing,
			authorizationId: 'approval-24',
			generated: true,
			requiresHumanConfirmation: true,
			canSendMessage: false,
			canCreateCommitment: false,
			recap: [{ citation: first, excerpt: recording.excerpt }, match],
			hits: [match],
		});
		expect(readMeetingRecap(context, sources, index, '   ')?.hits).toEqual([]);
		expect(readMeetingRecap(context, sources, index, 'plan pending')?.hits).toEqual([]);
	});

	it('freezes every returned layer without freezing caller data', () => {
		const result = readMeetingRecap(context, sources, index, 'launch');
		if (!index || !result) throw new Error('Expected the approved fixture');
		for (const layer of [index, index.sources, ...index.sources, result, result.processing,
			result.recap, result.hits, ...result.recap, ...result.recap.map((item) => item.citation)]) {
			expect(Object.isFrozen(layer)).toBe(true);
		}
		expect(Object.isFrozen(processing)).toBe(false);
		expect(Object.isFrozen(recording)).toBe(false);
	});

	it('fails closed before indexing and on subsequent reads with an existing index', () => {
		const denied: readonly Partial<MeetingRecapContext>[] = [
			{ syntheticEnabled: undefined },
			{ syntheticEnabled: false },
			{ approvedMemberIds: [8] },
			{ approvedMemberIds: '17' as unknown as number[] },
			{ consent: { ...context.consent, ai: false } },
			{ nowMs: Number.NaN },
			{ organizationApproval: null },
			{ organizationApproval: { ...approval, organizationId: 2 } },
			{ organizationApproval: { ...approval, authorizationId: ' ' } },
			{ processing: { ...processing, location: 'external' } },
		];
		for (const change of denied) {
			const current = { ...context, ...change };
			expect(indexMeetingRecapSources(current, sources)).toBeNull();
			expect(readMeetingRecap(current, sources, index, 'launch')).toBeNull();
		}
	});

	it('models external approval only for the named processor and location', () => {
		const external = { location: 'external', processorId: 'fixture-remote' } as const;
		const approved = {
			...context,
			processing: external,
			organizationApproval: { ...approval, ...external, authorizationId: 'remote-24' },
		};
		const candidates = indexMeetingRecapSources(approved, sources);
		expect(readMeetingRecap(approved, sources, candidates, 'launch')).toMatchObject({
			processing: external, authorizationId: 'remote-24',
		});
		const changed = { ...approved, processing: { ...external, processorId: 'different' } };
		expect(indexMeetingRecapSources(changed, sources)).toBeNull();
		expect(readMeetingRecap(changed, sources, candidates, 'launch')).toBeNull();
	});

	it.each(['recording', 'transcript'] as const)('honors independent %s consent', (kind) => {
		const current = { ...context, consent: { ...context.consent, [kind]: false } };
		const allowed = kind === 'recording' ? transcript : recording;
		expect(indexMeetingRecapSources(current, sources)?.sources.map((s) => s.kind)).toEqual([allowed.kind]);
		const result = readMeetingRecap(current, sources, index, 'launch');
		expect(result?.recap.map((item) => item.excerpt)).toEqual([allowed.excerpt]);
		expect(result?.hits).toEqual(result?.recap);
	});

	it('does not read excluded content or expose its references in the index', () => {
		const excluded: readonly MeetingRecapSource[] = [
			{ ...recording, readableBy: [8] },
			{ ...recording, readableBy: '17' as unknown as number[] },
			{ ...recording, meetingId: 25 },
			{ ...recording, organizationId: 2 },
			{ ...recording, retainUntilMs: Number.NaN },
			{ ...recording, retainUntilMs: context.nowMs },
			{ ...recording, versionId: 0 },
		];
		for (const source of excluded) {
			const current = [{
				...source,
				get excerpt(): string { throw new Error('Excluded source was read'); },
			}];
			expect(indexMeetingRecapSources(context, current)?.sources).toEqual([]);
			expect(readMeetingRecap(context, current, index, 'launch')).toBeNull();
		}
	});

	it('clears both views for incomplete source or citation lists', () => {
		if (!index) throw new Error('Expected the approved fixture');
		const incomplete = [...sources];
		const citations = [...index.sources];
		incomplete.length += 1;
		citations.length += 1;
		expect(indexMeetingRecapSources(context, incomplete)?.sources).toStrictEqual([]);
		expect(readMeetingRecap(context, incomplete, index, 'launch')).toBeNull();
		expect(readMeetingRecap(context, sources, { ...index, sources: citations }, 'launch')).toBeNull();
	});

	it('drops revoked, replaced, missing or ambiguous sources from both views together', () => {
		for (const current of [
			[{ ...recording, readableBy: [] }, transcript],
			[{ ...recording, versionId: 4 }, transcript],
			[transcript],
			[recording, { ...recording, readableBy: [] }, transcript],
		]) {
			const result = readMeetingRecap(context, current, index, 'plan');
			expect(result?.recap.map((item) => item.excerpt)).toEqual([transcript.excerpt]);
			expect(result?.hits).toEqual([]);
		}
		expect(indexMeetingRecapSources(context, [recording, recording])?.sources).toEqual([]);
	});

	it('expires each extract exactly at its retention deadline, including old hits', () => {
		const at = (nowMs: number) => readMeetingRecap({ ...context, nowMs }, sources, index, 'launch');
		expect(at(recording.retainUntilMs - 1)?.hits).toHaveLength(2);
		const partial = at(recording.retainUntilMs);
		expect(partial?.recap.map((item) => item.excerpt)).toEqual([transcript.excerpt]);
		expect(partial?.hits).toEqual(partial?.recap);
		expect(at(transcript.retainUntilMs)).toBeNull();
	});

	it('rejects another member’s index and never adds an unindexed source during retrieval', () => {
		const shared = [{ ...recording, readableBy: [7, 8] }];
		expect(readMeetingRecap({ ...context, memberId: 8 }, shared, index, 'plan')).toBeNull();
		const limited = indexMeetingRecapSources(context, [transcript]);
		const result = readMeetingRecap(context, sources, limited, 'plan');
		expect(result?.recap.map((item) => item.excerpt)).toEqual([transcript.excerpt]);
		expect(result?.hits).toEqual([]);
	});
});
